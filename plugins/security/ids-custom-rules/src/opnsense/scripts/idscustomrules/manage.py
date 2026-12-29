#!/usr/local/bin/python3
"""Validate and deploy one plugin-owned rule source; never edit core templates."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path('/usr/local/etc/suricata')
SETTINGS = Path('/var/etc/ids-custom-rules.json')
SOURCE_NAME = 'ids-custom-rules.rules'
MARKER = '# Managed by os-ids-custom-rules\n'
CONFIGCTL = '/usr/local/sbin/configctl'
SURICATA = '/usr/local/bin/suricata'
INSTALL = '/usr/local/opnsense/scripts/suricata/installRules.py'
MAX_BYTES = 262144


class OperationError(Exception):
    pass


def run(command, timeout=90):
    """No shell: rule contents, filenames and user text never become commands."""
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                errors='replace', timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise OperationError(str(error)) from error
    output = (result.stdout + result.stderr)[-14000:]
    if result.returncode:
        raise OperationError(f'Command failed ({result.returncode}): {command[0]}\n{output}')
    return output


def read_settings(path):
    data = json.loads(path.read_text(encoding='utf-8'))
    enabled = data.get('enabled')
    encoded = data.get('content', '')
    manual = data.get('manual', '')
    if enabled not in ('0', '1') or any(not isinstance(item, str) or len(item) > 349528
                                       for item in (encoded, manual)):
        raise OperationError('Invalid settings payload.')
    try:
        rules = base64.b64decode(encoded, validate=True).decode('utf-8')
        manual_rules = json.loads(base64.b64decode(manual, validate=True)) if manual else []
    except (ValueError, UnicodeError) as error:
        raise OperationError('Rules must be valid base64-encoded UTF-8.') from error
    if len(rules.encode('utf-8')) > MAX_BYTES or re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', rules):
        raise OperationError('Rules exceed 256 KiB or contain control characters.')
    active = []
    if not isinstance(manual_rules, list):
        raise OperationError('Invalid manual rules payload.')
    for rule in manual_rules:
        if not isinstance(rule, dict) or rule.get('enabled') not in ('0', '1'):
            raise OperationError('Invalid manual rule state.')
        signature = rule.get('signature')
        if not isinstance(signature, str) or signature.splitlines() != [signature]:
            raise OperationError('Manual rules must contain exactly one signature per entry.')
        if rule['enabled'] == '1':
            active.append(signature)
    revision = hashlib.sha256(f'{enabled}:{encoded}:{manual}'.encode()).hexdigest()
    return enabled == '1', rules, active, revision


def effective_rules(enabled, upload, manual, validate_upload=False):
    if enabled and not signatures(upload, 'uploaded rules')[0]:
        raise OperationError('Enabled file must contain at least one active rule.')
    sources = list(manual)
    if enabled or validate_upload:
        sources.append(upload)
    return '\n'.join(sources)


def options(line):
    """Split options without treating quoted semicolons or escaped quotes as separators."""
    start = line.find('(')
    if start < 0 or not line.rstrip().endswith(')'):
        raise OperationError('Expected a complete rule on one physical line.')
    parts, current = [], []
    quoted = escaped = False
    for char in line[start + 1:line.rfind(')')]:
        if escaped:
            current.append(char)
            escaped = False
        elif char == '\\':
            current.append(char)
            escaped = True
        elif char == '"':
            quoted = not quoted
            current.append(char)
        elif char == ';' and not quoted:
            parts.append(''.join(current).strip())
            current = []
        else:
            current.append(char)
    if quoted or escaped or ''.join(current).strip():
        raise OperationError('Unclosed quote, escape or missing final semicolon.')
    return parts


def signatures(text, label, strict=True):
    found = {}
    actions = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        try:
            fields = options(line)
            sids = [part.split(':', 1)[1].strip() for part in fields if part.startswith('sid:')]
            if len(sids) != 1 or not sids[0].isdigit() or not 0 < int(sids[0]) <= 4294967295:
                raise OperationError('Exactly one numeric SID in range 1..4294967295 is required.')
            if not any(part.startswith('msg:') for part in fields):
                raise OperationError('A msg option is required for the OPNsense rule cache.')
            sid = int(sids[0])
            location = f'{label}:{number}'
            if sid in found:
                raise OperationError(f'Duplicate SID {sid}; first seen at {found[sid]}.')
            found[sid] = location
            action = line.split(None, 1)[0]
            actions[action] = actions.get(action, 0) + 1
        except OperationError as error:
            if strict:
                raise OperationError(f'{label}:{number}: {error}') from error
    return found, actions


def compose(rules, source_dir):
    """Check source SID collisions, including native User defined rules."""
    own, counts = signatures(rules, SOURCE_NAME)
    chunks = []
    for path in sorted(source_dir.glob('*.rules')):
        if path.name == SOURCE_NAME:
            continue
        text = path.read_text(encoding='utf-8')
        existing, _ = signatures(text, path.name, strict=False)
        overlap = own.keys() & existing.keys()
        if overlap:
            sid = min(overlap)
            raise OperationError(f'SID {sid} conflicts: {own[sid]} and {existing[sid]}.')
        chunks.append(text)
    chunks.append(rules)
    return '\n'.join(chunks) + '\n', counts


def validation_config(directory):
    """Permit a pristine disabled IDS with no generated installed_rules.yaml yet."""
    original = ROOT / 'suricata.yaml'
    if not original.is_file():
        raise OperationError('Save the native IDS settings first to generate suricata.yaml.')
    text = original.read_text(encoding='utf-8')
    installed = ROOT / 'installed_rules.yaml'
    # All other includes (notably conf.d overrides) are retained and validated.
    if not installed.is_file():
        installed = directory / 'installed_rules.yaml'
        installed.write_text('%YAML 1.1\n---\nrule-files: []\n', encoding='utf-8')
    replacement = f'  - {installed.as_posix()}'
    text = re.sub(r'^\s*- installed_rules\.yaml\s*$', replacement, text, flags=re.MULTILINE)
    target = directory / 'suricata.yaml'
    target.write_text(text, encoding='utf-8')
    return target


def test_command(config, directory):
    # Native OPNsense sends engine diagnostics to syslog. Keep validation output
    # in this private test process so the API can display the actual error.
    logging = directory / 'validation-logging.yaml'
    logging.write_text('%YAML 1.1\n---\nlogging:\n  default-log-level: info\n'
                       '  outputs:\n    - console:\n        enabled: yes\n', encoding='utf-8')
    return [SURICATA, '-T', '--init-errors-fatal', '--set', 'detect.sgh-mpm-caching=no',
            '-c', str(config), '--include', str(logging), '-l', str(directory)]


def engine_test(directory, rules, config):
    candidate = directory / 'candidate.rules'
    candidate.write_text(rules, encoding='utf-8')
    return run(test_command(config, directory) + ['-S', str(candidate)])


def atomic_write(path, content):
    descriptor, name = tempfile.mkstemp(prefix='.ids-custom-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), 0o644)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def owned_content(path):
    if path.is_symlink():
        raise OperationError('Refusing to replace a symbolic link.')
    if not path.exists():
        return None
    old = path.read_bytes()
    if not old.startswith(MARKER.encode()):
        raise OperationError(f'{path} exists and is not owned by this plugin.')
    return old


def deploy(content, directory, runner=run, root=None):
    root = root or ROOT
    source = root / 'rules' / SOURCE_NAME
    previous = owned_content(source)
    atomic_write(source, content)
    try:
        runner([INSTALL])
        # Test the actual installed rules with native policies applied before signaling.
        output = runner(test_command(root / 'suricata.yaml', directory))
        status = subprocess.run(['/bin/pgrep', '-x', 'suricata'], capture_output=True, check=False)
        if status.returncode not in (0, 1):
            raise OperationError('Unable to determine Suricata process state.')
        running = status.returncode == 0
        if running:
            runner(['/bin/pkill', '-USR2', '-x', 'suricata'])
        return output, running
    except Exception as original:
        try:
            if previous is None:
                source.unlink(missing_ok=True)
            else:
                atomic_write(source, previous)
            runner([INSTALL])
        except Exception as rollback:
            raise OperationError(f'{original}\nROLLBACK FAILED: {rollback}') from original
        raise OperationError(f'{original}\nPrevious rule source restored and redeployed.') from original


def operate(mode, expected):
    import fcntl  # FreeBSD only; parsing helpers can also be tested on Windows.

    with open('/var/run/ids-custom-rules.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise OperationError('Another custom rules operation is in progress.') from error
        if mode == 'remove':
            source = ROOT / 'rules' / SOURCE_NAME
            if not source.exists():
                return {'result': 'ok', 'message': 'No plugin rule source to remove.'}
            with tempfile.TemporaryDirectory(prefix='ids-custom-') as temporary:
                deploy(MARKER.encode(), Path(temporary))
                source.unlink()
                run([INSTALL])
            return {'result': 'ok', 'message': 'Plugin rules removed.'}
        run([CONFIGCTL, 'template', 'reload', 'OPNsense/IDSCustomRules'])
        enabled, rules, manual, revision = read_settings(SETTINGS)
        if mode != 'restore' and expected != revision:
            raise OperationError('Saved settings changed. Reload this page before applying.')
        if mode == 'restore' and not (enabled or manual or (ROOT / 'rules' / SOURCE_NAME).exists()):
            return {'result': 'ok', 'message': 'Custom rules disabled; nothing to restore.'}
        effective = effective_rules(enabled, rules, manual, validate_upload=mode == 'validate')
        combined, counts = compose(effective, ROOT / 'rules')
        with tempfile.TemporaryDirectory(prefix='ids-custom-') as temporary:
            directory = Path(temporary)
            output = engine_test(directory, combined, validation_config(directory))
            if mode == 'validate':
                return {'result': 'ok', 'message': 'Saved rules passed syntax and source SID checks.',
                        'rules': counts, 'revision': revision, 'log': output}
            content = (MARKER + effective.rstrip() + '\n').encode('utf-8')
            output, running = deploy(content, directory)
            return {'result': 'ok', 'message': 'Rules deployed. Reload requested.' if running else
                    'Rules deployed. Suricata is stopped; enable it on the native IDS page.',
                    'rules': counts, 'revision': revision, 'reload_requested': running, 'log': output}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('validate', 'apply', 'restore', 'remove'))
    parser.add_argument('revision', nargs='?')
    args = parser.parse_args()
    if args.mode not in ('restore', 'remove') and not re.fullmatch(r'[a-f0-9]{64}', args.revision or ''):
        print(json.dumps({'result': 'failed', 'message': 'Invalid revision.'}))
        return
    try:
        response = operate(args.mode, args.revision)
    except Exception as error:
        response = {'result': 'failed', 'message': str(error)}
    print(json.dumps(response, ensure_ascii=True))
    if args.mode == 'remove' and response['result'] != 'ok':
        sys.exit(1)


if __name__ == '__main__':
    main()
