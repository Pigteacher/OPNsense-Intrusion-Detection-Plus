#!/usr/bin/env python3
"""Build an isolated FreeBSD pkg on OPNsense, without installing it."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plugin', type=Path, default=Path('plugins/security/ids-custom-rules'))
    parser.add_argument('--output', type=Path, default=Path('dist'))
    args = parser.parse_args()
    plugin = args.plugin.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    abi = subprocess.check_output(['/usr/sbin/pkg', 'config', 'ABI'], text=True).strip()
    version = next(line.split('=', 1)[1].strip() for line in (plugin / 'Makefile').read_text().splitlines()
                   if line.startswith('PLUGIN_VERSION='))
    manifest = {
        'name': 'os-ids-custom-rules', 'version': version,
        'origin': 'opnsense/ids-custom-rules', 'comment': 'Suricata custom rule editor and validated deployment',
        'desc': (plugin / 'pkg-descr').read_text(), 'maintainer': 'N/A', 'www': 'https://opnsense.org/',
        'prefix': '/usr/local', 'abi': abi, 'licenselogic': 'single', 'licenses': ['BSD2CLAUSE'],
        'categories': ['security'], 'files': {},
        'scripts': {
            'post-install': '''#!/bin/sh
set -e
/usr/local/opnsense/mvc/script/run_migrations.php OPNsense/IDSCustomRules/IDSCustomRules.xml
/usr/local/etc/rc.d/configd restart
/usr/local/sbin/configctl template reload OPNsense/IDSCustomRules
/usr/local/etc/rc.configure_plugins
''',
            'pre-deinstall': '#!/bin/sh\n' + (plugin / '+PRE_DEINSTALL.pre').read_text(),
            'post-deinstall': '''#!/bin/sh
/usr/local/etc/rc.d/configd restart
/usr/local/etc/rc.configure_plugins
'''
        }
    }
    with tempfile.TemporaryDirectory(prefix='ids-custom-pkg-') as temporary:
        root = Path(temporary) / 'root'
        for source in sorted((plugin / 'src').rglob('*')):
            if not source.is_file() or '__pycache__' in source.parts:
                continue
            relative = source.relative_to(plugin / 'src')
            target = root / 'usr/local' / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            executable = 'scripts' in relative.parts or 'rc.syshook.d' in relative.parts
            os.chmod(target, 0o755 if executable else 0o644)
            manifest['files']['/usr/local/' + relative.as_posix()] = '-'
        manifest_path = Path(temporary) / 'manifest.json'
        manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
        subprocess.run(['/usr/sbin/pkg', 'create', '-r', str(root), '-M', str(manifest_path),
                        '-o', str(output)], check=True)
    for package in output.glob(f'os-ids-custom-rules-{version}.*'):
        if package.suffix in ('.pkg', '.txz', '.tzst'):
            digest = hashlib.sha256(package.read_bytes()).hexdigest()
            package.with_suffix(package.suffix + '.sha256').write_text(f'{digest}  {package.name}\n')
            print(package)


if __name__ == '__main__':
    main()
