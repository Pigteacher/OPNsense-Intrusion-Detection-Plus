import base64
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


WORKSPACE = Path(__file__).resolve().parents[1]
SCRIPT = WORKSPACE / 'plugins/security/ids-custom-rules/src/opnsense/scripts/idscustomrules/manage.py'
spec = importlib.util.spec_from_file_location('manage', SCRIPT)
manage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(manage)


class RulesTests(unittest.TestCase):
    def test_import_example_excludes_commented_rule(self):
        example = WORKSPACE / 'examples/http-upload-demo.rules'
        sids, counts = manage.signatures(example.read_text('utf-8'), example.name)
        self.assertEqual({9002001}, set(sids))
        self.assertEqual({'alert': 1}, counts)

    def test_quoted_sid_is_not_an_option(self):
        text = 'alert http any any -> any any (msg:"quoted;sid:42;\\\""; sid:123; rev:1;)'
        self.assertEqual({123: 'input:1'}, manage.signatures(text, 'input')[0])

    def test_duplicate_sid_reports_both_lines(self):
        line = 'alert ip any any -> any any (msg:"test"; sid:123;)'
        with self.assertRaisesRegex(manage.OperationError, 'input:2.*input:1'):
            manage.signatures(line + '\n' + line, 'input')

    def test_import_conflicting_with_native_source_is_rejected(self):
        line = 'alert ip any any -> any any (msg:"test"; sid:123;)'
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'OPNsense.rules').write_text(line, encoding='utf-8')
            with self.assertRaisesRegex(manage.OperationError, 'conflicts'):
                manage.compose(line, directory)

    def test_invalid_encoding_and_controls_are_rejected(self):
        for content in ['@bad', base64.b64encode(b'\xff').decode(), base64.b64encode(b'\x00').decode()]:
            with self.subTest(content=content), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / 'settings.json'
                path.write_text(json.dumps({'enabled': '1', 'content': content}), encoding='utf-8')
                with self.assertRaises(manage.OperationError):
                    manage.read_settings(path)

    def test_existing_upload_settings_load_without_manual_rules(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'settings.json'
            upload = 'alert ip any any -> any any (msg:"upload"; sid:123;)'
            path.write_text(json.dumps({
                'enabled': '1', 'content': base64.b64encode(upload.encode()).decode()
            }), encoding='utf-8')
            enabled, text, manual, _ = manage.read_settings(path)
            self.assertTrue(enabled)
            self.assertEqual(upload, text)
            self.assertEqual([], manual)

    def test_disabled_manual_rules_are_omitted_and_active_rules_conflict_with_upload(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            signature = 'alert ip any any -> any any (msg:"manual"; sid:123;)'
            rules = [{'enabled': '1', 'signature': signature}, {'enabled': '0', 'signature': signature}]
            path = directory / 'settings.json'
            path.write_text(json.dumps({
                'enabled': '0',
                'content': base64.b64encode(signature.encode()).decode(),
                'manual': base64.b64encode(json.dumps(rules).encode()).decode()
            }), encoding='utf-8')
            enabled, upload, manual, _ = manage.read_settings(path)
            self.assertEqual([signature], manual)
            self.assertEqual(signature, manage.effective_rules(enabled, upload, manual))
            with self.assertRaisesRegex(manage.OperationError, 'Duplicate SID 123'):
                manage.compose(manage.effective_rules(True, upload, manual), directory)

    def test_foreign_file_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'foreign.rules'
            path.write_text('do not overwrite', encoding='utf-8')
            with self.assertRaisesRegex(manage.OperationError, 'not owned'):
                manage.owned_content(path)

    def test_failed_effective_configuration_rolls_back_before_reload(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'rules').mkdir()
            source = directory / 'rules' / manage.SOURCE_NAME
            original = (manage.MARKER + '# previous\n').encode()
            source.write_bytes(original)
            commands = []

            def runner(command):
                commands.append(command)
                if command[0] == manage.SURICATA:
                    raise manage.OperationError('effective config failed')
                return ''

            with self.assertRaisesRegex(manage.OperationError, 'restored'):
                manage.deploy((manage.MARKER + '# new\n').encode(), directory, runner, directory)
            self.assertEqual(original, source.read_bytes())
            self.assertEqual(2, commands.count([manage.INSTALL]))
            self.assertFalse(any('pkill' in command[0] for command in commands))

    def test_first_install_failure_removes_new_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'rules').mkdir()
            calls = []

            def runner(command):
                calls.append(command)
                if len(calls) == 1:
                    raise manage.OperationError('install failed')
                return ''

            with self.assertRaisesRegex(manage.OperationError, 'restored'):
                manage.deploy(manage.MARKER.encode(), directory, runner, directory)
            self.assertFalse((directory / 'rules' / manage.SOURCE_NAME).exists())


if __name__ == '__main__':
    unittest.main()
