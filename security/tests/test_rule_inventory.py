"""File purpose: Offline local-rule catalog, fixtures and CLI regressions.
Version/date: SENT-STD.3.5 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
"""
import ast
import contextlib
import io
import json
import re
import shutil
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel.cli import parser_factory, show_rules, show_discovery
from sentinel.config import Paths
from sentinel.rule_inventory import inspect_rules, RuleInventoryError

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / 'security/configs'
FIXTURES = ROOT / 'security/tests/rule-fixtures'


class RuleInventoryTests(unittest.TestCase):
    def test_exact_local_rule_inventory(self):
        data = inspect_rules(ROOT)
        self.assertEqual(data['semgrep']['local_rule_count'], 21)
        self.assertEqual(data['semgrep']['language_rule_counts'], {'python': 13, 'javascript': 8, 'typescript': 8})
        self.assertEqual(data['semgrep']['general_quality_rule_count'], 4)
        self.assertEqual(data['semgrep']['security_review_rule_count'], 17)
        self.assertEqual(data['gitleaks']['local_rule_count'], 2)
        self.assertTrue(data['gitleaks']['upstream_defaults'])
        self.assertEqual(data['native_validation'], 'pending')
        self.assertEqual(data['execution_coverage'], 'not_measured')
        # Compare actual config IDs; runtime does not require PyYAML.
        ids = re.findall(r'^  - id: (\S+)$', (CONFIG/'semgrep/sentinel.yml').read_text(), re.M)
        self.assertEqual(ids, [r['id'] for r in data['semgrep']['rules']])
        g = tomllib.loads((CONFIG/'gitleaks/gitleaks.toml').read_text())
        self.assertEqual([r['id'] for r in g['rules']], [r['id'] for r in data['gitleaks']['rules']])
        self.assertEqual(g['extend']['useDefault'], data['gitleaks']['upstream_defaults'])

    def test_yaml_structure_when_developer_parser_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest('Optional developer PyYAML parser unavailable; native acceptance remains separate')
        data = inspect_rules(ROOT)
        actual = yaml.safe_load((CONFIG/'semgrep/sentinel.yml').read_text())['rules']
        self.assertEqual(len(actual), 21)
        for rule, item in zip(actual, data['semgrep']['rules']):
            for key in ('id', 'languages', 'severity', 'message'):
                self.assertEqual(rule[key], item[key])
            self.assertFalse({'fix', 'fix-regex', 'paths'} & rule.keys())
        self.assertIn('pattern-not', actual[2]['patterns'][1])

    def test_all_rules_have_both_fixture_annotations(self):
        expected = {r['id'] for r in inspect_rules(ROOT)['semgrep']['rules']}
        for filename, prefix in [('sentinel.py', 'sentinel.python-'), ('sentinel.jsx', 'sentinel.frontend-'), ('sentinel.tsx', 'sentinel.frontend-')]:
            text = (FIXTURES/filename).read_text()
            for kind in ('ruleid', 'ok'):
                self.assertEqual(set(re.findall(rf'{kind}: (sentinel\.[\w-]+)', text)), {x for x in expected if x.startswith(prefix)})
            if filename.endswith('.py'):
                ast.parse(text)  # syntax only; never import or execute fixture

    def copy_install(self, root):
        shutil.copytree(CONFIG, root/'security/configs')
        return root/'security/configs'

    def test_config_edit_invalidates_catalog_for_each_scanner(self):
        for name in ('semgrep/sentinel.yml', 'gitleaks/gitleaks.toml'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                install = Path(directory)
                config = self.copy_install(install)
                with (config/name).open('a') as f: f.write('\n# changed\n')
                with self.assertRaises(RuleInventoryError): inspect_rules(install)
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(show_rules(Paths(install), as_json=True), 2)
                self.assertEqual(json.loads(out.getvalue())['state'], 'unavailable')

    def test_malformed_catalog_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self.copy_install(Path(directory))
            p = config/'rule-inventory.json'
            data = json.loads(p.read_text())
            data['semgrep']['rules'].append(data['semgrep']['rules'][0])
            p.write_text(json.dumps(data))
            with self.assertRaises(RuleInventoryError): inspect_rules(Path(directory))
            p.write_text('{')
            with self.assertRaises(RuleInventoryError): inspect_rules(Path(directory))

    def test_quality_classification_cannot_be_reassigned_in_catalog(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self.copy_install(Path(directory))
            p = config/'rule-inventory.json'
            data = json.loads(p.read_text())
            data['semgrep']['rules'][0]['classification'] = 'general_code_quality'
            p.write_text(json.dumps(data))
            with self.assertRaises(RuleInventoryError): inspect_rules(Path(directory))

    def test_expansion_provenance_and_quality_ids_are_explicit(self):
        data = inspect_rules(ROOT)
        new = [r for r in data['semgrep']['rules'] if r['origin'] == 'locally_authored_sent_int5']
        self.assertEqual(len(new), 8)
        self.assertTrue(all(r['provenance_status'] == 'owner_review_pending' and r['reference'].startswith('https://') for r in new))
        self.assertEqual(sum(r['classification'] == 'general_code_quality' for r in new), 4)

    def test_symlinked_config_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self.copy_install(Path(directory))
            p = config/'semgrep/sentinel.yml'
            p.unlink(); p.symlink_to(CONFIG/'semgrep/sentinel.yml')
            with self.assertRaises(RuleInventoryError): inspect_rules(Path(directory))

    def test_cli_read_only_json_and_text(self):
        self.assertEqual(parser_factory().parse_args(['rules','inspect','--json']).rules_action, 'inspect')
        with tempfile.TemporaryDirectory() as directory:
            self.copy_install(Path(directory))
            paths = Paths(Path(directory))
            with patch('subprocess.run') as process, contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(show_rules(paths, as_json=True), 0)
                self.assertEqual(json.loads(out.getvalue())['state'], 'configuration_matched')
                process.assert_not_called()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(show_rules(paths), 0)
            self.assertIn('Native rule validation: pending', out.getvalue())
            self.assertIn('four general code-quality rules', out.getvalue())

    def test_discovery_includes_catalog_without_claiming_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project/'main.py').write_text('print(1)')
            paths = Paths(ROOT).with_project(project)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(show_discovery(paths, as_json=True), 0)
            info = json.loads(out.getvalue())
            self.assertEqual(info['rule_inventory']['semgrep_local_rules'], 21)
            self.assertEqual(info['execution_coverage'], 'not_measured')
            self.assertFalse(paths.project_report_root.exists())


if __name__ == '__main__': unittest.main()
