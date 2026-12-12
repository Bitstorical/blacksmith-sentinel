"""File purpose: Reviewed scanner registration, integration and compatibility tests.
Version/date: SENT-STD.3.7 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

Synthetic projects only; no real scanners, downloads, or application execution.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'security/scripts')]
import security_runner as runner
import scanner_execution as execution
import security_report as report
import scanner_bootstrap as bootstrap
from standalone_scope import Scope, ScopeError, _SELECTION_POLICIES
from sentinel.scanners import (REGISTRY, CHECKS, SCANNERS, SCAN_MODES, REPORT_MODES,
                               REPORT_PATHS, EXECUTION_CONTRACTS, ARTIFACT_SOURCES,
                               require_bindings, scanner_inventory, SINGLE_CHECKS)
from sentinel.services.release_updates import ReleaseUpdateService


class RegistryTests(unittest.TestCase):
    def test_all_pipeline_bindings_are_complete(self):
        for mapping in (runner._COMMANDS, runner._NORMALIZERS, execution.CONTRACTS,
                        _SELECTION_POLICIES, report._PRIMARY_PARSERS):
            self.assertEqual(tuple(sorted(mapping)), tuple(sorted(SCANNERS)))
        self.assertIs(execution.CONTRACTS, EXECUTION_CONTRACTS)
        self.assertIs(runner.MODES, SCAN_MODES)
        self.assertIs(report.EXPECTED, REPORT_PATHS)
        self.assertIs(bootstrap.SOURCES, ARTIFACT_SOURCES)
        self.assertEqual(set(report.PARSERS), set(CHECKS))

    def test_missing_extra_or_noncallable_binding_fails_closed(self):
        for mapping in ({}, {'known': lambda: None, 'extra': lambda: None}, {'known': 'untrusted.module'}):
            with self.subTest(mapping=mapping), self.assertRaises(RuntimeError):
                require_bindings(mapping, ['known'], stage='fixture')
        bound = require_bindings({'known': lambda: None}, ['known'], stage='fixture')
        with self.assertRaises(TypeError):
            bound['other'] = lambda: None

    def test_registry_and_profile_semantics_are_unchanged(self):
        self.assertEqual(SCAN_MODES['quick'], ('semgrep', 'gitleaks', 'osv', 'zizmor'))
        self.assertEqual(SCAN_MODES['full'], (*SCAN_MODES['quick'], 'gitleaks-history'))
        self.assertEqual(SCAN_MODES['full'], SINGLE_CHECKS)
        self.assertEqual(REPORT_MODES['ai'], ('offline-ai',))
        self.assertEqual(CHECKS['offline-ai'].role, 'optional')
        self.assertIsNone(CHECKS['offline-ai'].scanner)
        self.assertEqual(CHECKS['gitleaks-history'].scanner, 'gitleaks')
        self.assertTrue(CHECKS['gitleaks-history'].historical)
        self.assertEqual(REPORT_PATHS['gitleaks-history'], 'gitleaks/history.json')
        self.assertEqual(REPORT_PATHS['offline-ai'], 'ai/results.json')

    def test_manifest_cannot_register_arbitrary_tool(self):
        manifest = {'tools': {'unregistered': {'enabled': True, 'verification_state': 'verified', 'binary': 'anything'}}}
        with patch.object(runner, '_scanner_binary') as binary, patch.object(runner, '_execute_scanner') as launch:
            with self.assertRaises(runner.ConfigurationError):
                runner.verified_tool(manifest, 'unregistered')
            with self.assertRaises(runner.ConfigurationError):
                runner.tool_readiness(manifest, 'unregistered', probe=True)
            self.assertEqual(runner._run_one(manifest, 'unregistered')['state'], 'configuration_error')
            binary.assert_not_called(); launch.assert_not_called()

    def test_distribution_cannot_switch_installation_contract(self):
        manifest = {'tools': {'gitleaks': {'distribution': 'pypi-locked'}}}
        with patch.object(runner, '_platform_item', side_effect=lambda x: x), self.assertRaisesRegex(runner.ConfigurationError, 'distribution differs'):
            runner.verified_tool(manifest, 'gitleaks')

    def test_invalid_history_and_reference_execution_rejected_before_scope(self):
        with patch.object(runner, '_standalone_command') as command, patch.object(runner, 'verified_tool') as verify:
            self.assertEqual(runner._run_one({}, 'semgrep', historical=True)['state'], 'configuration_error')
            self.assertEqual(runner._run_one({}, 'offline-ai')['state'], 'configuration_error')
            command.assert_not_called(); verify.assert_not_called()

    def test_inventory_does_not_imply_approval(self):
        data = scanner_inventory()
        self.assertEqual(data['authorization'], 'separate_approved_manifest_and_runtime_verification_required')
        self.assertEqual({row['key'] for row in data['scanners']}, set(SCANNERS))
        self.assertEqual([row['key'] for row in data['scanners'] if row['network_advisories']], ['osv'])
        self.assertEqual([row['key'] for row in data['scanners'] if row['batch_safe']], ['semgrep', 'osv'])
        for row in data['scanners']:
            self.assertNotIn('ready', row)
            self.assertNotIn('approved_version', row)

    def test_release_paths_derive_from_reviewed_source(self):
        for name, path in ARTIFACT_SOURCES.items():
            self.assertEqual(path, 'github.com/' + ReleaseUpdateService._official_repo(name) + '/releases/download/')

    def test_scope_and_command_bindings_preserve_existing_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for relative, content in {'src/main.py': 'x = 1', 'playwright-report/trace/view.js': 'x = 1',
                                      '.env': 'EXAMPLE=value', 'requirements-dev.txt': 'example==1.0',
                                      '.github/workflows/ci.yml': 'name: example'}.items():
                p = root / relative; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(content)
            scope = Scope(root, ROOT, ROOT/'reports')
            with self.assertRaises(ScopeError): scope.targets('unregistered')
            summary = scope.summary()
            self.assertEqual(set(summary['scanner_candidates']), set(SCANNERS))
            self.assertEqual(summary['scanner_candidates']['semgrep'], ['src/main.py'])
            self.assertIn('playwright-report/trace/view.js', summary['scanner_candidates']['gitleaks'])
            self.assertEqual(summary['scanner_candidates']['osv'], ['requirements-dev.txt'])
            self.assertEqual(summary['scanner_candidates']['zizmor'], ['.github/workflows/ci.yml'])
            with patch.multiple(runner, SCOPE=scope, REPORTS=root/'reports'):
                for name in SCANNERS:
                    argv, output = runner._standalone_command(name)
                    self.assertEqual(output, root/'reports'/REPORT_PATHS[name])
                    contract = EXECUTION_CONTRACTS[name]
                    if contract.output != 'stdout':
                        self.assertEqual(argv[argv.index(contract.output)+1], str(output))
                    if contract.target_marker:
                        self.assertIn(contract.target_marker, argv)
                    if name == 'osv':
                        self.assertIn('--lockfile=requirements.txt:'+str(root/'requirements-dev.txt'), argv)
                    if name == 'gitleaks':
                        self.assertIn('--redact=100', argv)
                with self.assertRaises(runner.ConfigurationError): runner._standalone_command('zizmor', historical=True)

    def test_normalizers_retain_strict_contracts(self):
        self.assertEqual(runner._safe_report('semgrep', {'results': []}), {'results': [], 'analysis_warnings': []})
        self.assertEqual(runner._safe_report('osv', {'results': []}), {'results': []})
        self.assertEqual(runner._safe_report('zizmor', {'findings': []}), [])
        self.assertEqual(runner._safe_report('gitleaks', [{'RuleID': 'fixture', 'File': 'fixture.txt', 'StartLine': 1, 'Secret': 'do-not-retain'}]), [{'RuleID':'fixture','File':'fixture.txt','StartLine':'1','Fingerprint':''}])
        with self.assertRaises(runner.ConfigurationError): runner._safe_report('unregistered', [])
        with self.assertRaises(ValueError): runner._safe_report('osv', {'results': [], 'errors': ['failure']})

    def test_launcher_inventory_and_direct_runner_help(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {k: v for k, v in os.environ.items() if k != 'PYTHONPATH'}
            result = subprocess.run([str(ROOT/'sentinel.sh'), '--target', tmp, 'scanners', '--json'], cwd=tmp, env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), scanner_inventory())
            result = subprocess.run([sys.executable, '-B', str(ROOT/'security/scripts/security_runner.py'), 'help'], cwd=tmp, env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('quick (four scanners)', result.stdout)


if __name__ == '__main__':
    unittest.main()
