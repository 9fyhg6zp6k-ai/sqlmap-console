import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.diagnostics import DiagnosticsEngine
from core.sqlmap_engine import SqlmapEngine, SqlmapInfo
from core.configuration import Configuration


class TestDiagnosticsEngine(unittest.TestCase):
    def setUp(self):
        self.engine = DiagnosticsEngine()

    def test_detects_connection_refused(self):
        diag = self.engine.analyze_output(
            [], ["requests.exceptions.ConnectionError: Connection refused"]
        )
        keys = [s.key for s in diag.matched]
        self.assertIn("connection_refused", keys)

    def test_detects_dns_failure(self):
        diag = self.engine.analyze_output(
            ["Name or service not known"], []
        )
        keys = [s.key for s in diag.matched]
        self.assertIn("name_resolution", keys)

    def test_detects_no_parameter_found(self):
        diag = self.engine.analyze_output(
            ["[CRITICAL] no parameter(s) found for testing in the provided data"], []
        )
        keys = [s.key for s in diag.matched]
        self.assertIn("no_parameter", keys)

    def test_confirms_vulnerability(self):
        diag = self.engine.analyze_output(
            ["Parameter 'id' is vulnerable.", "the back-end DBMS is MySQL"], []
        )
        self.assertTrue(diag.confirmed_vulnerable)
        self.assertFalse(diag.possible_false_negative)

    def test_flags_possible_false_negative(self):
        diag = self.engine.analyze_output(
            ["target URL content is stable", "WAF/IPS seems to be detecting malicious requests"], []
        )
        self.assertFalse(diag.confirmed_vulnerable)
        self.assertTrue(diag.possible_false_negative)

    def test_no_matches_on_clean_output(self):
        diag = self.engine.analyze_output(["all good, nothing to see here"], [])
        self.assertEqual(diag.matched, [])
        self.assertFalse(diag.confirmed_vulnerable)

    def test_permission_denied_output_dir(self):
        diag = self.engine.analyze_output([], ["PermissionError: [Errno 13] Permission denied: '/root/.sqlmap/output'"])
        keys = [s.key for s in diag.matched]
        self.assertIn("permission_denied_output", keys)

    def test_preflight_checks_output_dir_writable(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Configuration(Path(tmp) / "config.json")
            config.output_dir = str(Path(tmp) / "out")
            info = SqlmapInfo(found=True, path="/usr/bin/sqlmap", version="1.7")
            notes = self.engine.preflight_checks(config, info)
            self.assertTrue(any("writable" in n for n in notes))

    def test_preflight_checks_sqlmap_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Configuration(Path(tmp) / "config.json")
            config.output_dir = str(Path(tmp) / "out")
            info = SqlmapInfo(found=False, error="not found anywhere")
            notes = self.engine.preflight_checks(config, info)
            self.assertTrue(any("not found anywhere" in n for n in notes))


class TestSqlmapDetection(unittest.TestCase):
    """Uses a mocked subprocess so no real sqlmap/process is required."""

    @patch("core.sqlmap_engine.shutil.which")
    @patch("core.sqlmap_engine.subprocess.run")
    def test_detects_sqlmap_on_path(self, mock_run, mock_which):
        mock_which.side_effect = lambda name: "/usr/bin/sqlmap"
        mock_run.return_value = MagicMock(returncode=0, stdout="sqlmap version 1.7.2.3\n", stderr="")

        engine = SqlmapEngine()
        with patch("core.sqlmap_engine.os.access", return_value=True):
            info = engine.detect()

        self.assertTrue(info.found)
        self.assertEqual(info.version, "1.7.2.3")
        self.assertEqual(info.invocation, ["/usr/bin/sqlmap"])

    @patch("core.sqlmap_engine.shutil.which", return_value=None)
    @patch("core.sqlmap_engine.os.path.isfile", return_value=False)
    def test_reports_not_found_when_absent(self, mock_isfile, mock_which):
        engine = SqlmapEngine()
        info = engine.detect()
        self.assertFalse(info.found)
        self.assertIn("not found", info.error)

    @patch("core.sqlmap_engine.shutil.which")
    @patch("core.sqlmap_engine.subprocess.run")
    def test_update_hint_for_old_version(self, mock_run, mock_which):
        mock_which.side_effect = lambda name: "/usr/bin/sqlmap"
        mock_run.return_value = MagicMock(returncode=0, stdout="sqlmap version 1.3.1\n", stderr="")
        engine = SqlmapEngine()
        with patch("core.sqlmap_engine.os.access", return_value=True):
            info = engine.detect()
        hint = engine.check_update_hint(info)
        self.assertIsNotNone(hint)
        self.assertIn("1.3.1", hint)

    @patch("core.sqlmap_engine.shutil.which")
    @patch("core.sqlmap_engine.subprocess.run")
    def test_no_update_hint_for_recent_version(self, mock_run, mock_which):
        mock_which.side_effect = lambda name: "/usr/bin/sqlmap"
        mock_run.return_value = MagicMock(returncode=0, stdout="sqlmap version 1.7.2\n", stderr="")
        engine = SqlmapEngine()
        with patch("core.sqlmap_engine.os.access", return_value=True):
            info = engine.detect()
        hint = engine.check_update_hint(info)
        self.assertIsNone(hint)


if __name__ == "__main__":
    unittest.main()
