import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.sessions import SessionStore, SessionRecord
from core.reporting import render_txt, render_json, render_html
from core.process_manager import ProcessManager


def make_record(session_id="20260101-000000_example.test", target="https://example.test/x?id=1"):
    return SessionRecord(
        id=session_id,
        created_at="2026-01-01 00:00:00",
        target=target,
        config_snapshot={"options": {"TARGET": target, "COOKIE": "sid=supersecret"}},
        returncode=0,
        duration_seconds=1.23,
        stdout_tail=["[INFO] testing connection to the target URL", "Parameter 'id' is vulnerable."],
        stderr_tail=[],
        confirmed_vulnerable=True,
        possible_false_negative=False,
        diagnosis_summary=["Example diagnostic note."],
    )


class TestSessionStore(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.store = SessionStore(Path(self.tmpdir.name))

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_save_and_list(self):
        record = make_record()
        self.store.save(record)
        listed = self.store.list()
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["id"], record.id)

    def test_load_by_full_id(self):
        record = make_record()
        self.store.save(record)
        loaded = self.store.load(record.id)
        self.assertEqual(loaded["target"], record.target)

    def test_load_missing_returns_none(self):
        self.assertIsNone(self.store.load("does-not-exist"))

    def test_delete(self):
        record = make_record()
        self.store.save(record)
        self.assertTrue(self.store.delete(record.id))
        self.assertIsNone(self.store.load(record.id))

    def test_delete_nonexistent_returns_false(self):
        self.assertFalse(self.store.delete("nope"))

    def test_new_id_is_slugified(self):
        session_id = self.store.new_id("https://example.test/weird path?x=1")
        self.assertNotIn("/", session_id)
        self.assertNotIn(" ", session_id)
        self.assertNotIn("?", session_id)


class TestReporting(unittest.TestCase):
    def test_txt_report_redacts_sensitive_by_default(self):
        record = make_record()
        text = render_txt(record)
        self.assertIn("<redacted>", text)
        self.assertNotIn("supersecret", text)

    def test_txt_report_reveals_when_requested(self):
        record = make_record()
        text = render_txt(record, reveal_sensitive=True)
        self.assertIn("supersecret", text)

    def test_json_report_is_valid_json(self):
        import json
        record = make_record()
        text = render_json(record)
        data = json.loads(text)
        self.assertEqual(data["id"], record.id)

    def test_html_report_contains_target(self):
        record = make_record()
        html_text = render_html(record)
        self.assertIn("example.test", html_text)
        self.assertIn("<html", html_text.lower())

    def test_html_report_escapes_content(self):
        record = make_record(target="https://example.test/x?id=<script>")
        html_text = render_html(record)
        self.assertNotIn("<script>alert", html_text)


class TestProcessManagerMocked(unittest.TestCase):
    """
    Runs ProcessManager against a tiny mock "sqlmap" script (a Python
    one-liner) instead of the real tool, so no real target is ever
    contacted and tests run anywhere Python 3 runs.
    """

    def test_run_captures_stdout_and_returncode(self):
        pm = ProcessManager()
        argv = [sys.executable, "-c", "print('hello from mock sqlmap')"]
        result = pm.run(argv)
        self.assertEqual(result.returncode, 0)
        self.assertIn("hello from mock sqlmap", result.stdout_lines)
        self.assertIsNone(result.error)

    def test_run_captures_stderr(self):
        pm = ProcessManager()
        argv = [sys.executable, "-c", "import sys; sys.stderr.write('oops\\n')"]
        result = pm.run(argv)
        self.assertIn("oops", result.stderr_lines)

    def test_run_nonexistent_binary_reports_error(self):
        pm = ProcessManager()
        result = pm.run(["/path/does/not/exist/sqlmap"])
        self.assertIsNotNone(result.error)
        self.assertIsNone(result.returncode)

    def test_run_respects_overall_timeout(self):
        pm = ProcessManager()
        argv = [sys.executable, "-c", "import time; time.sleep(5)"]
        result = pm.run(argv, overall_timeout=0.2)
        self.assertTrue(result.timed_out)

    def test_run_nonzero_exit_code_propagated(self):
        pm = ProcessManager()
        argv = [sys.executable, "-c", "import sys; sys.exit(7)"]
        result = pm.run(argv)
        self.assertEqual(result.returncode, 7)


if __name__ == "__main__":
    unittest.main()
