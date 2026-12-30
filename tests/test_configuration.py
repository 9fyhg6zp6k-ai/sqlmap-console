import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.configuration import Configuration, ConfigValidationError


class TestConfigurationValidation(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.config = Configuration(Path(self.tmpdir.name) / "config.json")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_set_valid_target(self):
        msg = self.config.set("TARGET", "https://example.test/item?id=1")
        self.assertIn("TARGET", msg)
        self.assertEqual(self.config.get("TARGET"), "https://example.test/item?id=1")

    def test_set_invalid_target_no_scheme(self):
        with self.assertRaises(ConfigValidationError):
            self.config.set("TARGET", "example.test/item?id=1")

    def test_set_invalid_method(self):
        with self.assertRaises(ConfigValidationError):
            self.config.set("METHOD", "FOO")

    def test_set_valid_method_case_insensitive(self):
        self.config.set("METHOD", "post")
        self.assertEqual(self.config.get("METHOD"), "POST")

    def test_set_unknown_option(self):
        with self.assertRaises(ConfigValidationError):
            self.config.set("NOT_A_REAL_OPTION", "x")

    def test_set_level_out_of_range(self):
        with self.assertRaises(ConfigValidationError):
            self.config.set("LEVEL", "99")

    def test_set_level_non_integer(self):
        with self.assertRaises(ConfigValidationError):
            self.config.set("LEVEL", "abc")

    def test_set_technique_invalid_letters(self):
        with self.assertRaises(ConfigValidationError):
            self.config.set("TECHNIQUE", "ZZZ")

    def test_set_technique_valid(self):
        self.config.set("TECHNIQUE", "beu")
        self.assertEqual(self.config.get("TECHNIQUE"), "BEU")

    def test_set_proxy_invalid(self):
        with self.assertRaises(ConfigValidationError):
            self.config.set("PROXY", "not-a-url")

    def test_set_proxy_valid(self):
        self.config.set("PROXY", "http://127.0.0.1:8080")
        self.assertEqual(self.config.get("PROXY"), "http://127.0.0.1:8080")

    def test_set_dbms_invalid(self):
        with self.assertRaises(ConfigValidationError):
            self.config.set("DBMS", "notadbms")

    def test_set_bool_variants(self):
        self.config.set("RANDOM_AGENT", "true")
        self.assertTrue(self.config.get("RANDOM_AGENT"))
        self.config.set("RANDOM_AGENT", "no")
        self.assertFalse(self.config.get("RANDOM_AGENT"))

    def test_unset_reverts_to_default(self):
        self.config.set("LEVEL", "5")
        self.config.unset("LEVEL")
        self.assertEqual(self.config.get("LEVEL"), 1)

    def test_never_silently_discards_bad_value(self):
        # A failed set() must not leave a partially-applied value behind.
        try:
            self.config.set("LEVEL", "99")
        except ConfigValidationError:
            pass
        self.assertEqual(self.config.get("LEVEL"), 1)  # unchanged default


class TestCompatibilityWarnings(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.config = Configuration(Path(self.tmpdir.name) / "config.json")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_no_target_warns(self):
        warnings = self.config.compatibility_warnings()
        self.assertTrue(any("TARGET" in w for w in warnings))

    def test_post_without_data_warns(self):
        self.config.set("TARGET", "https://example.test/x")
        self.config.set("METHOD", "POST")
        warnings = self.config.compatibility_warnings()
        self.assertTrue(any("POST" in w and "DATA" in w for w in warnings))

    def test_auth_type_without_cred_warns(self):
        self.config.set("AUTH_TYPE", "Basic")
        warnings = self.config.compatibility_warnings()
        self.assertTrue(any("AUTH_CRED" in w for w in warnings))

    def test_is_runnable_false_without_target(self):
        runnable, blockers = self.config.is_runnable()
        self.assertFalse(runnable)
        self.assertTrue(blockers)

    def test_is_runnable_true_with_target(self):
        self.config.set("TARGET", "https://example.test/x?id=1")
        runnable, blockers = self.config.is_runnable()
        self.assertTrue(runnable)
        self.assertEqual(blockers, [])


class TestConfigurationPersistence(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmpdir.name) / "config.json"

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_save_and_load_roundtrip(self):
        config = Configuration(self.config_path)
        config.set("TARGET", "https://example.test/item?id=1")
        config.set("LEVEL", "3")
        config.save()

        loaded = Configuration.load(self.config_path)
        self.assertEqual(loaded.get("TARGET"), "https://example.test/item?id=1")
        self.assertEqual(loaded.get("LEVEL"), 3)

    def test_load_missing_file_creates_defaults(self):
        config = Configuration.load(self.config_path)
        self.assertTrue(self.config_path.exists())
        self.assertIsNone(config.get("TARGET"))

    def test_load_corrupt_file_falls_back_to_defaults(self):
        self.config_path.write_text("{not valid json")
        config = Configuration.load(self.config_path)
        self.assertIsNone(config.get("TARGET"))

    def test_save_creates_backup(self):
        config = Configuration(self.config_path)
        config.save()
        config.set("TARGET", "https://example.test/x")
        config.save()
        backup = self.config_path.with_suffix(self.config_path.suffix + ".bak")
        self.assertTrue(backup.exists())

    def test_redacted_dict_hides_sensitive_fields(self):
        config = Configuration(self.config_path)
        config.set("COOKIE", "session=supersecret")
        redacted = config.redacted_dict()
        self.assertEqual(redacted["options"]["COOKIE"], "<redacted>")

    def test_to_sqlmap_args_never_uses_shell_string(self):
        config = Configuration(self.config_path)
        config.set("TARGET", "https://example.test/x?id=1")
        config.set("COOKIE", "a=b; c=d")
        args = config.to_sqlmap_args()
        self.assertIsInstance(args, list)
        self.assertIn("-u", args)
        self.assertIn("https://example.test/x?id=1", args)
        self.assertIn("a=b; c=d", args)  # preserved whole, not shell-split


if __name__ == "__main__":
    unittest.main()
