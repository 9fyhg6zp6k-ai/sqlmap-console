import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.command_parser import parse_line, ParseError


class TestCommandParser(unittest.TestCase):
    def test_simple_command(self):
        p = parse_line("help")
        self.assertEqual(p.command, "help")
        self.assertEqual(p.args, [])

    def test_command_with_args(self):
        p = parse_line("set TARGET https://example.test/item?id=1")
        self.assertEqual(p.command, "set")
        self.assertEqual(p.args, ["TARGET", "https://example.test/item?id=1"])

    def test_quoted_value(self):
        p = parse_line('set COOKIE "session=abc; other=def"')
        self.assertEqual(p.args, ["COOKIE", "session=abc; other=def"])

    def test_blank_line(self):
        self.assertIsNone(parse_line("   "))
        self.assertIsNone(parse_line(""))

    def test_comment_line(self):
        self.assertIsNone(parse_line("# this is a comment"))

    def test_case_insensitive_command(self):
        p = parse_line("SET TARGET https://example.test")
        self.assertEqual(p.command, "set")

    def test_unterminated_quote_raises(self):
        with self.assertRaises(ParseError):
            parse_line('set COOKIE "unterminated')

    def test_argstr(self):
        p = parse_line("set LEVEL 3")
        self.assertEqual(p.argstr, "LEVEL 3")


if __name__ == "__main__":
    unittest.main()
