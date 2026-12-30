"""
Command parsing for SQLMAP CONSOLE.

Tokenizes a raw input line using shell-like quoting rules (so values
like cookies or headers containing spaces can be quoted), and splits
it into (command, args) for dispatch.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass


class ParseError(Exception):
    pass


@dataclass
class ParsedCommand:
    raw: str
    command: str
    args: list[str]

    @property
    def argstr(self) -> str:
        return " ".join(self.args)


def parse_line(line: str) -> ParsedCommand | None:
    line = line.strip()
    if not line:
        return None
    if line.startswith("#"):
        return None  # comment line, e.g. in a `load`-ed script

    try:
        tokens = shlex.split(line, posix=True)
    except ValueError as e:
        raise ParseError(f"Could not parse command line ({e}). Check your quotes.")

    if not tokens:
        return None

    command = tokens[0].lower()
    args = tokens[1:]
    return ParsedCommand(raw=line, command=command, args=args)
