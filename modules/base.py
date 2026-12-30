"""
Base class for SQLMAP CONSOLE modules.

Mirrors Metasploit's module concept: each module groups a set of
related options, knows how to validate just its own slice of the
configuration, and can run its own focused logic. `use <module>`
in the console selects one as current; `show options` then shows
only that module's relevant options (plus always-available globals).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


class ModuleError(Exception):
    pass


class BaseModule:
    name: str = "base"
    description: str = "Base module."
    # Names of Configuration.SCHEMA options this module is primarily about.
    option_names: list[str] = []

    def __init__(self, console):
        self.console = console  # back-reference, for config/output/engine access

    @property
    def config(self):
        return self.console.config

    @property
    def output(self):
        return self.console.output

    def help_text(self) -> str:
        lines = [f"Module: {self.name}", self.description, "", "Relevant options:"]
        for name in self.option_names:
            spec = self.console.config.__class__.__dict__  # placeholder, real lookup below
        from core.configuration import SCHEMA
        for name in self.option_names:
            spec = SCHEMA.get(name)
            if spec:
                lines.append(f"  {name:<14} {spec.description}")
        return "\n".join(lines)

    def validate(self) -> list[str]:
        """Returns a list of problems specific to this module's scope (empty if OK)."""
        return []

    def run(self, *args, **kwargs):
        """Module-specific execution logic. Overridden by subclasses."""
        raise NotImplementedError
