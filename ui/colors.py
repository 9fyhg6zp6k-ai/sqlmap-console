"""
ANSI color palette for SQLMAP CONSOLE.

Uses raw ANSI escape codes (stdlib only, no external dependency like
colorama) since the target platforms are Linux terminals (Debian,
Kali, Ubuntu) which support ANSI natively. Colors degrade gracefully
when NO_COLOR is set or output is not a TTY (see ui/output.py).
"""

import os
import sys


class Palette:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    # Background
    BG_BLACK = "\033[40m"

    # Foreground - core brand colors
    NEON_PINK = "\033[38;5;198m"
    CYAN = "\033[38;5;51m"
    GREEN = "\033[38;5;46m"
    YELLOW = "\033[38;5;226m"
    RED = "\033[38;5;196m"
    WHITE = "\033[97m"
    GRAY = "\033[38;5;245m"


def supports_color() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("SQLMAP_CONSOLE_FORCE_COLOR") == "1":
        return True
    return sys.stdout.isatty()


class Colorizer:
    """Wraps text in ANSI codes only when color output is appropriate."""

    def __init__(self, enabled: bool = None):
        self.enabled = supports_color() if enabled is None else enabled

    def _wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"{code}{text}{Palette.RESET}"

    def brand(self, text: str) -> str:
        return self._wrap(Palette.NEON_PINK + Palette.BOLD, text)

    def title(self, text: str) -> str:
        return self._wrap(Palette.CYAN + Palette.BOLD, text)

    def success(self, text: str) -> str:
        return self._wrap(Palette.GREEN, text)

    def warning(self, text: str) -> str:
        return self._wrap(Palette.YELLOW, text)

    def error(self, text: str) -> str:
        return self._wrap(Palette.RED, text)

    def output(self, text: str) -> str:
        return self._wrap(Palette.WHITE, text)

    def dim(self, text: str) -> str:
        return self._wrap(Palette.GRAY, text)

    def prompt(self, text: str) -> str:
        return self._wrap(Palette.NEON_PINK + Palette.BOLD, text)
