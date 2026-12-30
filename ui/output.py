"""
Printing helpers used throughout the console: colored messages, tables,
and simple progress indicators. Kept free of external dependencies.
"""

import shutil
import sys
import threading
import time

from ui.colors import Colorizer


class Output:
    def __init__(self, colorizer: Colorizer = None):
        self.c = colorizer or Colorizer()
        self._spinner_thread = None
        self._spinner_stop = threading.Event()

    # -- basic message levels -------------------------------------------------
    def info(self, text: str):
        print(self.c.output(text))

    def title(self, text: str):
        print(self.c.title(f"\n== {text} =="))

    def success(self, text: str):
        print(self.c.success(f"[+] {text}"))

    def warning(self, text: str):
        print(self.c.warning(f"[!] {text}"))

    def error(self, text: str):
        print(self.c.error(f"[-] {text}"), file=sys.stderr)

    def dim(self, text: str):
        print(self.c.dim(text))

    def raw(self, text: str):
        print(text)

    # -- terminal geometry ------------------------------------------------
    def term_width(self) -> int:
        try:
            return shutil.get_terminal_size(fallback=(80, 24)).columns
        except Exception:
            return 80

    def rule(self, char: str = "-"):
        print(self.c.dim(char * self.term_width()))

    # -- tables -------------------------------------------------------------
    def table(self, headers, rows):
        widths = [len(str(h)) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                widths[i] = max(widths[i], len(str(cell)))

        def fmt_row(cells):
            return "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(cells))

        print(self.c.title(fmt_row(headers)))
        print(self.c.dim("  ".join("-" * w for w in widths)))
        for row in rows:
            print(self.c.output(fmt_row(row)))

    # -- progress -------------------------------------------------------------
    def start_spinner(self, message: str):
        """Starts a simple background spinner. Call stop_spinner() to end it."""
        if not sys.stdout.isatty():
            self.info(f"{message} ...")
            return
        self._spinner_stop.clear()
        frames = ["|", "/", "-", "\\"]

        def _spin():
            i = 0
            while not self._spinner_stop.is_set():
                frame = frames[i % len(frames)]
                sys.stdout.write(f"\r{self.c.dim(message)} {self.c.brand(frame)} ")
                sys.stdout.flush()
                i += 1
                time.sleep(0.1)
            sys.stdout.write("\r" + " " * (len(message) + 4) + "\r")
            sys.stdout.flush()

        self._spinner_thread = threading.Thread(target=_spin, daemon=True)
        self._spinner_thread.start()

    def stop_spinner(self):
        if self._spinner_thread:
            self._spinner_stop.set()
            self._spinner_thread.join(timeout=1)
            self._spinner_thread = None
