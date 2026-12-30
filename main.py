#!/usr/bin/env python3
"""
SQLMAP CONSOLE -- entry point.

Usage:
    python3 main.py

For authorized security testing and controlled labs only.
"""

from __future__ import annotations

import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from core.console import Console  # noqa: E402


def main():
    console = Console(base_dir=BASE_DIR)
    try:
        console.run_forever()
    except KeyboardInterrupt:
        print()
    finally:
        console.config.save()
    return 0


if __name__ == "__main__":
    sys.exit(main())
