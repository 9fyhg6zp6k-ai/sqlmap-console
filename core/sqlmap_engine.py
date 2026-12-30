"""
SQLmap detection and invocation engine.

Finds the real, official sqlmap installation on the system (never
fabricates one) and wraps process_manager to run it with a validated
Configuration. Does not modify sqlmap's source or behavior.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from core.process_manager import ProcessManager, RunHandle, RunResult

COMMON_PATHS = [
    "/usr/bin/sqlmap",
    "/usr/local/bin/sqlmap",
    "/opt/sqlmap/sqlmap.py",
    "/usr/share/sqlmap/sqlmap.py",
    str(Path.home() / "sqlmap" / "sqlmap.py"),
    str(Path.home() / ".local" / "bin" / "sqlmap"),
]


@dataclass
class SqlmapInfo:
    found: bool
    path: Optional[str] = None
    version: Optional[str] = None
    invocation: Optional[list] = None  # e.g. ["python3", "/opt/sqlmap/sqlmap.py"]
    error: Optional[str] = None


class SqlmapEngine:
    def __init__(self, configured_path: Optional[str] = None):
        self.configured_path = configured_path
        self._info: Optional[SqlmapInfo] = None
        self.process_manager = ProcessManager()

    # -- detection ---------------------------------------------------------
    def detect(self, force: bool = False) -> SqlmapInfo:
        if self._info is not None and not force:
            return self._info

        candidates = []
        if self.configured_path:
            candidates.append(self.configured_path)

        on_path = shutil.which("sqlmap")
        if on_path:
            candidates.append(on_path)

        candidates.extend(COMMON_PATHS)

        for candidate in candidates:
            info = self._probe(candidate)
            if info.found:
                self._info = info
                return info

        self._info = SqlmapInfo(
            found=False,
            error=(
                "sqlmap was not found on this system. Checked PATH and common install "
                f"locations: {', '.join(COMMON_PATHS)}. Install sqlmap or set its path "
                "with: set SQLMAP_PATH /path/to/sqlmap"
            ),
        )
        return self._info

    def _probe(self, path: str) -> SqlmapInfo:
        path = os.path.expanduser(path)
        if not path:
            return SqlmapInfo(found=False)

        if path.endswith(".py"):
            if not os.path.isfile(path):
                return SqlmapInfo(found=False)
            invocation = [sys.executable, path]
        else:
            resolved = shutil.which(path) or (path if os.path.isfile(path) else None)
            if not resolved:
                return SqlmapInfo(found=False)
            if not os.access(resolved, os.X_OK):
                return SqlmapInfo(
                    found=False,
                    error=f"{resolved} exists but is not executable (check file permissions).",
                )
            invocation = [resolved]

        version = self._get_version(invocation)
        if version is None:
            return SqlmapInfo(
                found=False,
                error=f"Found a candidate at {path} but could not execute it to confirm it is sqlmap.",
            )

        return SqlmapInfo(found=True, path=path, version=version, invocation=invocation)

    def _get_version(self, invocation: list) -> Optional[str]:
        try:
            result = subprocess.run(
                invocation + ["--version"],
                capture_output=True, text=True, timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        combined = (result.stdout or "") + (result.stderr or "")
        match = re.search(r"(\d+\.\d+(?:\.\d+)*(?:[.\-#]\S*)?)", combined)
        if match:
            return match.group(1)
        # Some builds just print a banner without a parseable version;
        # still accept it as "found" if it responded without error.
        if result.returncode == 0 or "sqlmap" in combined.lower():
            return "unknown"
        return None

    # -- execution ---------------------------------------------------------
    def build_argv(self, config) -> list[str]:
        info = self.detect()
        if not info.found:
            raise RuntimeError(info.error or "sqlmap is not available.")
        return info.invocation + config.to_sqlmap_args()

    def run(self, config, on_line=None, handle: RunHandle = None, overall_timeout=None) -> RunResult:
        argv = self.build_argv(config)
        return self.process_manager.run(
            argv, overall_timeout=overall_timeout, on_line=on_line, handle=handle,
        )

    def check_update_hint(self, info: SqlmapInfo) -> Optional[str]:
        """
        Best-effort, offline hint about staleness. We never phone home;
        we just flag a very old-looking version string for the user to
        check manually (sqlmap itself has a --update flag).
        """
        if not info.found or not info.version or info.version == "unknown":
            return None
        match = re.match(r"(\d+)\.(\d+)", info.version)
        if not match:
            return None
        major, minor = int(match.group(1)), int(match.group(2))
        if major == 1 and minor < 5:
            return (
                f"Detected sqlmap version {info.version}, which looks old. "
                "Consider running 'sqlmap --update' outside this console."
            )
        return None
