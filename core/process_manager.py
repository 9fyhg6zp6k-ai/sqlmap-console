"""
Process manager for SQLMAP CONSOLE.

Responsible for actually launching the sqlmap process safely:
  * Always uses an argument array (list[str]) -- never shell=True,
    never string concatenation of untrusted input.
  * Streams stdout/stderr line-by-line in real time.
  * Supports Ctrl+C -> graceful termination (SIGINT -> SIGTERM -> SIGKILL).
  * Supports an overall timeout (separate from sqlmap's own --timeout,
    which only applies to individual HTTP requests).
  * Supports programmatic cancellation (for a future non-interactive/
    scripted mode) via RunHandle.cancel().
  * Never leaves orphaned child processes: on exit we always wait() or
    kill() the child and close its pipes.
"""

from __future__ import annotations

import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass
class RunResult:
    returncode: Optional[int]
    stdout_lines: list[str] = field(default_factory=list)
    stderr_lines: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0
    timed_out: bool = False
    cancelled: bool = False
    error: Optional[str] = None  # e.g. "binary not found"


class RunHandle:
    """Handle to a running sqlmap process, usable for cooperative cancellation."""

    def __init__(self):
        self._cancel_event = threading.Event()
        self.process: Optional[subprocess.Popen] = None

    def cancel(self):
        self._cancel_event.set()
        self._terminate_process()

    def _terminate_process(self):
        proc = self.process
        if proc is None or proc.poll() is not None:
            return
        try:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=3)
                return
            except subprocess.TimeoutExpired:
                pass
            proc.terminate()
            try:
                proc.wait(timeout=3)
                return
            except subprocess.TimeoutExpired:
                pass
            proc.kill()
            proc.wait(timeout=3)
        except Exception:
            pass

    @property
    def cancelled(self) -> bool:
        return self._cancel_event.is_set()


class ProcessManager:
    def __init__(self, output=None):
        self.output = output  # ui.output.Output, optional (for live streaming)

    def run(
        self,
        argv: list[str],
        overall_timeout: Optional[float] = None,
        on_line: Optional[Callable[[str, str], None]] = None,
        handle: Optional[RunHandle] = None,
    ) -> RunResult:
        """
        Runs `argv` (already a safe list of arguments), streaming output.

        on_line(stream_name, line) is called for every line of stdout/stderr
        as it arrives ("stdout" or "stderr"). If omitted and self.output is
        set, lines are printed directly.
        """
        handle = handle or RunHandle()
        stdout_lines: list[str] = []
        stderr_lines: list[str] = []
        start = time.monotonic()

        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                universal_newlines=True,
            )
        except FileNotFoundError as e:
            return RunResult(
                returncode=None, error=f"Executable not found: {e}",
            )
        except PermissionError as e:
            return RunResult(
                returncode=None, error=f"Permission denied launching process: {e}",
            )
        except OSError as e:
            return RunResult(returncode=None, error=f"Failed to launch process: {e}")

        handle.process = proc

        def _pump(stream, sink, name):
            try:
                for line in iter(stream.readline, ""):
                    if line == "":
                        break
                    line = line.rstrip("\n")
                    sink.append(line)
                    if on_line:
                        on_line(name, line)
                    elif self.output:
                        if name == "stderr":
                            self.output.dim(line)
                        else:
                            self.output.info(line)
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        t_out = threading.Thread(target=_pump, args=(proc.stdout, stdout_lines, "stdout"), daemon=True)
        t_err = threading.Thread(target=_pump, args=(proc.stderr, stderr_lines, "stderr"), daemon=True)
        t_out.start()
        t_err.start()

        timed_out = False
        try:
            proc.wait(timeout=overall_timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            handle._terminate_process()
        except KeyboardInterrupt:
            handle.cancel()
            t_out.join(timeout=2)
            t_err.join(timeout=2)
            duration = time.monotonic() - start
            return RunResult(
                returncode=proc.poll(),
                stdout_lines=stdout_lines,
                stderr_lines=stderr_lines,
                duration_seconds=duration,
                cancelled=True,
            )

        t_out.join(timeout=5)
        t_err.join(timeout=5)

        # Ensure no orphaned process remains.
        if proc.poll() is None:
            handle._terminate_process()

        duration = time.monotonic() - start
        return RunResult(
            returncode=proc.returncode,
            stdout_lines=stdout_lines,
            stderr_lines=stderr_lines,
            duration_seconds=duration,
            timed_out=timed_out,
            cancelled=handle.cancelled,
        )
