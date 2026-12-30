"""
Interactive console / REPL for SQLMAP CONSOLE.

This is the Metasploit-like command loop: it owns the current
Configuration, the currently `use`-d module, command history,
readline-based autocomplete, and dispatches every typed command to a
handler. All the "intelligence" (validation, diagnostics, reporting,
sessions) lives in core/* and modules/*; this file wires it together
and talks to the terminal.
"""

from __future__ import annotations

import atexit
import os
import shlex
import sys
import time
from pathlib import Path
from typing import Optional

try:
    import readline
    _HAS_READLINE = True
except ImportError:  # e.g. some minimal Windows builds
    _HAS_READLINE = False

from core.command_parser import parse_line, ParseError
from core.configuration import Configuration, ConfigValidationError, SCHEMA
from core.diagnostics import DiagnosticsEngine
from core.process_manager import RunHandle
from core.reporting import export_report
from core.sessions import SessionStore, SessionRecord
from core.sqlmap_engine import SqlmapEngine
from ui import banner
from ui.colors import Colorizer
from ui.output import Output

APP_VERSION = "1.0.0"

MODULE_REGISTRY = {}


def _register_modules():
    """Deferred import to avoid a circular import at module load time."""
    from modules.target import TargetModule
    from modules.request import RequestModule
    from modules.detection import DetectionModule
    from modules.database import DatabaseModule

    MODULE_REGISTRY.update({
        "target": TargetModule,
        "request": RequestModule,
        "detection": DetectionModule,
        "database": DatabaseModule,
    })


_register_modules()

COMMANDS_HELP = {
    "help": "Show this help, or help <command> for details on one command.",
    "banner": "Redisplay the SQLMAP CONSOLE banner.",
    "version": "Show SQLMAP CONSOLE and detected sqlmap versions.",
    "status": "Show a summary of current configuration and sqlmap availability.",
    "check": "Run safe pre-flight diagnostic checks (DNS, proxy, output dir, sqlmap presence).",
    "search": "search <keyword> -- search modules and options by keyword.",
    "info": "info [module] -- show details about a module (current module if omitted).",
    "use": "use <module> -- select a module (target, request, detection, database).",
    "show": "show options | show modules -- list current options or available modules.",
    "set": "set <OPTION> <value> -- configure an option. See 'show options'.",
    "unset": "unset <OPTION> -- revert an option to its default.",
    "run": "run [--timeout SECONDS] -- validate configuration and execute sqlmap.",
    "sessions": "sessions [-l|-i ID|-k ID|-e ID FORMAT] -- manage saved run sessions.",
    "back": "Leave the current module (return to the global context).",
    "history": "Show command history, or 'history -c' to clear it.",
    "save": "save [name] -- save current configuration as a named profile (or to config.json).",
    "load": "load [name] -- load a named configuration profile (or config.json).",
    "reset": "Reset the current configuration to defaults.",
    "clear": "Clear the terminal screen.",
    "exit": "Exit SQLMAP CONSOLE. ('quit' also works.)",
    "alias": "alias [name command...] -- define or list command aliases.",
}


class Console:
    def __init__(self, base_dir: Path, colorizer: Optional[Colorizer] = None):
        self.base_dir = Path(base_dir)
        self.data_dir = self.base_dir / "data"
        self.config_path = self.base_dir / "config" / "current.json"
        self.profiles_dir = self.data_dir / "profiles"
        self.history_path = self.data_dir / "console_history"

        self.colorizer = colorizer or Colorizer()
        self.output = Output(self.colorizer)

        self.config = Configuration.load(self.config_path)
        self.engine = SqlmapEngine(configured_path=self.config.sqlmap_path)
        self.diagnostics = DiagnosticsEngine()
        self.sessions = SessionStore(self.data_dir / "sessions")

        self.current_module_name: Optional[str] = None
        self.current_module = None
        self.aliases: dict[str, str] = {}
        self.running = True
        self._active_run_handle: Optional[RunHandle] = None

        self._setup_readline()

    # -- lifecycle -------------------------------------------------------
    def _setup_readline(self):
        if not _HAS_READLINE:
            return
        self.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            if self.history_path.exists():
                readline.read_history_file(str(self.history_path))
        except Exception:
            pass
        readline.set_history_length(2000)
        atexit.register(self._save_history)
        readline.set_completer(self._complete)
        readline.parse_and_bind("tab: complete")

    def _save_history(self):
        if not _HAS_READLINE:
            return
        try:
            readline.write_history_file(str(self.history_path))
        except Exception:
            pass

    def _complete(self, text, state):
        buffer = readline.get_line_buffer()
        parts = buffer.split()
        options = []
        if len(parts) <= 1 and not buffer.endswith(" "):
            options = list(COMMANDS_HELP.keys())
        elif parts and parts[0] in ("set", "unset") :
            options = list(SCHEMA.keys())
        elif parts and parts[0] == "use":
            options = list(MODULE_REGISTRY.keys())
        matches = [o for o in options if o.startswith(text)]
        try:
            return matches[state]
        except IndexError:
            return None

    # -- prompt / main loop ------------------------------------------------
    def prompt_text(self) -> str:
        mod = f"({self.current_module_name})" if self.current_module_name else ""
        return self.colorizer.prompt(f"sqlmap-console{mod} > ")

    def run_forever(self):
        self.output.raw(banner.render(self.colorizer))
        self._print_startup_notice()
        while self.running:
            try:
                line = input(self.prompt_text())
            except EOFError:
                self.output.raw("")
                break
            except KeyboardInterrupt:
                self.output.raw("")
                self.output.warning("Use 'exit' to quit.")
                continue
            self.dispatch(line)

    def _print_startup_notice(self):
        self.output.warning(
            "This console is for authorized security testing and controlled labs only. "
            "You are responsible for ensuring you have explicit permission to test any target."
        )

    # -- dispatch ---------------------------------------------------------
    def dispatch(self, line: str):
        try:
            parsed = parse_line(line)
        except ParseError as e:
            self.output.error(str(e))
            return
        if parsed is None:
            return

        command = self.aliases.get(parsed.command, parsed.command)
        # An alias may expand to a full command line, e.g. "quickcheck" -> "check".
        if command != parsed.command:
            try:
                parsed2 = parse_line(command)
            except ParseError as e:
                self.output.error(str(e))
                return
            if parsed2 is None:
                return
            parsed = parse_line(f"{parsed2.raw} {parsed.argstr}".strip())

        handler_name = f"cmd_{parsed.command}"
        handler = getattr(self, handler_name, None)
        if handler is None:
            self.output.error(f"Unknown command: {parsed.command!r}. Type 'help' for a list of commands.")
            return
        try:
            handler(parsed.args)
        except ConfigValidationError as e:
            self.output.error(str(e))
        except Exception as e:  # last-resort guard so a bad command never crashes the REPL
            self.output.error(f"Unexpected error running {parsed.command!r}: {e}")

    # -- commands ------------------------------------------------------------
    def cmd_help(self, args):
        if args:
            name = args[0].lower()
            text = COMMANDS_HELP.get(name)
            if text:
                self.output.info(f"{name}: {text}")
            else:
                self.output.warning(f"No help entry for {name!r}.")
            return
        self.output.title("Available commands")
        for name, text in COMMANDS_HELP.items():
            self.output.raw(f"  {self.colorizer.title(name.ljust(10))} {text}")

    def cmd_banner(self, args):
        self.output.raw(banner.render(self.colorizer))

    def cmd_version(self, args):
        info = self.engine.detect()
        self.output.info(f"SQLMAP CONSOLE version {APP_VERSION}")
        if info.found:
            self.output.info(f"sqlmap version  {info.version}  ({info.path})")
        else:
            self.output.warning(f"sqlmap not detected: {info.error}")

    def cmd_status(self, args):
        info = self.engine.detect()
        self.output.title("Status")
        self.output.info(f"Module in use      : {self.current_module_name or '(none)'}")
        self.output.info(f"TARGET              : {self.config.get('TARGET') or '-'}")
        self.output.info(f"REQUEST_FILE        : {self.config.get('REQUEST_FILE') or '-'}")
        self.output.info(f"Output directory    : {self.config.output_dir}")
        if info.found:
            self.output.success(f"sqlmap detected at {info.path} (version {info.version})")
            hint = self.engine.check_update_hint(info)
            if hint:
                self.output.warning(hint)
        else:
            self.output.error(f"sqlmap not available: {info.error}")
        runnable, blockers = self.config.is_runnable()
        if not runnable:
            for b in blockers:
                self.output.warning(b)

    def cmd_check(self, args):
        self.output.title("Pre-flight diagnostic checks")
        info = self.engine.detect()
        notes = self.diagnostics.preflight_checks(self.config, info)
        for note in notes:
            if "fail" in note.lower() or "not writable" in note.lower() or "not available" in note.lower():
                self.output.warning(note)
            else:
                self.output.success(note)

    def cmd_search(self, args):
        if not args:
            self.output.warning("Usage: search <keyword>")
            return
        keyword = args[0].lower()
        self.output.title(f"Search results for {keyword!r}")
        for mod_name, mod_cls in MODULE_REGISTRY.items():
            haystack = f"{mod_name} {mod_cls.description}".lower()
            if keyword in haystack:
                self.output.raw(f"  [module] {mod_name} - {mod_cls.description}")
        for opt_name, spec in SCHEMA.items():
            haystack = f"{opt_name} {spec.description}".lower()
            if keyword in haystack:
                self.output.raw(f"  [option] {opt_name} - {spec.description}")

    def cmd_info(self, args):
        name = args[0] if args else self.current_module_name
        if not name:
            self.output.warning("Usage: info <module> (or 'use' one first).")
            return
        mod_cls = MODULE_REGISTRY.get(name)
        if not mod_cls:
            self.output.error(f"Unknown module {name!r}. See 'show modules'.")
            return
        mod = mod_cls(self)
        self.output.raw(mod.help_text())

    def cmd_use(self, args):
        if not args:
            self.output.warning("Usage: use <module>. See 'show modules'.")
            return
        name = args[0].lower()
        mod_cls = MODULE_REGISTRY.get(name)
        if not mod_cls:
            self.output.error(f"Unknown module {name!r}. See 'show modules'.")
            return
        self.current_module_name = name
        self.current_module = mod_cls(self)
        self.output.success(f"Using module: {name}")

    def cmd_back(self, args):
        if self.current_module_name:
            self.output.info(f"Leaving module {self.current_module_name}.")
        self.current_module_name = None
        self.current_module = None

    def cmd_show(self, args):
        if not args or args[0] == "options":
            self._show_options()
        elif args[0] == "modules":
            self._show_modules()
        else:
            self.output.warning("Usage: show options | show modules")

    def _show_options(self):
        names = self.current_module.option_names if self.current_module else list(SCHEMA.keys())
        rows = [r for r in self.config.options_table() if r[0] in names]
        self.output.title(f"Options{' for module ' + self.current_module_name if self.current_module else ''}")
        self.output.table(
            ["Name", "Current", "Default", "Accepted", "Description"], rows,
        )
        warnings = self.config.compatibility_warnings()
        if warnings:
            self.output.title("Smart assistant notes")
            for w in warnings:
                self.output.warning(w)

    def _show_modules(self):
        self.output.title("Available modules")
        rows = [(name, cls.description) for name, cls in MODULE_REGISTRY.items()]
        self.output.table(["Name", "Description"], rows)

    def cmd_set(self, args):
        if len(args) < 2:
            self.output.warning("Usage: set <OPTION> <value>")
            return
        name, value = args[0], " ".join(args[1:])
        if name.upper() == "SQLMAP_PATH":
            self.config.sqlmap_path = value
            self.engine = SqlmapEngine(configured_path=value)
            self.output.success(f"SQLMAP_PATH => {value!r}")
            return
        if name.upper() == "OUTPUT_DIR":
            self.config.output_dir = value
            self.output.success(f"OUTPUT_DIR => {value!r}")
            return
        try:
            message = self.config.set(name, value)
            self.output.success(message)
        except ConfigValidationError as e:
            self.output.error(str(e))

    def cmd_unset(self, args):
        if not args:
            self.output.warning("Usage: unset <OPTION>")
            return
        try:
            message = self.config.unset(args[0])
            self.output.success(message)
        except ConfigValidationError as e:
            self.output.error(str(e))

    def cmd_run(self, args):
        timeout = None
        dry_run = False
        it = iter(args)
        for a in it:
            if a == "--timeout":
                try:
                    timeout = float(next(it))
                except (StopIteration, ValueError):
                    self.output.error("--timeout requires a numeric value.")
                    return
            elif a == "--dry-run":
                dry_run = True

        runnable, blockers = self.config.is_runnable()
        if not runnable:
            self.output.error("Cannot run: configuration is incomplete.")
            for b in blockers:
                self.output.error(f"  - {b}")
            return

        info = self.engine.detect()
        if not info.found:
            self.output.error(f"Cannot run: {info.error}")
            return

        try:
            argv = self.engine.build_argv(self.config)
        except RuntimeError as e:
            self.output.error(str(e))
            return

        preview = self.config.preview_command(info.invocation[-1] if info.invocation else "sqlmap")
        self.output.title("Command preview")
        self.output.info(preview)

        warnings = self.config.compatibility_warnings()
        if warnings:
            self.output.title("Smart assistant notes")
            for w in warnings:
                self.output.warning(w)

        if dry_run:
            self.output.info("(dry-run) Not executing.")
            return

        self.output.warning(
            "You are about to execute sqlmap against the configured target/request. "
            "Only proceed if you are authorized to test it."
        )
        confirm = input(self.colorizer.prompt("Type 'yes' to confirm execution: ")).strip().lower()
        if confirm != "yes":
            self.output.info("Execution cancelled.")
            return

        self._execute(argv, timeout)

    def _execute(self, argv, timeout):
        handle = RunHandle()
        self._active_run_handle = handle
        start = time.time()
        self.output.title("Running sqlmap")
        self.output.dim(" ".join(shlex.quote(a) for a in argv))
        try:
            result = self.engine.process_manager.run(argv, overall_timeout=timeout, handle=handle)
        finally:
            self._active_run_handle = None

        if result.error:
            self.output.error(result.error)
            return
        if result.cancelled:
            self.output.warning("Run was cancelled by user.")
        if result.timed_out:
            self.output.warning(f"Run exceeded the overall timeout ({timeout}s) and was terminated.")

        diagnosis = self.diagnostics.analyze_output(result.stdout_lines, result.stderr_lines)

        self.output.title("Result")
        if diagnosis.confirmed_vulnerable:
            self.output.success("sqlmap reported a confirmed injection point.")
        elif diagnosis.possible_false_negative:
            self.output.warning(
                "No injection confirmed. Output suggests this could be a false negative "
                "(e.g. WAF/IPS or filtering detected) rather than a proven-safe result."
            )
        else:
            self.output.info("Run completed. No injection confirmed in this output.")

        if diagnosis.matched:
            self.output.title("Diagnostics")
            for sig in diagnosis.matched:
                self.output.warning(sig.explanation)
                for cause in sig.likely_causes:
                    self.output.dim(f"    cause: {cause}")
                for fix in sig.recommended_fixes:
                    self.output.info(f"    fix:   {fix}")

        record = SessionRecord(
            id=self.sessions.new_id(self.config.get("TARGET")),
            created_at=time.strftime("%Y-%m-%d %H:%M:%S"),
            target=self.config.get("TARGET") or self.config.get("REQUEST_FILE"),
            config_snapshot=self.config.redacted_dict(),
            returncode=result.returncode,
            duration_seconds=round(result.duration_seconds, 2),
            stdout_tail=result.stdout_lines[-200:],
            stderr_tail=result.stderr_lines[-200:],
            confirmed_vulnerable=diagnosis.confirmed_vulnerable,
            possible_false_negative=diagnosis.possible_false_negative,
            diagnosis_summary=[s.explanation for s in diagnosis.matched],
        )
        path = self.sessions.save(record)
        self.output.dim(f"Session saved: {path}")

    def cmd_sessions(self, args):
        if not args or args[0] == "-l":
            rows = [
                (s["id"], s["target"], s["returncode"], s["confirmed_vulnerable"], s["duration_seconds"])
                for s in self.sessions.list()
            ]
            self.output.title("Sessions")
            if rows:
                self.output.table(["ID", "Target", "RC", "Vulnerable", "Duration(s)"], rows)
            else:
                self.output.info("No sessions yet.")
        elif args[0] == "-i" and len(args) > 1:
            self._show_session(args[1])
        elif args[0] == "-k" and len(args) > 1:
            ok = self.sessions.delete(args[1])
            if ok:
                self.output.success(f"Deleted session {args[1]}")
            else:
                self.output.error(f"No such session: {args[1]}")
        elif args[0] == "-e" and len(args) > 2:
            self._export_session(args[1], args[2])
        else:
            self.output.warning("Usage: sessions [-l | -i ID | -k ID | -e ID FORMAT]")

    def _show_session(self, session_id):
        try:
            data = self.sessions.load(session_id)
        except ValueError as e:
            self.output.error(str(e))
            return
        if not data:
            self.output.error(f"No such session: {session_id}")
            return
        self.output.title(f"Session {data.get('id')}")
        self.output.info(f"Target      : {data.get('target')}")
        self.output.info(f"Created at  : {data.get('created_at')}")
        self.output.info(f"Return code : {data.get('returncode')}")
        self.output.info(f"Vulnerable  : {data.get('confirmed_vulnerable')}")
        for note in data.get("diagnosis_summary", []):
            self.output.warning(note)

    def _export_session(self, session_id, fmt):
        try:
            data = self.sessions.load(session_id)
        except ValueError as e:
            self.output.error(str(e))
            return
        if not data:
            self.output.error(f"No such session: {session_id}")
            return
        out_path = self.data_dir / "reports" / f"{session_id}.{fmt.lower().lstrip('.')}"
        try:
            path = export_report(data, out_path, fmt, reveal_sensitive=False)
        except ValueError as e:
            self.output.error(str(e))
            return
        self.output.success(f"Report exported: {path}")

    def cmd_history(self, args):
        if not _HAS_READLINE:
            self.output.warning("readline is not available; history is not tracked in this environment.")
            return
        if args and args[0] == "-c":
            readline.clear_history()
            self.output.success("History cleared.")
            return
        n = readline.get_current_history_length()
        for i in range(1, n + 1):
            self.output.raw(f"  {i}  {readline.get_history_item(i)}")

    def cmd_save(self, args):
        if args:
            name = args[0]
            self.profiles_dir.mkdir(parents=True, exist_ok=True)
            path = self.profiles_dir / f"{name}.json"
            import json
            path.write_text(json.dumps(self.config.to_dict(), indent=2))
            self.output.success(f"Profile saved: {path}")
        else:
            self.config.save()
            self.output.success(f"Configuration saved: {self.config.config_path}")

    def cmd_load(self, args):
        if args:
            name = args[0]
            path = self.profiles_dir / f"{name}.json"
            if not path.exists():
                self.output.error(f"No such profile: {name}")
                return
            import json
            data = json.loads(path.read_text())
            self.config = Configuration.from_dict(self.config_path, data)
            self.engine = SqlmapEngine(configured_path=self.config.sqlmap_path)
            self.output.success(f"Profile loaded: {name}")
        else:
            self.config = Configuration.load(self.config_path)
            self.engine = SqlmapEngine(configured_path=self.config.sqlmap_path)
            self.output.success("Configuration reloaded from disk.")

    def cmd_reset(self, args):
        self.config.reset()
        self.output.success("Configuration reset to defaults.")

    def cmd_clear(self, args):
        os.system("clear" if os.name != "nt" else "cls")

    def cmd_alias(self, args):
        if not args:
            self.output.title("Aliases")
            for k, v in self.aliases.items():
                self.output.raw(f"  {k} -> {v}")
            return
        if len(args) == 1:
            self.output.warning("Usage: alias <name> <command...>")
            return
        name, command = args[0], " ".join(args[1:])
        self.aliases[name] = command
        self.output.success(f"Alias set: {name} -> {command}")

    def cmd_exit(self, args):
        self.running = False

    def cmd_quit(self, args):
        self.cmd_exit(args)
