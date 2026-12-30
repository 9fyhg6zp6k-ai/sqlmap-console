# SQLMAP CONSOLE

An interactive, Metasploit-style operator console for driving the official
[sqlmap](https://github.com/sqlmapproject/sqlmap) tool: persistent
configuration, a module system, intelligent error diagnostics, session
history, and TXT/JSON/HTML reporting -- all built on the Python standard
library.

**For authorized security testing and controlled lab environments only.**
This tool does not implement exploitation logic itself; it is an operator
console around the real, unmodified `sqlmap` binary.

## Requirements

- Python 3.9+
- Linux (tested against Debian/Kali/Ubuntu-style environments)
- An installed copy of [sqlmap](https://github.com/sqlmapproject/sqlmap)
  (either on your `PATH`, in a common install location, or pointed to
  explicitly -- see below)
- No root privileges needed for ordinary operation

No third-party Python packages are required (see `requirements.txt`).

## Installation

```bash
git clone <this project> sqlmap-console
cd sqlmap-console
# make sure sqlmap is installed, e.g.:
#   sudo apt install sqlmap        (Debian/Kali/Ubuntu)
# or clone it yourself and point SQLMAP_PATH at sqlmap.py (see below)
python3 main.py
```

If sqlmap isn't auto-detected (it checks `PATH` and a handful of common
install locations), point the console at it directly from inside the
console:

```
sqlmap-console > set SQLMAP_PATH /opt/sqlmap/sqlmap.py
```

This is saved in your configuration, so you only need to do it once.

## Quick start

```
sqlmap-console > check
sqlmap-console > set TARGET https://example.test/item?id=1
sqlmap-console > show options
sqlmap-console > set TECHNIQUE BEUST
sqlmap-console > set LEVEL 2
sqlmap-console > run
```

`run` always shows you the exact command it's about to execute, lists any
configuration warnings from the smart assistant, and requires you to type
`yes` to confirm before anything is actually launched. Use `run --dry-run`
to see the preview without the confirmation prompt, or `run --timeout 120`
to cap the overall run at 120 seconds.

## Command reference

| Command | Purpose |
|---|---|
| `help [cmd]` | List commands, or show detail on one |
| `banner` | Redisplay the ASCII banner |
| `version` | Show console + detected sqlmap version |
| `status` | Summary of current config and sqlmap availability |
| `check` | Safe pre-flight checks: DNS, proxy reachability, output dir, sqlmap presence |
| `search <kw>` | Search modules/options by keyword |
| `info [module]` | Help for a module |
| `use <module>` | Select a module: `target`, `request`, `detection`, `database` |
| `back` | Leave the current module |
| `show options` / `show modules` | List options (scoped to current module) or modules |
| `set OPTION value` | Configure an option (validated; see below) |
| `unset OPTION` | Revert an option to its default |
| `run [--timeout N] [--dry-run]` | Validate + execute, with confirmation |
| `sessions [-l \| -i ID \| -k ID \| -e ID FORMAT]` | List / inspect / delete / export sessions |
| `history [-c]` | Show or clear command history |
| `save [name]` | Save current config to disk, or as a named profile |
| `load [name]` | Reload config from disk, or load a named profile |
| `reset` | Reset configuration to defaults |
| `alias name command...` | Define a command alias |
| `clear` | Clear the screen |
| `exit` / `quit` | Quit |

Two pseudo-options are handled outside the main schema: `set SQLMAP_PATH
<path>` and `set OUTPUT_DIR <path>`.

## Supported sqlmap options

`TARGET`, `REQUEST_FILE`, `METHOD`, `DATA`, `COOKIE`, `HEADERS`,
`USER_AGENT`, `RANDOM_AGENT`, `PROXY`, `AUTH_TYPE`, `AUTH_CRED`, `DBMS`,
`TECHNIQUE`, `LEVEL`, `RISK`, `THREADS`, `TIMEOUT`, `RETRIES`, `BATCH`,
`TAMPER`, `VERBOSITY`, `FLUSH_SESSION`. Run `show options` for live
descriptions, defaults, and accepted values; the configuration manager
(`core/configuration.py`) is the single source of truth for all of this
and never silently drops an invalid value -- `set` either succeeds or
raises a clear validation error, and the old value is kept.

## Diagnostics

Every `run` captures sqlmap's stdout/stderr and runs it through a
structured error-signature database (`core/diagnostics.py`) that
recognizes things like connection refusals, DNS failures, proxy errors,
missing/non-injectable parameters, WAF/IPS detection, permission errors on
the output directory, and incompatible Python/sqlmap versions -- each with
an explanation, likely causes, and recommended fixes. It also
distinguishes a **confirmed** injection ("is vulnerable", "the back-end
DBMS is ...") from a **possible false negative** (e.g. a WAF was detected,
or the result is merely "not confirmed," which is not the same as "proven
safe").

`check` runs the same engine's safe pre-flight checks -- DNS resolution of
the target host, TCP reachability of a configured proxy, output directory
writability, and sqlmap presence -- without ever invoking sqlmap itself.

## Sessions and reporting

Every `run` is saved as a session record under `data/sessions/` (target,
configuration used, exit code, diagnosis, and a tail of stdout/stderr).
`sessions -l` lists them, `-i ID` inspects one, `-k ID` deletes one, and
`-e ID FORMAT` exports a TXT/JSON/HTML report to `data/reports/`.

Cookies and auth credentials are redacted (`<redacted>`) in both the
in-memory `show options` display and in exported reports by default --
`core/reporting.export_report(..., reveal_sensitive=True)` is available if
you explicitly need the unredacted version, but nothing in the console UI
currently exposes that flag, by design.

## Safety design

- `run` always prints the full command before doing anything, surfaces
  any configuration warnings, and requires explicit `yes` confirmation.
- Dumping, exploitation chains, and other destructive/invasive operations
  are not implemented -- this is an operator console, not an auto-pwn
  tool. Risk/level tuning is exposed, but choosing them is left to you.
- No WAF/filter bypass tamper script is ever chosen automatically; you
  must `set TAMPER ...` yourself.
- All process execution uses argument arrays via `subprocess.Popen`,
  never a shell string -- see `core/process_manager.py` and
  `Configuration.to_sqlmap_args()`.

## Project structure

```
sqlmap-console/
├── main.py
├── requirements.txt
├── config/defaults.json
├── core/
│   ├── console.py          interactive REPL / command dispatch
│   ├── command_parser.py   line tokenizing
│   ├── sqlmap_engine.py    sqlmap detection + invocation
│   ├── configuration.py    option schema, validation, persistence
│   ├── diagnostics.py      error database + safe pre-flight checks
│   ├── sessions.py         session persistence
│   ├── process_manager.py  safe subprocess execution, cancellation, timeouts
│   └── reporting.py        TXT/JSON/HTML report rendering
├── modules/                target / request / detection / database modules
├── ui/                     banner, colors, table/line output helpers
├── tests/                  unit tests (mocked sqlmap/process, no network)
└── data/                   sessions, reports, profiles, history (created at runtime)
```

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

All 63 tests pass in this environment and use mocked subprocesses (a tiny
`python3 -c "..."` stand-in) for process-manager/sqlmap-detection tests,
so no real sqlmap binary or network target is touched by the test suite.

## Known limitations (stated up front, not hidden)

- **Autocomplete / history** depend on `readline`, which is unavailable or
  inert on some platforms (and in non-interactive/piped stdin, as in a
  CI harness) -- the console degrades gracefully (falls back to no
  history) rather than failing.
- **Terminal resize** is handled by recomputing widths/wrapping on each
  print call (via `shutil.get_terminal_size`); there's no live SIGWINCH
  redraw of content already on screen, which is consistent with a
  line-based REPL rather than a full-screen TUI.
- **Configuration comparison / import-export beyond named profiles** is
  intentionally minimal: `save <name>` / `load <name>` give you named
  profiles and `save` with no name persists the working config; a dedicated
  diff view between two saved profiles is not implemented.
- **"Searchable" command history** currently means `history` (list) /
  `history -c` (clear) plus your shell's own reverse-search via readline
  (Ctrl+R) when readline is available; there's no separate in-app filter
  command.
- This console was validated against a **mocked** sqlmap executable in
  this environment (no real sqlmap/network access here); you should run
  it against your real sqlmap installation before relying on it, though
  the detection, argument-building, process management, and diagnostics
  layers are exercised directly by the test suite regardless.
