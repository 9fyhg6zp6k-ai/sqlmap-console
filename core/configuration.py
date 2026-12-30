"""
Configuration manager for SQLMAP CONSOLE.

Holds the schema for every supported SQLmap option (description,
default, accepted values/type, validation rule) and the current
in-memory configuration. Mirrors Metasploit's "show options" / "set" /
"unset" workflow.

Design notes:
  * Nothing here calls sqlmap or touches the network.
  * validate() never silently drops a value: on failure it raises
    ConfigValidationError with a human explanation.
  * Compatibility checks (e.g. DATA requires METHOD=POST) live in
    compatibility_warnings(), separate from per-field validation, so
    the smart assistant (core/diagnostics.py) can surface them without
    blocking `set`.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse


class ConfigValidationError(Exception):
    pass


_URL_RE = re.compile(r"^https?://", re.IGNORECASE)


def _validate_url(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigValidationError("TARGET must be a non-empty URL string.")
    value = value.strip()
    if not _URL_RE.match(value):
        raise ConfigValidationError(
            "TARGET must start with http:// or https:// "
            f"(got: {value!r})."
        )
    parsed = urlparse(value)
    if not parsed.netloc:
        raise ConfigValidationError(f"TARGET does not look like a valid URL: {value!r}")
    return value


def _validate_method(value: str) -> str:
    value = str(value).strip().upper()
    allowed = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"}
    if value not in allowed:
        raise ConfigValidationError(
            f"METHOD must be one of {sorted(allowed)} (got: {value!r})."
        )
    return value


def _validate_technique(value: str) -> str:
    value = str(value).strip().upper()
    allowed_letters = set("BEUSTQ")  # Boolean, Error, Union, Stacked, Time, Inline Query
    if not value or any(ch not in allowed_letters for ch in value):
        raise ConfigValidationError(
            "TECHNIQUE must only contain letters from B,E,U,S,T,Q "
            f"(got: {value!r}). Example: BEUST"
        )
    return value


def _validate_int_range(name: str, lo: int, hi: int) -> Callable[[Any], int]:
    def _v(value: Any) -> int:
        try:
            ivalue = int(value)
        except (TypeError, ValueError):
            raise ConfigValidationError(f"{name} must be an integer.")
        if not (lo <= ivalue <= hi):
            raise ConfigValidationError(f"{name} must be between {lo} and {hi} (got: {ivalue}).")
        return ivalue

    return _v


def _validate_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "on", "yes"):
            return True
        if low in ("false", "0", "off", "no"):
            return False
    raise ConfigValidationError(f"Expected a boolean (true/false), got: {value!r}")


def _validate_proxy(value: str) -> str:
    value = str(value).strip()
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https", "socks4", "socks5") or not parsed.netloc:
        raise ConfigValidationError(
            "PROXY must be a URL like http://host:port or socks5://host:port "
            f"(got: {value!r})."
        )
    return value


def _validate_dbms(value: str) -> str:
    allowed = {
        "mysql", "oracle", "postgresql", "mssql", "sqlite", "access",
        "firebird", "maxdb", "sybase", "db2", "hsqldb", "informix",
    }
    low = str(value).strip().lower()
    if low not in allowed:
        raise ConfigValidationError(
            f"DBMS must be one of {sorted(allowed)} (got: {value!r})."
        )
    return low


def _validate_nonempty_str(name: str) -> Callable[[Any], str]:
    def _v(value: Any) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ConfigValidationError(f"{name} must be a non-empty string.")
        return value.strip()

    return _v


def _validate_path_exists(name: str) -> Callable[[Any], str]:
    def _v(value: Any) -> str:
        value = str(value).strip()
        if not value:
            raise ConfigValidationError(f"{name} must be a non-empty path.")
        if not os.path.isfile(value):
            raise ConfigValidationError(f"{name} points to a file that does not exist: {value!r}")
        return value

    return _v


def _validate_tamper(value: str) -> str:
    # Comma-separated list of tamper script names; sqlmap validates
    # existence itself at runtime, but we sanity-check the syntax here.
    value = str(value).strip()
    if not value:
        raise ConfigValidationError("TAMPER must be a non-empty, comma-separated list.")
    parts = [p.strip() for p in value.split(",")]
    if any(not p or not re.match(r"^[A-Za-z0-9_]+$", p) for p in parts):
        raise ConfigValidationError(
            "TAMPER names must be comma-separated identifiers, e.g. space2comment,charencode "
            f"(got: {value!r})."
        )
    return ",".join(parts)


@dataclass
class OptionSpec:
    name: str
    description: str
    default: Any
    accepted: str  # human-readable description of accepted values
    validator: Optional[Callable[[Any], Any]] = None
    sqlmap_flag: Optional[str] = None  # how it maps to a sqlmap CLI flag
    requires: Optional[list] = field(default_factory=list)  # other options this depends on
    sensitive: bool = False  # redact in reports/exports unless explicitly requested


# The authoritative schema. Order matters for `show options` display.
SCHEMA: dict[str, OptionSpec] = {
    "TARGET": OptionSpec(
        "TARGET", "Target URL to test, including the vulnerable parameter.",
        None, "http(s):// URL", _validate_url, "-u",
    ),
    "REQUEST_FILE": OptionSpec(
        "REQUEST_FILE", "Path to a captured HTTP request file (Burp-style) to load instead of TARGET.",
        None, "existing file path", _validate_path_exists("REQUEST_FILE"), "-r",
    ),
    "METHOD": OptionSpec(
        "METHOD", "HTTP method used for the request.",
        "GET", "GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH", _validate_method, "--method",
    ),
    "DATA": OptionSpec(
        "DATA", "POST body data (e.g. 'id=1&name=test').",
        None, "string", _validate_nonempty_str("DATA"), "--data", requires=[],
    ),
    "COOKIE": OptionSpec(
        "COOKIE", "HTTP Cookie header value to send with every request.",
        None, "string", _validate_nonempty_str("COOKIE"), "--cookie", sensitive=True,
    ),
    "HEADERS": OptionSpec(
        "HEADERS", "Extra HTTP headers, one per line (use \\n to separate).",
        None, "string", _validate_nonempty_str("HEADERS"), "--headers",
    ),
    "USER_AGENT": OptionSpec(
        "USER_AGENT", "Custom User-Agent header.",
        None, "string", _validate_nonempty_str("USER_AGENT"), "--user-agent",
    ),
    "RANDOM_AGENT": OptionSpec(
        "RANDOM_AGENT", "Use a randomly selected User-Agent for every request.",
        False, "true|false", _validate_bool, "--random-agent",
    ),
    "PROXY": OptionSpec(
        "PROXY", "Proxy to route requests through.",
        None, "http(s)://host:port or socks4/5://host:port", _validate_proxy, "--proxy",
    ),
    "AUTH_TYPE": OptionSpec(
        "AUTH_TYPE", "HTTP authentication type.",
        None, "Basic|Digest|NTLM|PKI",
        lambda v: v if str(v).strip().title().split()[0] in
        ("Basic", "Digest", "Ntlm", "Pki") else (_ for _ in ()).throw(
            ConfigValidationError("AUTH_TYPE must be one of Basic, Digest, NTLM, PKI.")
        ),
        "--auth-type", requires=["AUTH_CRED"],
    ),
    "AUTH_CRED": OptionSpec(
        "AUTH_CRED", "HTTP authentication credentials, as 'user:pass'.",
        None, "user:pass", _validate_nonempty_str("AUTH_CRED"), "--auth-cred",
        requires=["AUTH_TYPE"], sensitive=True,
    ),
    "DBMS": OptionSpec(
        "DBMS", "Force back-end DBMS instead of letting sqlmap fingerprint it.",
        None, "mysql|oracle|postgresql|mssql|sqlite|access|firebird|maxdb|sybase|db2|hsqldb|informix",
        _validate_dbms, "--dbms",
    ),
    "TECHNIQUE": OptionSpec(
        "TECHNIQUE", "SQL injection techniques to test, by letter: "
        "B=Boolean, E=Error, U=Union, S=Stacked, T=Time, Q=Inline query.",
        "BEUST", "letters from BEUSTQ", _validate_technique, "--technique",
    ),
    "LEVEL": OptionSpec(
        "LEVEL", "Level of tests to perform (more = more thorough, slower, noisier).",
        1, "1-5", _validate_int_range("LEVEL", 1, 5), "--level",
    ),
    "RISK": OptionSpec(
        "RISK", "Risk of tests to perform (higher risk may include heavier payloads).",
        1, "1-3", _validate_int_range("RISK", 1, 3), "--risk",
    ),
    "THREADS": OptionSpec(
        "THREADS", "Max number of concurrent HTTP requests.",
        1, "1-10", _validate_int_range("THREADS", 1, 10), "--threads",
    ),
    "TIMEOUT": OptionSpec(
        "TIMEOUT", "Seconds to wait before considering a request timed out.",
        30, "1-3600", _validate_int_range("TIMEOUT", 1, 3600), "--timeout",
    ),
    "RETRIES": OptionSpec(
        "RETRIES", "Retries when a connection times out.",
        3, "0-10", _validate_int_range("RETRIES", 0, 10), "--retries",
    ),
    "BATCH": OptionSpec(
        "BATCH", "Never ask for user input; use sqlmap's default answers.",
        True, "true|false", _validate_bool, "--batch",
    ),
    "TAMPER": OptionSpec(
        "TAMPER", "Comma-separated tamper script names to bypass filters/WAFs.",
        None, "comma-separated identifiers", _validate_tamper, "--tamper",
    ),
    "VERBOSITY": OptionSpec(
        "VERBOSITY", "sqlmap console verbosity level.",
        1, "0-6", _validate_int_range("VERBOSITY", 0, 6), "-v",
    ),
    "FLUSH_SESSION": OptionSpec(
        "FLUSH_SESSION", "Flush any existing sqlmap session for this target before running.",
        False, "true|false", _validate_bool, "--flush-session",
    ),
}

MUTUALLY_EXCLUSIVE = [("TARGET", "REQUEST_FILE")]


class Configuration:
    """Current working configuration plus load/save persistence."""

    def __init__(self, config_path: Path):
        self.config_path = Path(config_path)
        self.sqlmap_path: Optional[str] = None
        self.output_dir: str = "./data/output"
        self.values: dict[str, Any] = {
            name: spec.default for name, spec in SCHEMA.items()
        }

    # -- core get/set ---------------------------------------------------------
    def set(self, name: str, raw_value: str) -> str:
        name = name.strip().upper()
        if name not in SCHEMA:
            raise ConfigValidationError(
                f"Unknown option {name!r}. Use 'show options' to see available options."
            )
        spec = SCHEMA[name]
        value = spec.validator(raw_value) if spec.validator else raw_value
        self.values[name] = value
        return f"{name} => {self._display(name, value)}"

    def unset(self, name: str) -> str:
        name = name.strip().upper()
        if name not in SCHEMA:
            raise ConfigValidationError(f"Unknown option {name!r}.")
        self.values[name] = SCHEMA[name].default
        return f"{name} unset (reverted to default: {SCHEMA[name].default!r})"

    def get(self, name: str) -> Any:
        return self.values.get(name.strip().upper())

    def _display(self, name: str, value: Any) -> str:
        if SCHEMA[name].sensitive and value:
            return "<redacted>"
        return repr(value)

    # -- display ---------------------------------------------------------
    def options_table(self) -> list[tuple]:
        rows = []
        for name, spec in SCHEMA.items():
            current = self.values.get(name)
            display_value = self._display(name, current) if current not in (None, "") else "-"
            rows.append((name, display_value, repr(spec.default), spec.accepted, spec.description))
        return rows

    # -- compatibility / smart checks -----------------------------------------
    def compatibility_warnings(self) -> list[str]:
        """Non-fatal warnings surfaced by the smart configuration assistant."""
        warnings = []
        v = self.values

        if v.get("TARGET") and v.get("REQUEST_FILE"):
            warnings.append(
                "Both TARGET and REQUEST_FILE are set; sqlmap will prefer REQUEST_FILE. "
                "Unset one to avoid ambiguity."
            )
        if v.get("METHOD") == "POST" and not v.get("DATA") and not v.get("REQUEST_FILE"):
            warnings.append(
                "METHOD is POST but DATA is empty and no REQUEST_FILE is set. "
                "sqlmap needs POST body data to test POST parameters."
            )
        if v.get("DATA") and v.get("METHOD") == "GET":
            warnings.append(
                "DATA is set but METHOD is GET. sqlmap will likely still POST because DATA implies it, "
                "but set METHOD=POST explicitly to be unambiguous."
            )
        if v.get("AUTH_TYPE") and not v.get("AUTH_CRED"):
            warnings.append("AUTH_TYPE is set but AUTH_CRED is empty; authentication will fail.")
        if v.get("AUTH_CRED") and not v.get("AUTH_TYPE"):
            warnings.append("AUTH_CRED is set but AUTH_TYPE is empty; sqlmap will not know which scheme to use.")
        if v.get("RISK", 1) >= 3:
            warnings.append(
                "RISK=3 includes heavier payloads (e.g. time-based and OR-based). "
                "Confirm this target and scope are authorized for higher-impact testing."
            )
        if not v.get("TARGET") and not v.get("REQUEST_FILE"):
            warnings.append("Neither TARGET nor REQUEST_FILE is set. Set one before running.")
        return warnings

    def is_runnable(self) -> tuple[bool, list[str]]:
        """Hard blockers (missing required info) vs. compatibility_warnings (soft)."""
        blockers = []
        if not self.values.get("TARGET") and not self.values.get("REQUEST_FILE"):
            blockers.append("No TARGET or REQUEST_FILE configured.")
        return (len(blockers) == 0, blockers)

    # -- command-line construction --------------------------------------
    def to_sqlmap_args(self) -> list[str]:
        """Builds the sqlmap argument array. Never shells out to a string."""
        args: list[str] = []
        v = self.values

        if v.get("REQUEST_FILE"):
            args += ["-r", v["REQUEST_FILE"]]
        elif v.get("TARGET"):
            args += ["-u", v["TARGET"]]

        if v.get("DATA"):
            args += ["--data", v["DATA"]]
        if v.get("METHOD") and v.get("METHOD") != "GET":
            args += ["--method", v["METHOD"]]
        if v.get("COOKIE"):
            args += ["--cookie", v["COOKIE"]]
        if v.get("HEADERS"):
            args += ["--headers", v["HEADERS"]]
        if v.get("USER_AGENT"):
            args += ["--user-agent", v["USER_AGENT"]]
        if v.get("RANDOM_AGENT"):
            args += ["--random-agent"]
        if v.get("PROXY"):
            args += ["--proxy", v["PROXY"]]
        if v.get("AUTH_TYPE") and v.get("AUTH_CRED"):
            args += ["--auth-type", v["AUTH_TYPE"], "--auth-cred", v["AUTH_CRED"]]
        if v.get("DBMS"):
            args += ["--dbms", v["DBMS"]]
        if v.get("TECHNIQUE"):
            args += ["--technique", v["TECHNIQUE"]]
        if v.get("LEVEL"):
            args += ["--level", str(v["LEVEL"])]
        if v.get("RISK"):
            args += ["--risk", str(v["RISK"])]
        if v.get("THREADS"):
            args += ["--threads", str(v["THREADS"])]
        if v.get("TIMEOUT"):
            args += ["--timeout", str(v["TIMEOUT"])]
        if v.get("RETRIES") is not None:
            args += ["--retries", str(v["RETRIES"])]
        if v.get("BATCH", True):
            args += ["--batch"]
        if v.get("TAMPER"):
            args += ["--tamper", v["TAMPER"]]
        if v.get("VERBOSITY") is not None:
            args += ["-v", str(v["VERBOSITY"])]
        if v.get("FLUSH_SESSION"):
            args += ["--flush-session"]

        if self.output_dir:
            args += ["--output-dir", self.output_dir]

        return args

    def preview_command(self, sqlmap_binary: str) -> str:
        """Human-readable, copyable preview of the exact command that would run."""
        parts = [sqlmap_binary] + self.to_sqlmap_args()
        # Redact sensitive values in the preview text (not in the real argv).
        rendered = []
        sensitive_values = {
            self.values[name]
            for name, spec in SCHEMA.items()
            if spec.sensitive and self.values.get(name)
        }
        for p in parts:
            rendered.append("<redacted>" if p in sensitive_values else p)
        return " ".join(_shell_quote(p) for p in rendered)

    # -- persistence ---------------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "sqlmap_path": self.sqlmap_path,
            "output_dir": self.output_dir,
            "options": dict(self.values),
        }

    @classmethod
    def from_dict(cls, config_path: Path, data: dict) -> "Configuration":
        cfg = cls(config_path)
        cfg.sqlmap_path = data.get("sqlmap_path")
        cfg.output_dir = data.get("output_dir", cfg.output_dir)
        options = data.get("options", {})
        for name in SCHEMA:
            if name in options:
                cfg.values[name] = options[name]
        return cfg

    def save(self):
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        backup_path = self.config_path.with_suffix(self.config_path.suffix + ".bak")
        if self.config_path.exists():
            backup_path.write_text(self.config_path.read_text())
        self.config_path.write_text(json.dumps(self.to_dict(), indent=2))

    @classmethod
    def load(cls, config_path: Path) -> "Configuration":
        config_path = Path(config_path)
        if not config_path.exists():
            cfg = cls(config_path)
            cfg.save()
            return cfg
        try:
            data = json.loads(config_path.read_text())
        except (json.JSONDecodeError, OSError):
            # Corrupt config: fall back to defaults rather than crash.
            cfg = cls(config_path)
            return cfg
        return cls.from_dict(config_path, data)

    def reset(self):
        self.values = {name: spec.default for name, spec in SCHEMA.items()}

    def redacted_dict(self) -> dict:
        """Dict representation with sensitive fields redacted (for reports)."""
        out = self.to_dict()
        for name, spec in SCHEMA.items():
            if spec.sensitive and out["options"].get(name):
                out["options"][name] = "<redacted>"
        return out


def _shell_quote(s: str) -> str:
    if re.match(r"^[A-Za-z0-9_\-./:=,]+$", s):
        return s
    escaped = s.replace("'", "'\\''")
    return f"'{escaped}'"
