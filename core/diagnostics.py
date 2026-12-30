"""
Intelligent error diagnostics engine for SQLMAP CONSOLE.

Takes the captured stdout/stderr of a sqlmap run (or a live line
stream) and matches it against a structured error database to explain
what happened in plain language and suggest fixes. Also performs
"safe" pre-flight environment checks that never touch the target
(DNS resolution of the target host, output directory writability,
proxy URL sanity, dependency presence).

This module never:
  * auto-weakens security settings,
  * suggests or applies WAF/filter bypass techniques automatically,
  * executes anything -- it is pure analysis.
"""

from __future__ import annotations

import os
import re
import socket
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse


@dataclass
class ErrorSignature:
    key: str
    pattern: re.Pattern
    explanation: str
    likely_causes: list[str]
    recommended_fixes: list[str]


def _p(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


ERROR_DATABASE: list[ErrorSignature] = [
    ErrorSignature(
        key="connection_refused",
        pattern=_p(r"connection refused|failed to establish a new connection"),
        explanation="The target host refused the TCP connection on the requested port.",
        likely_causes=[
            "The target is down or not listening on that port.",
            "A firewall between you and the target is blocking the connection.",
            "The URL points to the wrong port/scheme (http vs https).",
        ],
        recommended_fixes=[
            "Verify the target is reachable: try opening the URL in a browser.",
            "Double-check the port and scheme in TARGET.",
            "If testing through a VPN/lab network, confirm it is connected.",
        ],
    ),
    ErrorSignature(
        key="name_resolution",
        pattern=_p(r"name or service not known|nodename nor servname|getaddrinfo failed|temporary failure in name resolution"),
        explanation="DNS could not resolve the target hostname.",
        likely_causes=[
            "Typo in the hostname.",
            "No network/DNS connectivity from this machine.",
            "The host only resolves on an internal/lab network you're not connected to.",
        ],
        recommended_fixes=[
            "Check for typos in TARGET.",
            "Run a manual DNS check, e.g. `getent hosts <host>` or `nslookup <host>`.",
            "Confirm you're connected to the right network/VPN for a lab target.",
        ],
    ),
    ErrorSignature(
        key="proxy_error",
        pattern=_p(r"cannot connect to proxy|proxy error|tunnel connection failed"),
        explanation="sqlmap could not reach or use the configured proxy.",
        likely_causes=[
            "PROXY points to an address/port with nothing listening.",
            "The proxy requires authentication that was not supplied.",
            "The proxy is only reachable from a different network namespace (e.g. inside a VM).",
        ],
        recommended_fixes=[
            "Verify the proxy is running and reachable: curl -x <proxy> https://example.test",
            "Check PROXY's scheme (http/https/socks4/socks5) matches the proxy server.",
            "Unset PROXY to test direct connectivity first.",
        ],
    ),
    ErrorSignature(
        key="ssl_error",
        pattern=_p(r"ssl.*(certificate verify failed|handshake failure)|sslerror"),
        explanation="An SSL/TLS handshake or certificate verification problem occurred.",
        likely_causes=[
            "The target uses a self-signed or otherwise untrusted certificate.",
            "A TLS version/cipher mismatch between sqlmap's Python environment and the target.",
        ],
        recommended_fixes=[
            "If this is an authorized lab target with a self-signed cert, sqlmap generally handles "
            "this already; check sqlmap's own --force-ssl or certificate-related flags if needed.",
            "Confirm the target's certificate is valid using: openssl s_client -connect host:port",
        ],
    ),
    ErrorSignature(
        key="permission_denied_output",
        pattern=_p(r"permission denied.*(output|\.sqlmap|session)|\[Errno 13\]"),
        explanation="sqlmap could not write to its output/session directory.",
        likely_causes=[
            "The configured output directory is not writable by the current user.",
            "The directory is owned by root from a previous sudo run.",
        ],
        recommended_fixes=[
            "Check permissions: ls -ld <output_dir>",
            "Choose a different, writable output directory with: set OUTPUT_DIR /path/you/own",
            "Avoid running sqlmap or this console as root; fix ownership instead: "
            "chown -R $USER <output_dir>",
        ],
    ),
    ErrorSignature(
        key="no_parameter",
        pattern=_p(r"no parameter\(s\) found|all tested parameters.*not injectable|no usable links"),
        explanation="sqlmap did not find a testable parameter in the request, or none appeared injectable.",
        likely_causes=[
            "TARGET has no query-string/POST parameters (sqlmap needs something to test).",
            "The injectable parameter is in a header, JSON body, or cookie that wasn't flagged with an injection marker (*).",
            "LEVEL is too low to reach the parameter (e.g. headers/cookies require LEVEL >= 3-5).",
        ],
        recommended_fixes=[
            "Confirm TARGET includes a parameter, e.g. ?id=1, or set DATA for POST parameters.",
            "Mark the exact injection point with an asterisk if needed, e.g. ?id=1*",
            "Raise LEVEL to test headers/cookies (LEVEL 3 tests Cookie, LEVEL 5 tests more headers).",
        ],
    ),
    ErrorSignature(
        key="not_injectable_confirmed",
        pattern=_p(r"all tested parameters.*do not appear to be injectable|is not injectable"),
        explanation="sqlmap ran its tests and did not confirm SQL injection on the tested parameter(s) with the current settings.",
        likely_causes=[
            "The parameter genuinely is not injectable.",
            "A WAF/filter is blocking payloads, producing a false negative.",
            "TECHNIQUE, LEVEL, or RISK are too narrow to detect this particular injection type.",
        ],
        recommended_fixes=[
            "This may be a true negative -- treat it as 'not confirmed', not 'proven safe'.",
            "Consider raising LEVEL/RISK within your authorized scope, or widening TECHNIQUE.",
            "If a WAF is suspected, document it; this console will not auto-apply bypass tampers "
            "without you explicitly choosing a TAMPER script.",
        ],
    ),
    ErrorSignature(
        key="target_protected_by_waf",
        pattern=_p(r"WAF/IPS", ),
        explanation="sqlmap detected what looks like a WAF/IPS protecting the target.",
        likely_causes=[
            "A web application firewall is filtering or altering requests.",
        ],
        recommended_fixes=[
            "Confirm this is in scope for authorized testing against a protected target.",
            "You may choose a specific TAMPER script yourself (e.g. set TAMPER space2comment); "
            "this console will not select or apply one automatically.",
        ],
    ),
    ErrorSignature(
        key="unable_to_connect_target_url",
        pattern=_p(r"unable to connect to the target url"),
        explanation="sqlmap could not complete an initial connection to TARGET at all.",
        likely_causes=[
            "The URL is malformed or the server is unreachable.",
            "A redirect loop or unexpected response confused the initial connection test.",
        ],
        recommended_fixes=[
            "Re-check TARGET for typos and correct scheme/port.",
            "Try reaching the URL with curl -v to see the raw response.",
        ],
    ),
    ErrorSignature(
        key="python_module_missing",
        pattern=_p(r"ModuleNotFoundError|ImportError: No module named"),
        explanation="sqlmap's own Python environment is missing a required module.",
        likely_causes=[
            "sqlmap was installed in a way that didn't pull all its dependencies.",
            "A different Python interpreter is being used than the one sqlmap expects.",
        ],
        recommended_fixes=[
            "Reinstall sqlmap following its official instructions for your distro.",
            "If running from a git checkout, make sure you're using the bundled requirements.",
        ],
    ),
    ErrorSignature(
        key="unsupported_python_version",
        pattern=_p(r"requires python|unsupported python version"),
        explanation="The installed sqlmap build is incompatible with the Python interpreter available.",
        likely_causes=["Version mismatch between sqlmap's requirements and the system Python."],
        recommended_fixes=[
            "Check sqlmap's README for the supported Python version range.",
            "Install/select a compatible Python interpreter, or update sqlmap.",
        ],
    ),
]


@dataclass
class Diagnosis:
    matched: list[ErrorSignature] = field(default_factory=list)
    environment_notes: list[str] = field(default_factory=list)
    confirmed_vulnerable: bool = False
    possible_false_negative: bool = False


CONFIRMED_PATTERNS = [
    _p(r"is vulnerable"),
    _p(r"the back-end dbms is"),
    _p(r"sqlmap identified the following injection point"),
]

FALSE_NEGATIVE_HINT_PATTERNS = [
    _p(r"WAF/IPS"),
    _p(r"blocked by the target|possibly blocked"),
    _p(r"not injectable"),
]


class DiagnosticsEngine:
    def analyze_output(self, stdout_lines: list[str], stderr_lines: list[str]) -> Diagnosis:
        text = "\n".join(stdout_lines + stderr_lines)
        diagnosis = Diagnosis()

        for sig in ERROR_DATABASE:
            if sig.pattern.search(text):
                diagnosis.matched.append(sig)

        if any(p.search(text) for p in CONFIRMED_PATTERNS):
            diagnosis.confirmed_vulnerable = True

        if not diagnosis.confirmed_vulnerable and any(
            p.search(text) for p in FALSE_NEGATIVE_HINT_PATTERNS
        ):
            diagnosis.possible_false_negative = True

        return diagnosis

    # -- safe pre-flight checks (never touch the target with sqlmap) ---------
    def preflight_checks(self, config, sqlmap_info) -> list[str]:
        notes = []

        if not sqlmap_info.found:
            notes.append(f"sqlmap dependency check failed: {sqlmap_info.error}")
        else:
            notes.append(f"sqlmap found at {sqlmap_info.path} (version {sqlmap_info.version}).")

        target = config.get("TARGET")
        if target:
            notes.extend(self._check_dns(target))

        proxy = config.get("PROXY")
        if proxy:
            notes.extend(self._check_proxy_reachable(proxy))

        notes.extend(self._check_output_dir(config.output_dir))

        return notes

    def _check_dns(self, url: str) -> list[str]:
        notes = []
        try:
            host = urlparse(url).hostname
            if not host:
                notes.append(f"Could not parse a hostname out of TARGET={url!r}.")
                return notes
            socket.getaddrinfo(host, None)
            notes.append(f"DNS resolution for '{host}' succeeded.")
        except socket.gaierror as e:
            notes.append(
                f"DNS resolution for the target host failed ({e}). "
                "sqlmap will likely fail to connect too."
            )
        except Exception as e:
            notes.append(f"Could not verify DNS for TARGET: {e}")
        return notes

    def _check_proxy_reachable(self, proxy_url: str) -> list[str]:
        notes = []
        try:
            parsed = urlparse(proxy_url)
            host, port = parsed.hostname, parsed.port
            if not host or not port:
                notes.append(f"PROXY value does not look like host:port: {proxy_url!r}")
                return notes
            with socket.create_connection((host, port), timeout=3):
                notes.append(f"Proxy {host}:{port} is accepting TCP connections.")
        except OSError as e:
            notes.append(
                f"Could not open a TCP connection to the configured proxy ({e}). "
                "Requests routed through it will likely fail."
            )
        return notes

    def _check_output_dir(self, output_dir: str) -> list[str]:
        notes = []
        try:
            os.makedirs(output_dir, exist_ok=True)
            test_file = os.path.join(output_dir, ".sqlmap_console_write_test")
            with open(test_file, "w") as f:
                f.write("ok")
            os.remove(test_file)
            notes.append(f"Output directory '{output_dir}' is writable.")
        except OSError as e:
            notes.append(
                f"Output directory '{output_dir}' is not writable ({e}). "
                "Choose another with: set OUTPUT_DIR /path/you/own"
            )
        return notes
