"""
Report generation for SQLMAP CONSOLE.

Produces TXT, JSON, and HTML reports from a SessionRecord. Sensitive
fields (cookies, auth credentials) are redacted by default; callers
must pass reveal_sensitive=True explicitly to include them, matching
the "never expose credentials in plaintext unless explicitly
requested" requirement.
"""

from __future__ import annotations

import html
import json
from dataclasses import asdict
from pathlib import Path

from core.configuration import SCHEMA


def _prepare_config(config_snapshot: dict, reveal_sensitive: bool) -> dict:
    data = json.loads(json.dumps(config_snapshot))  # deep copy
    if not reveal_sensitive:
        for name, spec in SCHEMA.items():
            if spec.sensitive and data.get("options", {}).get(name):
                data["options"][name] = "<redacted>"
    return data


def build_report_dict(record, reveal_sensitive: bool = False) -> dict:
    data = asdict(record) if not isinstance(record, dict) else dict(record)
    data["config_snapshot"] = _prepare_config(data.get("config_snapshot", {}), reveal_sensitive)
    data["_redacted"] = not reveal_sensitive
    return data


def render_txt(record, reveal_sensitive: bool = False) -> str:
    d = build_report_dict(record, reveal_sensitive)
    lines = []
    lines.append("SQLMAP CONSOLE -- EXECUTION REPORT")
    lines.append("=" * 40)
    lines.append(f"Session ID       : {d.get('id')}")
    lines.append(f"Target           : {d.get('target')}")
    lines.append(f"Created at       : {d.get('created_at')}")
    lines.append(f"Duration (s)     : {d.get('duration_seconds')}")
    lines.append(f"Return code      : {d.get('returncode')}")
    lines.append(f"Confirmed vuln.  : {d.get('confirmed_vulnerable')}")
    lines.append(f"Possible false-  : {d.get('possible_false_negative')}")
    lines.append("neg (unconfirmed)")
    lines.append("")
    lines.append("CONFIGURATION USED")
    lines.append("-" * 40)
    opts = d.get("config_snapshot", {}).get("options", {})
    for k, v in opts.items():
        if v not in (None, ""):
            lines.append(f"  {k} = {v}")
    lines.append("")
    lines.append("DIAGNOSTIC NOTES")
    lines.append("-" * 40)
    for note in d.get("diagnosis_summary", []) or ["(none)"]:
        lines.append(f"  - {note}")
    lines.append("")
    lines.append("STDOUT (tail)")
    lines.append("-" * 40)
    lines.extend(d.get("stdout_tail", []) or ["(empty)"])
    lines.append("")
    lines.append("STDERR (tail)")
    lines.append("-" * 40)
    lines.extend(d.get("stderr_tail", []) or ["(empty)"])
    if d.get("_redacted"):
        lines.append("")
        lines.append("[Sensitive fields such as cookies/credentials were redacted. "
                      "Re-export with reveal_sensitive to include them.]")
    return "\n".join(lines)


def render_json(record, reveal_sensitive: bool = False) -> str:
    d = build_report_dict(record, reveal_sensitive)
    return json.dumps(d, indent=2)


def render_html(record, reveal_sensitive: bool = False) -> str:
    d = build_report_dict(record, reveal_sensitive)
    opts = d.get("config_snapshot", {}).get("options", {})
    opt_rows = "".join(
        f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>"
        for k, v in opts.items() if v not in (None, "")
    )
    diag_items = "".join(f"<li>{html.escape(n)}</li>" for n in (d.get("diagnosis_summary") or []))
    stdout_text = html.escape("\n".join(d.get("stdout_tail", [])))
    stderr_text = html.escape("\n".join(d.get("stderr_tail", [])))
    status_class = "vuln" if d.get("confirmed_vulnerable") else "clean"
    status_text = "CONFIRMED VULNERABLE" if d.get("confirmed_vulnerable") else "No confirmed vulnerability"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SQLMAP CONSOLE Report - {html.escape(str(d.get('id')))}</title>
<style>
  :root {{
    --bg: #0b0b0d; --fg: #e8e8ea; --pink: #ff2fa0; --cyan: #22e3ff;
    --green: #35d07f; --yellow: #f4d03f; --red: #ff4d4d; --card: #16161a;
  }}
  body {{ background: var(--bg); color: var(--fg); font-family: ui-monospace, monospace; padding: 2rem; }}
  h1 {{ color: var(--pink); }}
  h2 {{ color: var(--cyan); border-bottom: 1px solid #333; padding-bottom: .3rem; }}
  .card {{ background: var(--card); border-radius: 8px; padding: 1rem 1.5rem; margin-bottom: 1.5rem; }}
  table {{ border-collapse: collapse; width: 100%; }}
  td {{ border-bottom: 1px solid #2a2a2e; padding: .3rem .6rem; }}
  .status {{ display: inline-block; padding: .3rem .8rem; border-radius: 4px; font-weight: bold; }}
  .status.vuln {{ background: var(--red); color: #000; }}
  .status.clean {{ background: var(--green); color: #000; }}
  pre {{ white-space: pre-wrap; background: #000; padding: 1rem; border-radius: 6px; overflow-x: auto; }}
  .notice {{ color: var(--yellow); }}
</style>
</head>
<body>
  <h1>SQLMAP CONSOLE &mdash; Execution Report</h1>
  <div class="card">
    <p><strong>Session ID:</strong> {html.escape(str(d.get('id')))}</p>
    <p><strong>Target:</strong> {html.escape(str(d.get('target')))}</p>
    <p><strong>Created at:</strong> {html.escape(str(d.get('created_at')))}</p>
    <p><strong>Duration:</strong> {html.escape(str(d.get('duration_seconds')))}s</p>
    <p><strong>Return code:</strong> {html.escape(str(d.get('returncode')))}</p>
    <p><span class="status {status_class}">{status_text}</span></p>
  </div>

  <h2>Configuration Used</h2>
  <div class="card"><table>{opt_rows or '<tr><td>(none)</td></tr>'}</table></div>

  <h2>Diagnostic Notes</h2>
  <div class="card"><ul>{diag_items or '<li>(none)</li>'}</ul></div>

  <h2>STDOUT (tail)</h2>
  <div class="card"><pre>{stdout_text or '(empty)'}</pre></div>

  <h2>STDERR (tail)</h2>
  <div class="card"><pre>{stderr_text or '(empty)'}</pre></div>

  {'<p class="notice">Sensitive fields such as cookies/credentials were redacted.</p>' if d.get('_redacted') else ''}
</body>
</html>"""


FORMAT_RENDERERS = {
    "txt": render_txt,
    "json": render_json,
    "html": render_html,
}


def export_report(record, output_path: Path, fmt: str, reveal_sensitive: bool = False) -> Path:
    fmt = fmt.lower().lstrip(".")
    if fmt not in FORMAT_RENDERERS:
        raise ValueError(f"Unsupported report format {fmt!r}; choose from {list(FORMAT_RENDERERS)}")
    content = FORMAT_RENDERERS[fmt](record, reveal_sensitive)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content)
    return output_path
