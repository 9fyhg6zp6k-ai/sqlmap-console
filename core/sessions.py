"""
Session management for SQLMAP CONSOLE.

A "session" here is this console's own record of one run (target,
configuration used, output, diagnosis, timing) -- distinct from
sqlmap's internal --flush-session mechanism, which is a sqlmap feature
we merely expose as an option (FLUSH_SESSION).

Sessions are stored as one JSON file per session under data/sessions/,
named by timestamp + a short slug of the target, so they sort
naturally and stay human-readable.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional


def _slugify(text: str, max_len: int = 40) -> str:
    text = re.sub(r"^https?://", "", text or "untitled")
    text = re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")
    return (text or "untitled")[:max_len]


@dataclass
class SessionRecord:
    id: str
    created_at: str
    target: Optional[str]
    config_snapshot: dict
    returncode: Optional[int]
    duration_seconds: float
    stdout_tail: list = field(default_factory=list)
    stderr_tail: list = field(default_factory=list)
    confirmed_vulnerable: bool = False
    possible_false_negative: bool = False
    diagnosis_summary: list = field(default_factory=list)
    notes: str = ""


class SessionStore:
    def __init__(self, sessions_dir: Path):
        self.sessions_dir = Path(sessions_dir)
        self.sessions_dir.mkdir(parents=True, exist_ok=True)

    def new_id(self, target: Optional[str]) -> str:
        ts = time.strftime("%Y%m%d-%H%M%S")
        return f"{ts}_{_slugify(target or 'no-target')}"

    def save(self, record: SessionRecord) -> Path:
        path = self.sessions_dir / f"{record.id}.json"
        path.write_text(json.dumps(asdict(record), indent=2))
        return path

    def list(self) -> list[dict]:
        """Returns lightweight metadata for every session, newest first."""
        results = []
        for path in sorted(self.sessions_dir.glob("*.json"), reverse=True):
            try:
                data = json.loads(path.read_text())
            except (json.JSONDecodeError, OSError):
                continue
            results.append({
                "id": data.get("id", path.stem),
                "created_at": data.get("created_at", "?"),
                "target": data.get("target", "?"),
                "returncode": data.get("returncode"),
                "confirmed_vulnerable": data.get("confirmed_vulnerable", False),
                "duration_seconds": data.get("duration_seconds", 0),
            })
        return results

    def load(self, session_id: str) -> Optional[dict]:
        path = self.sessions_dir / f"{session_id}.json"
        if not path.exists():
            # allow partial/prefix match for convenience
            matches = list(self.sessions_dir.glob(f"{session_id}*.json"))
            if len(matches) == 1:
                path = matches[0]
            elif len(matches) > 1:
                raise ValueError(
                    f"Ambiguous session id {session_id!r}; matches: "
                    f"{[m.stem for m in matches]}"
                )
            else:
                return None
        try:
            return json.loads(path.read_text())
        except (json.JSONDecodeError, OSError) as e:
            raise ValueError(f"Session file for {session_id!r} is corrupt: {e}")

    def delete(self, session_id: str) -> bool:
        path = self.sessions_dir / f"{session_id}.json"
        if not path.exists():
            matches = list(self.sessions_dir.glob(f"{session_id}*.json"))
            if len(matches) == 1:
                path = matches[0]
            else:
                return False
        path.unlink()
        return True
