"""Per-session taint state: one small JSON file per session_id."""
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

SESSION_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
TOOL_USE_MARK = '"type":"tool_use"'


@dataclass(frozen=True)
class State:
    tainted: bool
    sources: tuple = ()


def _file(state_dir, session_id):
    if not isinstance(session_id, str) or not SESSION_ID.match(session_id):
        raise ValueError(f"bad session_id: {session_id!r}")
    return Path(state_dir) / f"{session_id}.json"


def _transcript_has_tool_calls(transcript_path):
    if not transcript_path:
        return False
    try:
        with open(transcript_path, encoding="utf-8", errors="replace") as fh:
            return any(TOOL_USE_MARK in line for line in fh)
    except FileNotFoundError:
        return False


def _write(path, st):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps({"version": 1, "tainted": st.tainted, "sources": list(st.sources)})
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    with os.fdopen(fd, "w") as fh:
        fh.write(data)
    os.replace(tmp, path)


def _parse(text):
    data = json.loads(text)
    tainted, sources = data.get("tainted"), data.get("sources")
    if not isinstance(tainted, bool) or not isinstance(sources, list):
        raise ValueError("bad state shape")
    if not all(isinstance(s, str) for s in sources) or (sources and not tainted):
        raise ValueError("bad state shape")
    return State(tainted, tuple(sources))


def load(state_dir, session_id, transcript_path):
    """Current state. Unreadable, malformed, or deleted-mid-session state counts as tainted."""
    path = _file(state_dir, session_id)
    try:
        return _parse(path.read_text())
    except FileNotFoundError:
        if _transcript_has_tool_calls(transcript_path):
            st = State(True, ("state file missing mid-session",))
            _write(path, st)
            return st
        st = State(False)
        _write(path, st)
        return st
    except (OSError, ValueError):
        return State(True, ("state file unreadable or malformed",))


def mark(state_dir, session_id, reason):
    """Record a taint source. Taint only grows."""
    path = _file(state_dir, session_id)
    try:
        current = _parse(path.read_text())
    except (OSError, ValueError):
        current = State(False)
    if reason in current.sources:
        return current
    st = State(True, current.sources + (reason,))
    _write(path, st)
    return st
