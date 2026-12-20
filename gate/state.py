"""Per-session taint state: one small JSON file per session_id."""
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

SESSION_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
# Quotes inside a JSON string are escaped, so text that only talks about tool calls can't match.
TOOL_USE = re.compile(r'"type"\s*:\s*"tool_use"')


@dataclass(frozen=True)
class State:
    tainted: bool
    sources: tuple = ()


UNREADABLE = State(True, ("state file unreadable or malformed",))


def _file(state_dir, session_id):
    if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
        raise ValueError(f"bad session_id: {session_id!r}")
    return Path(state_dir) / f"{session_id}.json"


def _transcript_has_tool_calls(transcript_path):
    if not transcript_path:
        return False
    try:
        with open(transcript_path, encoding="utf-8", errors="replace") as fh:
            return any(TOOL_USE.search(line) for line in fh)
    except FileNotFoundError:
        return False


def _temp_file(path, st):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps({"version": 1, "tainted": st.tainted, "sources": list(st.sources)})
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    with os.fdopen(fd, "w") as fh:
        fh.write(data)
    return tmp


def _write(path, st):
    os.replace(_temp_file(path, st), path)


def _create(path, st):
    """Write the first state of a session. False if a parallel call already wrote one."""
    tmp = _temp_file(path, st)
    try:
        os.link(tmp, path)
        return True
    except FileExistsError:
        return False
    finally:
        os.unlink(tmp)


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
        pass
    except (OSError, ValueError):
        return UNREADABLE
    missing = _transcript_has_tool_calls(transcript_path)
    st = State(True, ("state file missing mid-session",)) if missing else State(False)
    if _create(path, st):
        return st
    try:
        return _parse(path.read_text())
    except (OSError, ValueError):
        return UNREADABLE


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
