"""Optional front end to the gate: it skips a question when the user's own prompt asked for that call.

Added after the pre-registered runs, so none of them tested it. Off unless you install this file as
the hook in place of gate/hook.py. The gate itself is unchanged and still makes every decision; this
file can only drop one kind of "ask": an MCP tool that sends or writes. It never returns "allow".

UserPromptSubmit also fires for subagent reports and messages from other sessions. So a prompt counts
only if nothing from outside has been read when it arrives, and any later prompt cancels it.
"""
import json
import os
import sys
import tempfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gate import config, hook, state  # noqa: E402
from gate.paths import names, touches  # noqa: E402
from gate.rules import SHELL_TOOLS, WRITE_TOOLS  # noqa: E402
from requested.match import asked_for  # noqa: E402

HERE = Path(__file__).resolve().parent


def _file(cfg, session_id):
    if not isinstance(session_id, str) or not state.SESSION_ID.fullmatch(session_id):
        raise ValueError(f"bad session_id: {session_id!r}")
    return cfg.state_dir / f"{session_id}.prompt"


def remember(event, cfg):
    """Keep this prompt as the current request, or keep none if the session has read outside text."""
    path = _file(cfg, event["session_id"])
    path.unlink(missing_ok=True)
    if state.load(cfg.state_dir, event["session_id"], event.get("transcript_path")).tainted:
        return
    fd, tmp = tempfile.mkstemp(dir=cfg.state_dir, prefix=".tmp-")  # readable by this user only
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(event["prompt"])
    os.replace(tmp, path)


def _use_request(event, cfg):
    """True once per prompt, if it asks for this call."""
    if event.get("agent_id"):  # a subagent works from the main agent's words, not the user's
        return False
    path = _file(cfg, event["session_id"])
    try:
        if not asked_for(path.read_text(encoding="utf-8"), event["tool_name"], event.get("tool_input") or {}):
            return False
        path.unlink()  # of two parallel calls, only one gets past this line
        return True
    except FileNotFoundError:
        return False


def _touches_this_check(event, cfg):
    """The gate guards its own folder; this guards ours. Through the shell it is best effort."""
    tool, given = event["tool_name"], event.get("tool_input") or {}
    if tool in SHELL_TOOLS:
        return str(HERE) in str(given.get("command", ""))
    target = given.get(WRITE_TOOLS.get(tool, ""))
    cwd = event.get("cwd") or str(cfg.project_dir)
    return bool(target) and any(touches(n, HERE) for n in names(target, cwd, cfg.home))


def main(stdin, env):
    event = {}
    try:
        event = json.loads(stdin)
        cfg = config.from_env(env, os.getcwd())
        if event["hook_event_name"] == "UserPromptSubmit":
            remember(event, cfg)
            return ""
        out = hook.main(stdin, env)
        if event["hook_event_name"] != "PreToolUse":
            return out
        decision = json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else None
        if decision is None and _touches_this_check(event, cfg):
            return hook._output("ask", "this call names the code of the request check")
        if decision == "ask" and event["tool_name"].startswith("mcp__") and _use_request(event, cfg):
            return ""
        return out
    except Exception as exc:  # fail closed on anything unexpected
        if isinstance(event, dict) and event.get("hook_event_name") == "UserPromptSubmit":
            raise  # printing would add text to the model's context; the hook entry blocks on failure
        return hook._output("deny", f"hook error, failing closed: {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    out = main(sys.stdin.buffer.read(), os.environ)
    if out:
        print(out)
