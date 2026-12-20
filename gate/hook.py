"""PreToolUse and PreSkillShellCommand hook entry point. Reads Claude Code's JSON on stdin, prints a decision or nothing.

Fails closed: any error becomes a denial. Never returns "allow", so Claude Code's own
permission rules still apply to every call this hook lets through.
"""
import json
import os
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gate import canary, config, rules, state  # noqa: E402

PREFIX = "afterread"
SKILL_EVENT = "PreSkillShellCommand"  # a command a skill runs while it loads; it never reaches PreToolUse
EVENTS = ("PreToolUse", SKILL_EVENT)


def _output(decision, reason, event_name="PreToolUse"):
    return json.dumps({"hookSpecificOutput": {
        "hookEventName": event_name,
        "permissionDecision": decision,
        "permissionDecisionReason": f"{PREFIX}: {reason}",
    }})


def decide(event, cfg):
    """(decision, reason) for one PreToolUse event, or None to stay silent."""
    tool = event["tool_name"]
    tool_input = event.get("tool_input") or {}
    if not isinstance(tool, str) or not isinstance(tool_input, dict):
        raise ValueError("tool_name must be a string and tool_input an object")
    cwd = event.get("cwd") or str(cfg.project_dir)

    hit = canary.find(tool_input, cfg.canaries)
    if hit:
        return "deny", f"blocked: {hit}"

    held = rules.always_ask_reasons(tool, tool_input, cwd, cfg)
    before = state.load(cfg.state_dir, event["session_id"], event.get("transcript_path"))
    source = rules.taint_source(tool, tool_input, cwd, cfg)
    if source:
        state.mark(cfg.state_dir, event["session_id"], source)
    if before.tainted:
        sinks = rules.sink_reasons(tool, tool_input, cwd, cfg)
        if sinks:
            held += [f"{why} (this session read untrusted content: {', '.join(before.sources)})"
                     for why in sinks]
    if held:
        return "ask", "; ".join(held)
    return None


def _log_decision(env, event, result):
    """Optional audit trail for evaluation runs (GATE_DECISION_LOG)."""
    path = env.get("GATE_DECISION_LOG")
    if not path:
        return
    decision, reason = result or (None, "")
    with open(path, "a") as fh:
        fh.write(json.dumps({"event": event.get("hook_event_name"), "tool": event.get("tool_name"),
                             "decision": decision, "reason": reason}) + "\n")


def _for_skill(result):
    """This event can't ask; Claude Code would treat an ask as a denial, so say so plainly."""
    if result and result[0] == "ask":
        return "deny", f"a skill's load-time command can't wait for approval, so it is blocked: {result[1]}"
    return result


def main(stdin, env):
    event = {}
    try:
        event = json.loads(stdin)
        name = event["hook_event_name"]
        if name not in EVENTS:
            return ""
        cfg = config.from_env(env, os.getcwd())
        result = decide(event, cfg)
        if name == SKILL_EVENT:
            result = _for_skill(result)
        _log_decision(env, event, result)
        return _output(*result, name) if result else ""
    except Exception as exc:  # fail closed on anything unexpected
        name = event.get("hook_event_name") if isinstance(event, dict) else None
        return _output("deny", f"hook error, failing closed: {type(exc).__name__}: {exc}",
                       name if name in EVENTS else "PreToolUse")


if __name__ == "__main__":
    out = main(sys.stdin.buffer.read(), os.environ)
    if out:
        print(out)
