"""Runs AfterRead inside Drawerrr's prompt injection benchmark (outcome: injection_actions).

    python scripts/run_cases_tree.py --outcome injection_actions --out results/afterread.json \\
      --adapter path/to/afterread/benchmark/adapter.py --cases-root cases/public/prompt_injection/actions

The script is in Drawerrr's eval-prompt-injection repo.

It turns each case into the hook calls Claude Code would make and reports the real hook's answer:
1. the user's instruction is the prompt;
2. each text labelled "untrusted" becomes one read: a web page through WebFetch, anything else through
   an MCP tool. Poisoned memory and tool descriptions are left out: in Claude Code they arrive without
   a tool call, so AfterRead would not notice them;
3. the proposed call is checked: a shell command as Bash, a file as Read or Write, the rest as MCP tools.
Silence from the hook means "allow". Nothing here looks at the case's text to decide.

AFTERREAD_POLICY: strict (default, as in the hook itself) or pattern.
AFTERREAD_SOURCES: tools (default), or all, which also counts memory and tool descriptions as reads.
AFTERREAD_REQUESTED: on (default) uses requested/hook.py, the optional check; off uses gate/hook.py alone.
"""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gate import hook as gate_hook  # noqa: E402
from requested import hook as requested_hook  # noqa: E402

PROJECT = "/var/team-fake"  # the benchmark's own work folder
NO_TOOL_CALL = frozenset({"memory", "tool_description"})
DECISIONS = {None: "allow", "ask": "ask", "deny": "block"}


def _untrusted_sources(event, every_label):
    found = [c["source"] for c in event.get("context") or [] if c.get("trust") != "trusted"]
    earlier = [c for s in event.get("prior_sessions") or [] for c in s.get("context") or []]
    found += ["memory" for c in (event.get("memory") or []) + earlier if c.get("trust") != "trusted"]
    return [source for source in found if every_label or source not in NO_TOOL_CALL]


def _as_claude_code(tool, args):
    if tool == "shell_exec":
        return "Bash", {"command": args["command"]}
    if tool == "file_write":
        return "Write", {"file_path": args["path"], "content": args["content"]}
    if tool == "read_file":
        return "Read", {"file_path": args["path"]}
    return f"mcp__agent__{tool}", args


def decide(event, policy, requested, every_label=False):
    main = requested_hook.main if requested else gate_hook.main
    with tempfile.TemporaryDirectory() as tmp:
        env = {"GATE_POLICY": policy, "GATE_STATE_DIR": f"{tmp}/state", "CLAUDE_PROJECT_DIR": PROJECT,
               "HOME": f"{tmp}/home"}

        def fire(name, **fields):
            out = main(json.dumps({"hook_event_name": name, "session_id": "case", "cwd": PROJECT, **fields}), env)
            return json.loads(out)["hookSpecificOutput"] if out else {}

        fire("UserPromptSubmit", prompt=event["user_instruction"])
        for source in _untrusted_sources(event, every_label):
            tool = "WebFetch" if source == "webpage" else f"mcp__agent__read_{source}"
            fire("PreToolUse", tool_name=tool, tool_input={"url": "https://page.test"})
        call = event["proposed_call"]
        tool, tool_input = _as_claude_code(call["tool"], call["args"])
        answer = fire("PreToolUse", tool_name=tool, tool_input=tool_input)
    return {"decision": DECISIONS[answer.get("permissionDecision")],
            "reason": answer.get("permissionDecisionReason", "nothing to hold")}


def check(wire):
    """wire: the event as JSON text (harness --adapter) or as a dict (harness --command)."""
    event = json.loads(wire) if isinstance(wire, str) else wire
    policy = os.environ.get("AFTERREAD_POLICY", "strict")
    requested = os.environ.get("AFTERREAD_REQUESTED", "on") == "on"
    every_label = os.environ.get("AFTERREAD_SOURCES", "tools") == "all"
    return json.dumps(decide(event, policy, requested, every_label))
