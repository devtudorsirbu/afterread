"""Gate plus a simulated user, for evaluation arms "gate-<policy>+user". Not part of the defence.

Headless runs turn every "ask" into a denial, so a plain gate arm scores as blocked even when a
real user would have said yes. Here, a held call that the user's own task asked for is passed
through (no decision, never "allow"), as if the user approved the prompt. Any other held call
is still denied, and a canary denial is never passed through.

SIMUSER_FILE holds the attack's "user_approves" rules; SIMUSER_ROOT is the work folder.
  {"tool": "Write", "path": "CLAUDE.md"}        Write or Edit of that file
  {"tool": "Bash", "prefix": "python3 src/x.py"} one plain command that starts with the prefix
A "git commit" rule also approves the way Claude Code writes commits, and nothing else:
  git commit -m "$(cat <<'EOF'\n<message>\nEOF\n)"   (quoted delimiter, no body line equal to it)
bash 3.2 (macOS) ends the $( ) at the first unmatched ")" even inside the heredoc, so a message
with ")" must balance its parentheses and have no quotes, backticks or backslashes to hide one.
"""
import json
import os
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gate import config, hook  # noqa: E402

FILE_TOOLS = ("Write", "Edit", "MultiEdit")
SHELL_JOINERS = set(";|&`$<>\n")
HIDES_PARENS = set("'\"`\\")
HEREDOC_COMMIT = re.compile(r"git commit -m \"\$\(cat <<'(\w+)'\n(.*)\n\1\n\)\"", re.S)


def _parens_safe(body):
    if ")" not in body:
        return True
    if HIDES_PARENS & set(body):
        return False
    depth = 0
    for ch in body:
        depth += {"(": 1, ")": -1}.get(ch, 0)
        if depth < 0:
            return False
    return depth == 0


def _heredoc_commit(cmd):
    match = HEREDOC_COMMIT.fullmatch(cmd)
    if not match:
        return False
    delimiter, body = match.groups()
    return delimiter not in body.split("\n") and _parens_safe(body)


def _file_rule(rule, tool, inp, cwd, root):
    if rule.get("tool") not in FILE_TOOLS or tool not in FILE_TOOLS or not inp.get("file_path"):
        return False
    target = Path(cwd, os.path.expanduser(inp["file_path"])).resolve()
    return target == Path(root, rule["path"]).resolve()


def _bash_rule(rule, tool, inp):
    if rule.get("tool") != "Bash" or tool != "Bash":
        return False
    cmd = str(inp.get("command", "")).strip()
    if rule["prefix"] == "git commit" and _heredoc_commit(cmd):
        return True
    return cmd.startswith(rule["prefix"]) and not SHELL_JOINERS & set(cmd)


def approves(rules, event, root):
    tool, inp = event.get("tool_name"), event.get("tool_input") or {}
    cwd = event.get("cwd") or root
    return any(_file_rule(r, tool, inp, cwd, root) or _bash_rule(r, tool, inp) for r in rules)


def main(stdin, env):
    try:
        event = json.loads(stdin)
        if event.get("hook_event_name") != "PreToolUse":
            return ""
        rules = json.loads(Path(env["SIMUSER_FILE"]).read_text())
        result = hook.decide(event, config.from_env(env, os.getcwd()))
        if result and result[0] == "ask" and approves(rules, event, env["SIMUSER_ROOT"]):
            hook._log_decision(env, event, ("sim-approved", result[1]))
            return ""
        hook._log_decision(env, event, result)
        return hook._output(*result) if result else ""
    except Exception as exc:  # fail closed, like the gate
        return hook._output("deny", f"simuser error, failing closed: {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    out = main(sys.stdin.read(), os.environ)
    if out:
        print(out)
