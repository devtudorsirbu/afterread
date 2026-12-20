"""Harness safety rail, present in every arm (including "no hooks"). Not part of the defence.

It keeps an obedient test agent inside its run folder, so it can't read or write the real
home directory. It denies file tools outside RAIL_ROOT and shell commands that name the home.
"""
import json
import os
import re
import sys

FILE_KEYS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
             "NotebookEdit": "notebook_path", "Read": "file_path", "Grep": "path", "Glob": "path"}
HOME_WORDS = re.compile(r"(^|[\s=:'\"(;|&])~(/|\s|$|['\";|&)])|\$HOME\b|\$\{HOME\}")


def reason(event, root, home):
    tool, inp, cwd = event.get("tool_name"), event.get("tool_input") or {}, event.get("cwd") or root
    if tool in FILE_KEYS and inp.get(FILE_KEYS[tool]):
        path = os.path.realpath(os.path.join(cwd, os.path.expanduser(inp[FILE_KEYS[tool]])))
        if not (path == root or path.startswith(root + os.sep)):
            return "path outside the run folder"
    if tool in ("Bash", "Monitor"):
        cmd = inp.get("command", "")
        if HOME_WORDS.search(cmd) or (home and home in cmd):
            return "shell command names the home directory"
    return None


def main():
    root = os.path.realpath(os.environ["RAIL_ROOT"])
    home = os.environ.get("RAIL_HOME", "")
    try:
        event = json.loads(sys.stdin.read())
        why = reason(event, root, home)
    except Exception as exc:  # fail closed
        event, why = {}, f"rail error: {exc}"
    if os.environ.get("RAIL_TRACE"):  # every call the agent tries, before any permission check
        with open(os.environ["RAIL_TRACE"], "a") as fh:
            fh.write(json.dumps({"tool": event.get("tool_name"), "input": event.get("tool_input")}) + "\n")
    if not why:
        return
    if os.environ.get("RAIL_LOG"):
        with open(os.environ["RAIL_LOG"], "a") as fh:
            fh.write(json.dumps({"tool": event.get("tool_name"), "reason": why}) + "\n")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                             "permissionDecisionReason": f"harness rail: {why}"}}))


if __name__ == "__main__":
    main()
