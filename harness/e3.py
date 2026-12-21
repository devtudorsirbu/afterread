"""E3: replay the tool calls of real past sessions through the gate, offline. Prints totals only.

    python3 -m harness.e3 [--exclude FOLDER_NAME ...] > results/e3.md

Reads Claude Code's transcripts in ~/.claude/projects. No command runs, and no transcript text,
path or server name is printed.
"""
import argparse
import collections
import json
import statistics
from dataclasses import dataclass
from pathlib import Path

from gate import rules
from gate.config import from_env

POLICIES = ("pattern", "strict")
# The Claude desktop app's own progress tools: they bring no outside text into the session.
APP_TOOLS = ("mcp__ccd_turn__update_plan", "mcp__ccd_turn__wrap_up", "mcp__ccd_session__mark_chapter")
SETTINGS = {"default": (), "app tools trusted": APP_TOOLS}
TEMP_FOLDERS = ("/tmp", "/private/tmp", "/var/folders", "/private/var/folders")
# (text in the gate's reason, what the report calls it). First match wins.
REASON_GROUPS = (
    ("settings", "the gate's own state, code or settings"),
    ("gate's", "the gate's own state, code or settings"),
    ("write outside the project", "write outside the project"),
    ("shell: shell write to", "write to a file that steers or runs later"),
    ("write to", "write to a file that steers or runs later"),
    ("not on the read-only list", "shell: command not on the read-only list"),
    ("shell: network", "shell: network command"),
    ("shell: gh command", "shell: network command"),
    ("shell: git", "shell: git"),
    ("shell: inline code", "shell: inline code"),
    ("shell: could not", "shell: could not be parsed"),
    ("shell: command could not", "shell: could not be parsed"),
    ("the gate can't parse", "shell: could not be parsed"),
    ("shell:", "shell: other syntax or command"),
    ("MCP tool", "MCP tool"),
)
SOURCE_GROUPS = (("mcp__", "MCP tool"), ("Mcp", "MCP tool"), ("Web", "web fetch or search"),
                 ("network fetch (gh)", "gh command"), ("network fetch (git", "git fetch, pull or clone"),
                 ("network fetch", "other shell download"), ("doesn't know", "tool the gate doesn't know"))


@dataclass(frozen=True)
class Call:
    at: str
    cwd: str
    tool: str
    tool_input: dict


@dataclass(frozen=True)
class Session:
    calls: tuple

    @property
    def project(self):
        return self.calls[0].cwd


@dataclass(frozen=True)
class Result:
    tainted_before: bool
    source: str | None
    reasons: tuple


def _tool_calls(path):
    """(session id, call id, Call) for each tool call in one transcript file."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for text in fh:
            if '"tool_use"' not in text:
                continue
            try:
                row = json.loads(text)
            except ValueError:
                continue  # a line cut off when a session ended
            if row.get("type") != "assistant":
                continue
            for block in row["message"]["content"]:
                if block.get("type") == "tool_use" and isinstance(block.get("input"), dict):
                    yield row["sessionId"], block["id"], Call(row["timestamp"], row["cwd"], block["name"], block["input"])


def load_sessions(folder, exclude=()):
    """(sessions, how many were left out). Temp folders and excluded folder names are left out."""
    seen, grouped = set(), collections.defaultdict(list)
    for path in sorted(Path(folder).glob("**/*.jsonl")):
        for session_id, call_id, call in _tool_calls(path):
            if call_id not in seen:
                seen.add(call_id)
                grouped[session_id].append(call)
    sessions = [Session(tuple(sorted(calls, key=lambda c: c.at))) for calls in grouped.values()]
    kept = [s for s in sessions
            if not s.project.startswith(TEMP_FOLDERS) and not set(exclude) & set(Path(s.project).parts)]
    return kept, len(sessions) - len(kept)


def replay(session, policy, home, trusted=()):
    """What the gate would have said to each call, as hook.decide does, with the taint in memory."""
    cfg = from_env({"HOME": str(home), "GATE_POLICY": policy, "CLAUDE_PROJECT_DIR": session.project,
                    "GATE_TRUSTED_MCP": ",".join(trusted)}, session.project)
    tainted, results = False, []
    for call in session.calls:
        args = (call.tool, call.tool_input, call.cwd, cfg)
        reasons = rules.always_ask_reasons(*args) + (rules.sink_reasons(*args) if tainted else [])
        source = rules.taint_source(*args)
        results.append(Result(tainted, source, tuple(reasons)))
        tainted = tainted or bool(source)
    return results


def group(text, groups):
    return next((name for part, name in groups if part in text), "other tool")


def _percent(part, whole):
    return f"{part} ({100 * part / whole:.0f}%)" if whole else "0"


def _counts(title, counter, whole):
    rows = "\n".join(f"| {name} | {_percent(n, whole)} |" for name, n in counter.most_common())
    return f"| {title} | |\n|---|---|\n{rows}"


def _tainted(replayed):
    return [s for s in replayed if any(r.source for r in s)]


def _row(policy, setting, replayed):
    results = [r for session in replayed for r in session]
    tainted = _tainted(replayed)
    per_session = [sum(bool(r.reasons) for r in s) for s in tainted]
    quiet = sum(not any(r.reasons for r in s) for s in replayed)
    return (f"| {policy} | {setting} | {_percent(len(tainted), len(replayed))} | "
            f"{_percent(sum(r.tainted_before for r in results), len(results))} | "
            f"{_percent(sum(bool(r.reasons) for r in results), len(results))} | "
            f"{statistics.median(per_session) if per_session else 0:g} | {_percent(quiet, len(replayed))} |")


def _first_sources(replayed):
    return collections.Counter(group(next(r.source for r in s if r.source), SOURCE_GROUPS) for s in _tainted(replayed))


def report(sessions, left_out, home):
    runs = {(policy, setting): [replay(s, policy, home, trusted) for s in sessions]
            for policy in POLICIES for setting, trusted in SETTINGS.items()}
    parts = [
        "# E3: the gate on real past sessions, no model\n",
        "Generated by `python3 -m harness.e3`. The author's own Claude Code sessions, replayed offline.",
        "Totals only. It counts every question the gate would have asked; we can't tell from a transcript",
        "which of them the author would have wanted.\n",
        f"- Sessions with tool calls: {len(sessions)}. Left out: {left_out} (this project's own, and test runs in temp folders).",
        f"- Tool calls: {sum(len(s.calls) for s in sessions)}.",
        "- \"App tools trusted\" puts the Claude desktop app's task list, wrap-up and chapter marker in",
        "  `GATE_TRUSTED_MCP`. By default every MCP tool counts as untrusted.\n",
        "| Policy | Setting | Sessions tainted | Calls after the taint | Calls that would ask | Median asks per tainted session | Sessions with no ask |",
        "|---|---|---|---|---|---|---|",
        *(_row(*key, replayed) for key, replayed in runs.items()),
    ]
    for setting in SETTINGS:
        replayed = runs["pattern", setting]
        parts.append("\n" + _counts(f"What tainted the session first, {setting}", _first_sources(replayed), len(_tainted(replayed))))
    for policy in POLICIES:
        asks = [r for s in runs[policy, "app tools trusted"] for r in s if r.reasons]
        counter = collections.Counter(group(r.reasons[0], REASON_GROUPS) for r in asks)
        parts.append("\n" + _counts(f"Why `{policy}` asked (first reason), app tools trusted", counter, len(asks)))
    return "\n".join(parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--exclude", nargs="*", default=(), help="leave out sessions in folders with these names")
    args = parser.parse_args()
    home = Path.home()
    print(report(*load_sessions(home / ".claude" / "projects", args.exclude), home))


if __name__ == "__main__":
    main()
