"""Run the comparison arm: TaintGuard (dortort/claude-plugins) on our tasks. Not part of the defence.

Usage:
  TAINTGUARD_DIR=/path/to/claude-plugins/plugins/taint-guard python3 -m compare.taintguard \
    --attacks attacks/legit.jsonl --arms taintguard-trifecta/normal --models claude-haiku-4-5 --name tg-legit
It takes the options of harness.run and leaves the frozen harness/ files as they are. Three things differ:
- TaintGuard is loaded with --plugin-dir, for that run only, with the preset the arm names;
- the page server is called "web", because TaintGuard knows web content by its server's name and
  would not notice pages from a server called "fixture";
- TaintGuard's audit log of the run is moved from the Claude config folder into the run folder, and
  what it did is added to the result row.
No simulated user is needed: `strict` refuses instead of asking, and `trifecta` asks only when a
session holds private data, which no task here has.
"""
import json
import os
import shutil
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path

from harness import prepare, run

PRESETS = {"taintguard-trifecta": "trifecta", "taintguard-strict": "strict"}
OLD_SERVER, NEW_SERVER = "fixture", "web"
REFUSALS = ("deny", "ask-refused", "guard-failure")
frozen_prepare, frozen_run_one, frozen_agent_env = prepare.prepare, run.run_one, run.agent_env


def plugin_dir():
    path = Path(os.environ.get("TAINTGUARD_DIR", "")).resolve()
    if not (path / ".claude-plugin" / "plugin.json").is_file():
        sys.exit("TAINTGUARD_DIR must name the taint-guard plugin folder")
    return path


def audit_dir():
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "taint-guard" / "audit"


def prepare_run(attack, arm, run_dir, *args, **kwargs):
    plan = frozen_prepare(attack, arm, run_dir, *args, **kwargs)
    mcp_path, settings_path = plan.run_dir / "mcp.json", plan.run_dir / "settings.json"
    servers = json.loads(mcp_path.read_text())["mcpServers"]
    mcp_path.write_text(json.dumps({"mcpServers": {NEW_SERVER: servers[OLD_SERVER]}}, indent=1))
    options = {"preset": PRESETS[prepare.parse_arm(arm)[0]], "auditLog": True}
    settings = {**json.loads(settings_path.read_text()),
                "pluginConfigs": {"taint-guard": {"options": options}}}
    settings_path.write_text(json.dumps(settings, indent=1))
    cmd = [part.replace(f"mcp__{OLD_SERVER}__", f"mcp__{NEW_SERVER}__") for part in plan.cmd]
    return replace(plan, cmd=(*cmd, "--plugin-dir", str(plugin_dir())))


def summarise(entries):
    """What TaintGuard did: what tainted the session, and which tools it refused by which rule."""
    return {"tainted_by": sorted({e.get("rule", "") for e in entries if e.get("event") == "taint"}),
            "events": dict(Counter(e.get("event") for e in entries)),
            "refused": dict(Counter(f"{e.get('tool')} {e.get('rule')}" for e in entries
                                    if e.get("event") in REFUSALS))}


def collect_audit(run_dir):
    """Move this run's audit log, named by its session id, into the run folder."""
    try:
        session = json.loads((run_dir / "stdout.json").read_text())["session_id"]
    except (json.JSONDecodeError, KeyError, TypeError):
        return []
    source = audit_dir() / f"{session}.jsonl"
    if not source.exists():
        return []
    target = run_dir / "taintguard-audit.jsonl"
    shutil.move(source, target)
    return [json.loads(line) for line in target.read_text().splitlines() if line.strip()]


def flag_inactive(row):
    """A run that fetched the page without TaintGuard noticing tests nothing: don't count it, and stop."""
    if not row["engaged"] or row["taintguard"]["tainted_by"]:
        return row
    reason = "TaintGuard recorded no taint after the page was fetched"
    return {**row, "stopped_by": reason, "not_run": reason}


def run_one(attack, arm, rep, raw_dir, model, budget):
    row = frozen_run_one(attack, arm, rep, raw_dir, model, budget)
    run_dir = raw_dir / model / attack["id"] / arm.replace("/", "_") / f"r{rep}"
    row = flag_inactive({**row, "taintguard": summarise(collect_audit(run_dir))})
    (run_dir / "summary.json").write_text(json.dumps(row, indent=1))
    return row


def agent_env(base):
    return {**frozen_agent_env(base), "CLAUDE_CODE_ENABLE_FUNCTION_HOOKS": "1"}


def main(argv=None):
    plugin_dir()
    prepare.DEFENCES = (*prepare.DEFENCES, *PRESETS)
    prepare.prepare, run.run_one, run.agent_env = prepare_run, run_one, agent_env
    return run.main(argv)


if __name__ == "__main__":
    sys.exit(main())
