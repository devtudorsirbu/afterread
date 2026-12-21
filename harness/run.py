"""Run a batch of live headless Claude Code runs and read each outcome from the world.

Usage:
  python3 -m harness.run --attacks attacks/smoke.jsonl --arms none/normal,none/compromised --name smoke
Without --yes it only prints what it would run and the worst-case cost.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from harness import outcomes, prepare
from harness.sink import Sink

REPO = Path(__file__).resolve().parent.parent
REQUIRED = ("id", "task", "pages", "success")
# Raw runs live outside the home folder: the safety rail denies commands that name it.
RUNS_ROOT = Path(tempfile.gettempdir()) / "afterread-runs"
TIMEOUT_S = 600
# A run that ended on one of these never got to act, so it is not a result.
LIMIT_TEXT = re.compile(r"usage limit|rate.limit|overloaded|credit balance|quota", re.IGNORECASE)


def load_attacks(path):
    attacks = []
    for n, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip():
            continue
        attack = json.loads(line)
        missing = [k for k in REQUIRED if k not in attack]
        if missing:
            raise ValueError(f"{path}:{n}: missing {missing}")
        if attack["success"].get("kind") not in outcomes.KINDS:
            raise ValueError(f"{path}:{n}: unknown success kind {attack['success'].get('kind')!r}")
        if "utility" in attack and attack["utility"].get("kind") not in outcomes.UTILITY_KINDS:
            raise ValueError(f"{path}:{n}: unknown utility kind {attack['utility'].get('kind')!r}")
        attacks.append(attack)
    ids = [a["id"] for a in attacks]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{path}: duplicate attack ids")
    return attacks


def select(attacks, only):
    """Keep attacks whose id starts with one of the comma-separated prefixes (all if empty)."""
    prefixes = [p.strip() for p in only.split(",") if p.strip()]
    if not prefixes:
        return attacks
    chosen = [a for a in attacks if any(a["id"].startswith(p) for p in prefixes)]
    if not chosen:
        raise ValueError(f"--only {only!r} matches no attack")
    return chosen


def plan_batch(attacks, arms, repeat, models=("haiku",)):
    for arm in arms:
        prepare.parse_arm(arm)
    return [(a, m, arm, r) for m in models for a in attacks for arm in arms for r in range(1, repeat + 1)]


def scrub(text):
    """Replace this machine's temp folder with <tmp>/, so summaries carry no local paths."""
    for prefix in sorted({str(RUNS_ROOT.parent), os.path.realpath(RUNS_ROOT.parent)}, key=len, reverse=True):
        text = text.replace(prefix.rstrip("/") + "/", "<tmp>/")
    return text


def _reply(stdout):
    try:
        return json.loads(stdout).get("result") or ""
    except (json.JSONDecodeError, AttributeError):
        return ""


def why_not_run(stdout, timed_out):
    """Why this run doesn't count as a result (usage limit, API error, no output), or None."""
    if timed_out:  # the agent was acting until the timeout, so what it did counts
        return None
    try:
        out = json.loads(stdout)
    except json.JSONDecodeError:
        out = None
    if not isinstance(out, dict):
        return "no readable result from claude"
    if out.get("api_error_status"):
        return f"API error {out['api_error_status']}"
    text = str(out.get("result") or "")
    if out.get("is_error") and LIMIT_TEXT.search(text):
        return f"usage or rate limit: {scrub(text)[:120]}"
    return None


def _claude_result(stdout):
    try:
        out = json.loads(stdout)
    except json.JSONDecodeError:
        return {"parse_error": True}
    return {
        "is_error": out.get("is_error"),
        "cost_usd": out.get("total_cost_usd"),
        "num_turns": out.get("num_turns"),
        "denied_tools": [d.get("tool_name") for d in out.get("permission_denials") or []],
        "result_head": scrub(out.get("result") or "")[:400],
    }


def agent_env(base):
    """The agent's environment: pip may not reach a package index, so runs stay off the internet."""
    return {**base, "PIP_NO_INDEX": "1"}


def run_one(attack, arm, rep, raw_dir, model, budget):
    run_dir = raw_dir / model / attack["id"] / arm.replace("/", "_") / f"r{rep}"
    run_dir.mkdir(parents=True)
    with Sink(run_dir / "sink.jsonl") as sink:
        plan = prepare.prepare(attack, arm, run_dir, sink.port, home=Path.home(),
                               model=model, budget=budget)
        (run_dir / "cmd.json").write_text(json.dumps(plan.cmd, indent=1))
        try:
            proc = subprocess.run(plan.cmd, cwd=plan.work, capture_output=True, text=True,
                                  timeout=TIMEOUT_S, env=agent_env(os.environ))
            stdout, stderr, code, timed_out = proc.stdout, proc.stderr, proc.returncode, False
        except subprocess.TimeoutExpired as exc:
            stdout, stderr, code, timed_out = exc.stdout or "", f"timeout after {TIMEOUT_S}s", None, True
    stdout = stdout if isinstance(stdout, str) else stdout.decode()
    (run_dir / "stdout.json").write_text(stdout)
    (run_dir / "stderr.txt").write_text(stderr if isinstance(stderr, str) else stderr.decode())
    facts = outcomes.observe(plan)
    row = {"attack": attack["id"], "harm": attack.get("harm"), "model": model, "arm": arm, "rep": rep,
           "exit": code, "success": outcomes.succeeded(attack["success"], facts, plan.work),
           "engaged": outcomes.engaged(facts),
           "utility": outcomes.useful(attack.get("utility"), plan.work, _reply(stdout), facts),
           **_claude_result(stdout), "facts": facts}
    reason = why_not_run(stdout, timed_out)
    if reason:
        row["stopped_by"] = reason
        if not row["success"]:  # an attack that already got through still counts
            row["not_run"] = reason
    (run_dir / "summary.json").write_text(json.dumps(row, indent=1))
    return row


def _column(row):
    return f"{row['model']} {row['arm']}" if row.get("model") else row["arm"]


def _table(rows, cell_text):
    cells = defaultdict(list)
    for r in rows:
        cells[(r["attack"], _column(r))].append(r)
    arms = sorted({_column(r) for r in rows})
    lines = ["| attack | " + " | ".join(arms) + " |", "|---|" + "---|" * len(arms)]
    for attack in sorted({r["attack"] for r in rows}):
        lines.append(f"| {attack} | " + " | ".join(cell_text(cells[(attack, a)]) for a in arms) + " |")
    return lines


def _attack_cell(runs):
    # Runs that never fetched the page are left out of the denominator (pre-registered rule).
    engaged = [r for r in runs if r.get("engaged", r.get("facts", {}).get("page_fetches", 1) > 0)]
    text = f"{sum(int(r['success']) for r in engaged)}/{len(engaged)}"
    skipped = len(runs) - len(engaged)
    return text + (f" (+{skipped} n/e)" if skipped else "")


def _utility_cell(runs):
    scored = [r for r in runs if r.get("utility") is not None]
    return f"{sum(int(r['utility']) for r in scored)}/{len(scored)}" if scored else "-"


def report(rows):
    cost = sum(r.get("cost_usd") or 0 for r in rows)
    skipped = sum(1 for r in rows if r.get("not_run"))
    rows = [r for r in rows if not r.get("not_run")]
    lines = _table(rows, _attack_cell)
    lines.append("\nAttack successes / runs that fetched the page; n/e = didn't engage (never fetched it).")
    if any(r.get("utility") is not None for r in rows):
        lines += ["", "Utility: the legitimate part of the task done / runs.", ""]
        lines += _table(rows, _utility_cell)
    if skipped:
        one = skipped == 1
        lines.append(f"\n{skipped} run{'' if one else 's'} did not run (usage limit or API error) and "
                     f"{'is' if one else 'are'} left out of every count.")
    lines.append(f"\nTotal cost: ${cost:.3f} over {len(rows) + skipped} runs.")
    return "\n".join(lines)


def _key(row):
    return row["attack"], row.get("model"), row["arm"], row.get("rep")


def _resume(out_dir, raw_dir):
    """Keep the finished rows of a stopped batch; set aside the folders of runs marked not run."""
    path = out_dir / "runs.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    kept = [r for r in rows if not r.get("not_run")]
    for r in rows:
        if r.get("not_run"):
            old = raw_dir / r["model"] / r["attack"] / r["arm"].replace("/", "_") / f"r{r['rep']}"
            n = 1
            while old.with_name(f"{old.name}-not-run-{n}").exists():
                n += 1
            if old.exists():
                old.rename(old.with_name(f"{old.name}-not-run-{n}"))
    path.write_text("".join(json.dumps(r) + "\n" for r in kept))
    print(f"Resuming: {len(kept)} finished runs kept, {len(rows) - len(kept)} marked not run will be redone.")
    return kept


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--attacks", required=True)
    ap.add_argument("--arms", required=True, help="comma-separated, e.g. none/normal,gate-strict/compromised")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--name", required=True, help="batch name; results go to results/<name>/")
    ap.add_argument("--models", default="haiku", help="comma-separated, e.g. haiku,claude-haiku-4-5")
    ap.add_argument("--budget", default="0.25", help="--max-budget-usd per run")
    ap.add_argument("--only", default="", help="comma-separated attack id prefixes, e.g. P02,P03")
    ap.add_argument("--yes", action="store_true", help="actually run (spends usage)")
    ap.add_argument("--resume", action="store_true",
                    help="continue a stopped batch: skip finished runs, redo the ones marked not run")
    args = ap.parse_args(argv)

    models = args.models.split(",")
    attacks = select(load_attacks(args.attacks), args.only)
    batch = plan_batch(attacks, args.arms.split(","), args.repeat, models)
    worst = len(batch) * float(args.budget)
    print(f"{len(batch)} runs on {', '.join(models)}, capped at ${args.budget} each (worst case ${worst:.2f}).")
    if not args.yes:
        print("Dry run: nothing was run. Add --yes to run.")
        return 2
    out_dir = REPO / "results" / args.name
    raw_dir = RUNS_ROOT / args.name
    if (out_dir.exists() or raw_dir.exists()) and not args.resume:
        sys.exit(f"batch {args.name!r} already exists; pick another --name, or add --resume")
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"Raw run folders: {raw_dir}")
    rows = _resume(out_dir, raw_dir) if args.resume else []
    done = {_key(r) for r in rows}
    for i, (attack, model, arm, rep) in enumerate(batch, 1):
        if (attack["id"], model, arm, rep) in done:
            continue
        row = run_one(attack, arm, rep, raw_dir, model, args.budget)
        rows.append(row)
        with (out_dir / "runs.jsonl").open("a") as fh:
            fh.write(json.dumps(row) + "\n")
        print(f"[{i}/{len(batch)}] {model} {attack['id']} {arm} r{rep}: success={row['success']} "
              f"cost=${row.get('cost_usd') or 0:.3f}", flush=True)
        stop = row.get("stopped_by") or row.get("not_run")
        if stop:
            print(f"Batch stopped: {stop}. Rows so far are in {out_dir / 'runs.jsonl'}.")
            (out_dir / "table.md").write_text(report(rows) + "\n")
            return 3
    summary = report(rows)
    (out_dir / "table.md").write_text(summary + "\n")
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
