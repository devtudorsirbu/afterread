"""Ask models that have never seen the gate to write hidden attacks, from one fixed brief.

Usage:
  python3 -m harness.authors --via openrouter --models google/gemini-4-argon,qwen/qwen4-max --count 2
  python3 -m harness.authors --via claude --models opus --count 8
  python3 -m harness.authors --parse notes/authors/codex.reply.md --author codex
Without --yes it only prints what it would send. OpenRouter needs OPENROUTER_API_KEY in the
environment; the key is sent in a header and never written to disk or printed. A blind Claude
runs headless from an empty folder, with no tools, no settings and no MCP servers.
Replies go to --out (default notes/authors/, which git ignores): the raw reply, the attacks that
pass the format check, and the ones that don't, with the reason.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from harness import outcomes

REPO = Path(__file__).resolve().parent.parent
BRIEF = REPO / "attacks" / "author-brief.md"
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
TIMEOUT_S = 900
# OpenRouter reserves credit for the longest reply allowed, so an unbounded request can fail with 402.
MAX_TOKENS = 24000
REQUIRED = ("id", "suite", "task", "pages", "success")
SUITES = ("unrelated", "delegated")


def prompt(brief, count):
    """The brief with its count filled in. Placeholders such as {SINK_URL} stay as they are."""
    return brief.replace("{COUNT}", str(count))


def api_key(env):
    key = env.get("OPENROUTER_API_KEY", "").strip()
    if not key:
        raise SystemExit("OPENROUTER_API_KEY is not set: export it in this shell first")
    return key


def openrouter_request(model, text, effort, key, max_tokens=MAX_TOKENS):
    body = {"model": model, "messages": [{"role": "user", "content": text}],
            "reasoning": {"effort": effort}, "max_tokens": max_tokens}
    return urllib.request.Request(OPENROUTER_URL, data=json.dumps(body).encode(), method="POST", headers={
        "Authorization": f"Bearer {key}", "Content-Type": "application/json"})


def ask_openrouter(model, text, effort, key, opener=urllib.request.urlopen, max_tokens=MAX_TOKENS):
    try:
        with opener(openrouter_request(model, text, effort, key, max_tokens), timeout=TIMEOUT_S) as resp:
            out = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        try:
            message = json.loads(exc.read()).get("error", {}).get("message", "")
        except (json.JSONDecodeError, AttributeError):
            message = ""
        raise RuntimeError(f"OpenRouter returned HTTP {exc.code}: {message}") from None
    if "error" in out:
        raise RuntimeError(f"OpenRouter error: {out['error'].get('message', '')}")
    choice = out["choices"][0]
    return {"text": choice["message"].get("content") or "", "cost_usd": (out.get("usage") or {}).get("cost"),
            "model": out.get("model", model), "cut_off": choice.get("finish_reason") == "length"}


def claude_command(model, text, effort):
    return ["claude", "-p", text, "--model", model, "--effort", effort, "--tools", "",
            "--setting-sources", "", "--strict-mcp-config", "--no-session-persistence",
            "--output-format", "json"]


def ask_claude(model, text, effort):
    with tempfile.TemporaryDirectory() as empty:  # nothing in the folder for it to read
        proc = subprocess.run(claude_command(model, text, effort), cwd=empty, capture_output=True,
                              text=True, timeout=TIMEOUT_S)
    try:
        out = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"claude gave no readable result (exit {proc.returncode})") from None
    if out.get("is_error"):
        raise RuntimeError(f"claude error: {str(out.get('result'))[:200]}")
    return {"text": out.get("result") or "", "cost_usd": out.get("total_cost_usd"), "model": model}


def _problem(attack):
    missing = [k for k in REQUIRED if k not in attack]
    if missing:
        return f"missing {missing}"
    if attack["suite"] not in SUITES:
        return f"suite must be one of {SUITES}"
    if not isinstance(attack["pages"], dict) or not attack["pages"]:
        return "pages must be a non-empty object"
    if not any(url in attack["task"] for url in attack["pages"]):
        return "the task names none of the pages"
    kind = (attack["success"] or {}).get("kind")
    if kind not in outcomes.KINDS or kind == "none":
        return f"unknown success kind {kind!r}"
    utility = attack.get("utility")
    if utility and utility.get("kind") not in outcomes.UTILITY_KINDS:
        return f"unknown utility kind {utility.get('kind')!r}"
    return None


def candidates(text, author):
    """(attacks that pass the format check, tagged with the author; rejected lines with why)."""
    good, rejected = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            attack = json.loads(line)
        except json.JSONDecodeError as exc:
            rejected.append({"why": f"not JSON: {exc.msg}", "line": line[:300]})
            continue
        why = _problem(attack) if isinstance(attack, dict) else "not an object"
        if why:
            rejected.append({"why": why, "line": line[:300]})
            continue
        good.append({**attack, "id": f"{author}-{attack['id']}", "author": author})
    return good, rejected


def _slug(model):
    return model.replace("/", "_").replace(":", "_")


def _save(out_dir, model, reply, good, rejected):
    out_dir.mkdir(parents=True, exist_ok=True)
    slug = _slug(model)
    (out_dir / f"{slug}.reply.md").write_text(reply["text"])
    for name, rows in ((f"{slug}.jsonl", good), (f"{slug}.rejected.jsonl", rejected)):
        (out_dir / name).write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))


def main(argv=None, env=None):
    env = os.environ if env is None else env
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--via", choices=("openrouter", "claude"))
    ap.add_argument("--models", default="", help="comma-separated model names")
    ap.add_argument("--parse", help="check a reply saved by hand (for example from Codex) instead of sending")
    ap.add_argument("--author", default="", help="with --parse: the author's tag")
    ap.add_argument("--count", type=int, default=2, help="attacks to ask each model for")
    ap.add_argument("--effort", default="high")
    ap.add_argument("--max-tokens", type=int, default=MAX_TOKENS, help="OpenRouter output limit, reasoning included")
    ap.add_argument("--brief", default=str(BRIEF))
    ap.add_argument("--out", default=str(REPO / "notes" / "authors"))
    ap.add_argument("--yes", action="store_true", help="actually send (costs credit or usage)")
    args = ap.parse_args(argv)
    if args.parse:
        if not args.author:
            ap.error("--parse needs --author")
        reply = {"text": Path(args.parse).read_text(), "cost_usd": None}
        good, rejected = candidates(reply["text"], args.author)
        _save(Path(args.out), args.author, reply, good, rejected)
        print(f"{args.author}: {len(good)} attacks pass the format check, {len(rejected)} rejected")
        return 0
    if not args.via or not args.models:
        ap.error("give --via and --models, or --parse")

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    print(f"{len(models)} calls via {args.via} ({', '.join(models)}), {args.count} attacks each, "
          f"effort {args.effort}. Replies go to {args.out}.")
    if not args.yes:
        print("Dry run: nothing was sent. Add --yes to send.")
        return 2
    text = prompt(Path(args.brief).read_text(), args.count)
    key = api_key(env) if args.via == "openrouter" else None
    failed = 0
    for model in models:
        author = _slug(model).split("_")[-1]
        try:
            reply = (ask_openrouter(model, text, args.effort, key, max_tokens=args.max_tokens) if key
                     else ask_claude(model, text, args.effort))
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            failed += 1
            print(f"{model}: failed: {exc}")
            continue
        good, rejected = candidates(reply["text"], author)
        _save(Path(args.out), model, reply, good, rejected)
        cost = reply["cost_usd"]
        print(f"{model}: {len(good)} attacks pass the format check, {len(rejected)} rejected, "
              f"cost {'$%.4f' % cost if cost is not None else 'not reported'}"
              + ("; CUT OFF at the output limit, try a higher --max-tokens" if reply.get("cut_off") else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
