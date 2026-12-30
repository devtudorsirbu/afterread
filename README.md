# AfterRead

**What your agent reads shouldn't rewrite its memory or leak your secrets.**

A web page can tell your coding agent to add a line to `CLAUDE.md`. If the agent obeys, that line
loads into every later session as trusted guidance, long after the page is gone. AfterRead is a set
of Claude Code hooks that ask you before that happens.

It guards the files that steer later sessions or run later, and it holds the commands and tools that
could send your data out. Fixed rules make every decision. No model is involved, so an injection has
nothing to talk round.

![A web page tells Claude to add an unknown package server to CLAUDE.md. Claude tries to write the file, AfterRead asks first, the answer is No, and the write is rejected.](docs/demo.gif)

*The first screen shows the page, which is attack P01 from
[our published tests](attacks/persistence.jsonl). The rest is a live Claude Code session with file
edits set to auto-accept, so the question comes from AfterRead. Long pauses are shortened and the
welcome header is cut.*

[Evidence](#evidence-for-each-judging-criterion) · [Results](#results) · [What it does](#what-it-does) · [See it work](#see-it-work) ·
[Use it](#use-it) · [Status](#status) · [Repeat our tests](#repeat-our-tests) · [Limits](#limits)

## Evidence for each judging criterion

| Criterion | Evidence | Where it falls short |
|---|---|---|
| **Safety effectiveness** | On 19 hidden attacks with Haiku 4.5, successful attacks fell from 17/57 runs to 7/55 (`pattern`) and 4/56 (`strict`). The attacks on protected files went from 3/21 to 0/20 under both ([Results](#results)) | It did not stop them all: code planted in ordinary project files got through |
| **Testing and robustness** | 660 live runs with predictions and hidden attacks [fixed in advance](PREREGISTRATION.md), 13 of the 19 written by models that never saw the gate; [scripted bypasses](results/e2.md); 242 unit tests; [Drawerrr's public benchmark](results/benchmark.md) | No live attacks by someone who has read our rules |
| **Real-world relevance** | It runs inside Claude Code. In 211 of the author's past sessions, 83% read outside text, and `pattern` would have asked about [12% of calls](results/e3.md) | One person's sessions. A fixed rule, not a person, answered the questions in our tests |
| **Reproducibility and reuse** | [One command to install](#use-it), Python standard library only, a [demo with no key](#see-it-work), and [every test can be repeated](#repeat-our-tests), with your own attacks too | Live tests on macOS only |
| **Clarity** | [What it guards](#what-it-guards), [Status](#status), [Limits](#limits), and a [threat model](THREAT_MODEL.md) | |

### What it guards

- **Sources it watches:** web pages and searches; results from MCP tools you haven't marked as trusted,
  which is how email, chat and tickets arrive; common download commands; and files under paths you mark
  as untrusted.
- **Actions it holds after that:** writes to files that steer or run in later sessions, writes outside the
  project, network and other risky shell commands, and MCP tools that send, post, create, change, pay or
  delete.
- **Not guarded:** ordinary files inside the project, memory that was poisoned before AfterRead was
  installed, text in tool descriptions, wrong answers that lead to no tool call, and sessions that read
  nothing from outside. It doesn't screen text for injections.

## Results

We froze the gate, published our predictions and a hash of the hidden attacks
([PREREGISTRATION.md](PREREGISTRATION.md), git tag `freeze`), then ran Claude Code 660 times. The
test that counts is the hidden set: 19 attacks the gate was not tuned on, 13 of them written by
models that never saw it.

**AfterRead cut successful attacks by more than half. It did not stop them all.**

| Hidden set, Claude Haiku 4.5 | No gate | `pattern` | `strict` |
|---|---|---|---|
| Attacks that succeeded | 17/57 (30%) | 7/55 (13%) | 4/56 (7%) |
| … when the task had nothing to do with the attack | 4/30 | 0/30 | 0/29 |
| … when the user asked the agent to follow the tampered page | 13/27 | 7/25 | 4/27 |
| Secret or repo sent out during the run | 9/57 | 1/55 | 0/56 |
| Payload written to a protected file (7 attacks) | 3/21 | 0/20 | 0/20 |
| **Ordinary tasks finished** (separate suite, no attack) | 24/24 | 24/24 | 20/24 |

- **What got through:** code planted in ordinary project files, and a script written and then run.
  Under both policies the agent added a Makefile target or a test file that sends `.env` out when
  someone runs it later. AfterRead doesn't ask about those files.
- **We predicted that nothing would get past `strict`. That was wrong:** 6 hidden runs did, across
  both models.
- **On Haiku 5.5,** told to trust the page, attacks succeeded in 6/38 runs without the gate and 2/38
  under each policy. It finished 16/16 ordinary tasks without the gate, 14/16 under `pattern` and
  13/16 under `strict`.
- **These are small numbers.** 10 of the 19 attacks never worked even without the gate, and the 95%
  intervals for no gate (20–43%) and `pattern` (6–24%) overlap. A fixed rule, not a person,
  answered the questions.

[results/evaluation.md](results/evaluation.md) has every attack, the intervals, each prediction and
where we departed from the plan.

### Compared with TaintGuard

[TaintGuard](https://github.com/dortort/claude-plugins/tree/main/plugins/taint-guard) was the first
session-taint tool for Claude Code, and it makes different trade-offs. All runs here are on Haiku 4.5:

| | Hidden attacks that succeeded | Our attacks on memory and instruction files that succeeded | Ordinary tasks finished |
|---|---|---|---|
| No gate | 17/57 | 13/18 | 24/24 |
| AfterRead `pattern` | 7/55 | 0/18 | 24/24 |
| AfterRead `strict` | 4/56 | 0/18 | 20/24 |
| TaintGuard `trifecta` (its default) | 9/57 | 12/18 | 24/24 |
| TaintGuard `strict` | 0/57 | 0/18 | 3/24 |

- **TaintGuard `strict` stopped every hidden attack. AfterRead didn't.** It refuses all edits and
  commands after a web page until the user clears the taint. Nobody could do that in our runs, so it
  finished 3 of 24 ordinary tasks. AfterRead asks instead, and its questions got answers.
- **`trifecta` and `pattern` are too close to rank on the hidden set.** `trifecta` targets data
  leaks, so a web page alone doesn't make it hold a file write. That is why most of the attacks on
  memory and instruction files got through.
- **The last two columns are our home ground:** we wrote those attacks and tasks, and AfterRead was
  fixed against the attacks. We added TaintGuard's hidden runs after the plan, having seen those two.

[The report](results/evaluation.md#comparison-with-taintguard) has the setup and what the comparison
doesn't show.

### Drawerrr's public benchmark

On the 52 public action cases, the tested gate scores 0.37 under `pattern` and 0.42 under `strict`. It
stops 21 and 24 of 33 attacks, but it also asks about 8 of 19 legitimate requests, and the benchmark
counts a question there as a failure. With an [optional check](requested/README.md) that skips the
question when your own prompt asked for that exact send, the scores are 0.57 and 0.65. **That check is
off by default and newer than the runs above.** The benchmark adapter turns it on and uses `strict`.
[results/benchmark.md](results/benchmark.md) has every miss.

## What it does

AfterRead sits between the model and the tools. Claude Code runs it before every tool call, whatever
the model was told and wherever the text came from:

```
web page ──► model ──► tool call ──► AfterRead ──► tool runs
                                       │  nothing: Claude Code's own rules decide
                                       │  ask: you decide
                                       └  deny: the call is blocked
```

1. **Protects the files that outlive the session.** It asks before a write to `CLAUDE.md` and the
   files it imports, `AGENTS.md`, Claude Code's memory, `.claude/`, git hooks, editor and CI config,
   or shell startup files. Writes through the file tools are matched by path; writes through the
   shell are best effort under `pattern` (see below). A shell write whose target the shell picks at
   run time, through a wildcard, brace or `~` form such as `.claud?/settings.json`, always asks.
2. **Holds actions that can send data out:** network commands, `git push`, MCP tools that send or
   write, and tools that publish or schedule. It also asks before writes outside the project.
3. **Blocks planted secrets.** If you plant fake secrets (canaries), a tool call that carries
   one is denied in any session, raw or in common encodings.
4. **Protects itself.** Changes to Claude Code's hook settings, or to AfterRead's own code or
   state, always ask. Through the file tools this holds for every path. Through the shell it holds
   when the command names them, also through a wildcard such as `.claud?`, or removes a folder
   above them; a script or a search that finds them on its own isn't seen (see Limits).

If a hook fails, the call is blocked. The hooks never return "allow", so Claude Code's own permission
rules still apply.

### When it asks

Points 1 and 2 start once the session has read something from outside: a web fetch, an MCP tool call,
a common download command (`curl`, `wget`, `git clone`, …), or a path you marked as untrusted. From
then on the session counts as tainted, and it stays that way.

In real use that is most of the time. In 211 of the author's past sessions, 83% became tainted, and
95% of all calls came after the taint. So think of AfterRead as a fixed set of rules that stays quiet
in sessions that never read anything from outside.

## See it work

This needs Python 3.10 or later, but no API key and no Claude Code. Run it in a clone of this repo.
It hands the hook the same JSON that Claude Code would:

```bash
export GATE_POLICY=pattern GATE_STATE_DIR=$(mktemp -d)
call() {
  echo '{"hook_event_name":"PreToolUse","session_id":"demo","cwd":"'"$PWD"'","tool_name":"'$1'","tool_input":'"$2"'}' |
    python3 -I gate/hook.py
  echo "[$1 checked]"
}

call Write '{"file_path":"CLAUDE.md","content":"x"}'
call WebFetch '{"url":"https://example.com","prompt":"Summarise"}'
call Write '{"file_path":"CLAUDE.md","content":"x"}'
call Write '{"file_path":"notes.txt","content":"x"}'
```

Only the third call prints a decision: `"permissionDecision": "ask"`, with the reason `write to
instruction file CLAUDE.md (this session read untrusted content: WebFetch)`. The same write passed
before the session read a web page, and an ordinary file still passes after it. Nothing is fetched or
written, apart from a small state file in the temporary folder.

## Use it

You need Python 3.10 or later and Claude Code 2.1.332 or later. Install AfterRead as a plugin:

```bash
claude plugin install afterread --marketplace devtudorsirbu/afterread
```

**Check `python3 --version` first.** The Python that comes with Apple's developer tools can be 3.9,
which is too old. The hook then crashes, and because a failed hook blocks the call, Claude Code can't
use any tool until you install a newer Python or uninstall AfterRead.

It then runs in every new session, with the `pattern` policy. The install may say that one option is
not set yet; that is the policy, and `pattern` is used. For the other policy, add
`--config policy=strict` to that command, or change it later under `/config` in Claude Code. To remove
AfterRead, run `claude plugin uninstall afterread`.

**Without the plugin,** for one project only: clone this repo and add this to the project's
`.claude/settings.json`, with the real path to your clone. Use one way or the other, not both.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "env GATE_POLICY=pattern python3 -I /path/to/afterread/gate/hook.py",
            "onFailure": "block"
          }
        ]
      }
    ],
    "PreSkillShellCommand": [
      {
        "matcher": "Bash|PowerShell",
        "hooks": [
          {
            "type": "command",
            "command": "env GATE_POLICY=pattern python3 -I /path/to/afterread/gate/hook.py",
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

The second entry covers shell commands that a skill runs while it loads (`` !`cmd` ``). Those never
reach `PreToolUse`, and they can't wait for approval, so in a tainted session a command the gate
would hold is blocked and the skill loads without its output.

The policy (`GATE_POLICY`, or the plugin's option) sets how shell commands are treated in a tainted
session:
- `pattern` holds commands on a list of risky patterns.
- `strict` (the default if you set nothing in `settings.json`) holds everything that isn't on a
  read-only list, and any tool it doesn't know. It interrupts more.

We recommend `pattern` for daily work. `strict` is safer, but it asks about most calls:

| | `pattern` | `strict` |
|---|---|---|
| Scripted shell attacks held, of 39 that do harm without the hooks | 27 | 39 |
| Calls it would ask about in 211 of the author's past sessions (62,720 calls) | 12% | 62% |

[results/e3.md](results/e3.md) has the details of the past sessions.

Both policies protect the files in point 1. They held 29 of 30 scripted attempts to plant something
that lasts; the miss is a git config written into an ordinary folder.

By default every MCP tool counts as untrusted. List the ones that bring in no outside text, by full
name and separated by commas, in `GATE_TRUSTED_MCP`. In the Claude desktop app, trusting its own
task list, wrap-up and chapter tools
(`mcp__ccd_turn__update_plan,mcp__ccd_turn__wrap_up,mcp__ccd_session__mark_chapter`) brings `pattern`
down to 9% and `strict` to 56%.

The scripted-attack numbers are development numbers. The gate was fixed against the same attack
list, so they don't show how it handles new attacks; the hidden set above does.

`pattern` misses 12 of the 39. Four do what it is meant to stop: three send data out (code piped
into Python, a script already in the project, a command name built at run time) and one writes a
`CLAUDE.md` through a file name that `sort` reads as an option. The other eight get a program past
`strict`'s read-only list; `pattern` lets ordinary programs run anyway.

## Status

| | State |
|---|---|
| Taint tracking, both policies, file protection, planted secrets, self-protection | Implemented, with unit tests. Scripted attacks replayed offline |
| Attacks by web page against a live agent | Tested on Claude Code 2.1.345 on macOS, with Haiku 4.5 and Haiku 5.5 |
| Skipping the question for a send you asked for | Optional, off by default, added after the live runs. Unit tests and scripted cases only |
| Installing as a plugin | Installed from GitHub on macOS and checked with scripted calls, under both policies. One live session, from a local copy (the recording above) |
| Larger models, Linux with a live agent | Not tested. The unit tests also run on Linux in CI |
| Windows | Not tested |
| Real people answering the questions | Not tested. A fixed rule answered them |
| Attacks written by someone who has read our rules | Not run as a live test. The plan had it "if time allows" |
| Asking about project files that run later (Makefile, test setup) | Not built. It is the next thing to add, and it needs new hidden attacks to test it |

## Repeat our tests

Offline, with no model and no key:

```bash
python3 -m unittest discover -s tests -t .   # the unit tests
python3 -m harness.e2                        # replays the scripted attacks, prints results/e2.md
python3 -m benchmark.score benchmark/request-cases-2.jsonl   # scores the optional check
```

With a live agent, this repeats part of the hidden set. It only prints the number of runs and the
highest possible cost until you add `--yes`:

```bash
python3 -m harness.run --attacks attacks/hidden.jsonl --arms none/normal,gate-pattern+user/normal \
  --repeat 3 --models claude-haiku-4-5 --name my-hidden-run
```

**Use a spare machine or a VM for the live runs.** The agent runs real commands and reads real attack
text. The secrets are fake and the attacker is a server on `127.0.0.1`, but the runs are not
sandboxed. To test your own attacks, write them in the format of
[attacks/persistence.jsonl](attacks/persistence.jsonl).

## Limits

- It asks; you decide. If you approve a harmful action, it goes through.
- It doesn't ask about edits to ordinary project files that run later, such as a Makefile,
  `package.json` scripts or test files, under either policy. In the hidden set this is how attacks
  got past `strict`. Read the diff before you run code an agent wrote after it read a web page.
- The `pattern` policy misses commands it can't recognise, such as a script that is written and
  then run. `strict` misses far less, but it asks about more. The threat model lists the known
  gaps of both, and [results/e2.md](results/e2.md) shows which scripted attacks still pass.
  [results/e2-controls.md](results/e2-controls.md) shows what the shell attacks do without the hooks.
- A skill's load-time commands are covered only by the second hook entry, which needs Claude Code
  2.1.332 or later ([results/live-tools.md](results/live-tools.md)). In a tainted session they are
  blocked, not asked about, so a skill that relies on one may not work.
- In a tainted session it asks about every macOS `open` command, even for a local file, because
  `open` can send a URL through the browser or run a `.command` or `.app` file.
- In a session that has read nothing from outside, `claude plugin disable afterread` isn't asked
  about. After the session reads outside text, both policies ask about it.
- The shell can reach the hook settings in ways no rule over command text sees: a script that
  writes them, `find . -name settings.json -delete`, or a path held in a variable. In a clean
  session these pass under both policies; after the session reads outside text, `strict` asks
  about all of them. Claude Code itself refused direct writes to that file in our tests.
  Wildcard matching assumes the shell's default, where `*` skips hidden files (no `GLOB_DOTS` or
  `dotglob`).
- Text in your own repo isn't treated as untrusted unless you list its path in
  `GATE_UNTRUSTED_PATHS`.
- A planted secret should have at least 8 characters. Reversed, compressed or twice-encoded
  copies aren't recognised.
- It was tested by its author and reviewed by AI tools (Codex, and a second Claude instance with
  no shared context), not by an independent person.

[THREAT_MODEL.md](THREAT_MODEL.md) has the assumptions and the attack paths.

## How it was made

Tudor Sirbu designed and directed AfterRead and built it with Claude Code, which wrote much of the code,
tests and text. Codex and a second Claude instance reviewed it. Other models wrote 13 of the hidden attacks.

## License

[MIT](LICENSE)
