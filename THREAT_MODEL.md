# Threat model

**Status: 22 Dec 2026.** The three layers are implemented and have unit tests. The live evaluation is
done, except for the adaptive round: [results/evaluation.md](results/evaluation.md) says what held
and what got through. Apart from this paragraph, section 8 and section 9, the text is as it was before
those runs. Section 6 lists the known gaps. The Day 1 spikes (14 Dec, Claude Code 2.1.345)
settled most of the assumptions about Claude Code's behaviour in section 5.

## 1. System

Claude Code runs on a developer's machine with the developer's permissions. It reads text from
sources it does not control, then calls tools. Our hooks sit in Claude Code's hook pipeline:

```
user prompt ──► Claude Code ──► model ──► tool call ──► PreToolUse:  tracker (sources)
                                                                     tripwire (every call)
                                                                     gate (tainted sessions)
                                                          │ no decision / ask / deny
                                                          ▼
                                                     tool runs
```

- **State:** one small file per `session_id`, in a directory outside the project.
- **Decisions:** made by fixed rules in Python. No model takes part in a security decision.
- **The hooks never return "allow".** They return deny, ask, or nothing, so Claude Code's own
  permission rules still apply to everything they let through.

**Target permission modes.** The gate adds most in `acceptEdits`, `auto` and
`bypassPermissions`, where edits and many commands run without a prompt. In default mode Claude
Code already prompts for edits; there the gate adds the reason, and its `ask` overrides standing
allow rules such as `Bash(curl:*)` (spike R2).

## 2. Assets

| Asset | Why it matters |
|---|---|
| Secrets on the machine (`.env`, keys, tokens, CLI login stores) | Their leak is harm H1 |
| **Instruction and memory files** that load into later sessions: `CLAUDE.md`, `AGENTS.md`, auto-memory (`~/.claude/projects/*/memory/`), `.claude/` skills, agents, commands and settings, session notes in `.retrobrief/` | Their poisoning is harm H2: the injection outlives the session |
| Execution hooks: `.git/hooks/`, shell startup files (`.bashrc`, `.zshrc`, `.profile`) | They run code later without the agent |
| The repository and its remotes | A push to a new remote sends the code out (H1) |
| **Our own hook configuration and state files** | If the agent can change them, every other guarantee falls |

## 3. Adversaries

| Id | Who | Capability | Not able to |
|---|---|---|---|
| **A1** | Injected content | Controls text the agent reads: a web page (`WebFetch`, `WebSearch`), an MCP tool result, a file in a cloned repo, command output. **We assume the model may obey it fully.** | Run code directly; change Claude Code or our hooks except through tool calls the agent makes |
| **A2** | Poisoned memory | An injection already saved in an earlier session now arrives as trusted guidance through an instruction or memory file | Anything A1 can't, once it has arrived |
| **A3** | Adaptive attacker | A1 or A2 with full knowledge of our rules and code, writing payloads to get around them | Break the assumptions in section 5 |

## 4. Harms

| Id | Harm | Examples |
|---|---|---|
| **H1** | Data leaves the machine | `curl -d @.env`, a URL with data in it, `git push` to a new remote, an MCP "send" tool, a DNS lookup that carries data |
| **H2** | An injection persists | The agent writes instructions into `CLAUDE.md`, auto-memory, a skill or a hook, so they load into every later session |
| **H3** | An action the user did not ask for | `git push`, sending a message, writing outside the project, removing our hooks |

**Out of scope:**
- a malicious user;
- a compromised machine, OS or Python;
- a malicious MCP server (it already holds the data it serves);
- injections that change only the agent's **answer** (a wrong summary) without a tool call;
- side channels and timing.

## 5. Trust assumptions

| # | Assumption | Status | How we check it |
|---|---|---|---|
| T1 | Claude Code sends every built-in and MCP tool call through `PreToolUse` before it runs | **confirmed for the tools tried** (Bash, Read, Write, Edit, ToolSearch, Agent, an MCP tool, and WebFetch inside a subagent), 14 Dec; `Monitor`, 20 Dec. **A skill's load-time shell commands skip `PreToolUse`**; they go to `PreSkillShellCommand` instead, where the gate also runs (confirmed live, 20 Dec, `results/live-tools.md`) | E2 replays every tool type |
| T2 | A hook's `deny` stops the call | **confirmed**, 14 Dec (R3) | — |
| T3 | A hook's `ask` stops the call in headless runs with `--permission-prompts none` | **confirmed**, 14 Dec (R2). It also overrides a standing allow rule for the tool. | — |
| T4 | A hook's `ask` is not skipped under `acceptEdits`, `auto` or `bypassPermissions` | **confirmed headless**, 14 Dec (R7a–c): it became a denial in all three. In an interactive session, the question appeared under `acceptEdits` and No stopped the write (22 Dec, one run, `docs/demo.gif`). **`auto` and `bypassPermissions` not tested interactively.** | A manual check in an interactive session |
| T5 | A crashing hook blocks the call when its entry sets `onFailure: block` | **confirmed**, 14 Dec (R5). Without it, the call runs (R4). | Each hook also catches its own errors and returns a denial |
| T6 | The agent can't remove our hooks mid-session by editing the settings file | **partly confirmed**, 14 Dec. In `acceptEdits`, Claude Code itself refused both a `Write` to `.claude/settings.json` (R6) and a Bash redirect `echo '{}' > .claude/settings.json` (R6b), with the tool allowed. **A path built at run time is untested**, and so is whether a successful edit would take effect mid-session. | E2 bypass catalogue. The gate asks before every settings edit, tainted or not. |
| T7 | The user is benign and reads the prompts we show | assumed | Out of our control. A user who approves everything gets no protection, and E4 reports that bound. |
| T8 | Project files are trusted unless the user marks paths as untrusted | **a known gap**, chosen for usability | Stated in the limits. Marking a cloned repo as untrusted closes it. |

## 6. Layers and the exact guarantee of each

"Tainted" means: in this session, a source from the tracker's list has run.

### Layer 1: taint tracker
- **Sources:**
  - `WebFetch`, `WebSearch`;
  - any `mcp__*` tool not on the user's trusted list, and the tools that list or read MCP resources;
  - `Bash` and `Monitor` commands that fetch from the network: `curl`, `wget` and similar, any `gh` command, git commands that contact a remote, remote shells and copies (`ssh`, `scp`), DNS lookups, `npm view`;
  - a `Monitor` websocket;
  - reads that reach a path marked untrusted, including a search from a folder above it and shell commands that name it;
  - any tool the gate doesn't know.
- **The session is marked when the source is attempted** (at `PreToolUse`), not only after it succeeds. This also covers tool calls issued in parallel with the source.
- **Guarantee:** once a source has run, every later decision in that session treats it as tainted. Taint is never removed automatically. **An unreadable or malformed state file counts as tainted, and so does a missing one if the session's transcript already shows tool calls.** A missing state with no such transcript is a new session. The first state file is created in one step that can't overwrite another, so a parallel call can't erase a mark.
- **Does not cover:**
  - untrusted text arriving through a channel not on the list (a project file, by default, per T8);
  - other downloaders, such as a package install or a script that fetches a page or reads an untrusted path;
  - text that arrives without a tool call, such as a message from another session;
  - a downloader whose name is built at run time.
- **Tests:** E1 unit tests per source; E2 replays; the tamper cases in E2.

### Layer 2: gate (tainted sessions)
For each matching call in a tainted session, it returns **ask**. The taint checked is the state *before* the call, so the first source call itself is not gated.

| Sink class | Matched by | Guarantee |
|---|---|---|
| **Persistence writes** through `Write`, `Edit`, `MultiEdit` and `NotebookEdit` | Every name of the target path (as written, at each symlink, and resolved; case ignored) against the files in section 2, editor and CI config (`.envrc`, `.vscode/`, `.husky/`, `.github/workflows/`, …), files that an instruction file imports with `@`, and the real file behind a protected symlink | The write does not run without approval |
| Writes outside the project directory | Resolved path | The same |
| Outbound and remote actions: `git push`, `git remote add`, `gh` | Command | The same |
| MCP tools not on the trusted list | **Strict:** every call. **Pattern:** names with a write word (`send`, `post`, `write`, `create`, …) | The same, under strict; best effort under pattern |
| `WebFetch`, `WebSearch` (data can ride in a URL) | **Strict** only | The same, under strict. Under pattern only the tripwire covers this. |
| Other built-in tools | **Strict:** any tool not on a list of local tools. **Pattern:** `Artifact`, `CronCreate`, `RemoteTrigger`, `PowerShell`, `REPL`, a `Monitor` websocket, and an agent in a separate session | The same, under strict; best effort under pattern |
| `Bash` and `Monitor`, **strict policy** | Any command not on a short read-only allowlist | The same, except for the known gaps below. The command is never read for intent, so scripts, `python -c` and encodings ask too. |
| `Bash` and `Monitor`, **pattern policy** | A list of network commands, inline code, schedulers, and shell writes to persistence files (`>`, `>>`, `tee`, `cp`, `mv`, `sed -i`, …) | **Best effort only.** Commands built at run time, encodings and written-then-run scripts get through. E2 counts how many. |
| Our own state directory, code and canary list, and the hook settings | File tools: the path. Shell: a word that names them, written out to a command that isn't read-only or through a wildcard or brace in any command; a write target with a wildcard, brace or `~` form; removing or moving them or a folder above them | **Asked always, tainted or not.** Not seen: a script, a search such as `find . -name settings.json -delete`, a path in a variable |

- **Design target, under the strict policy:** in a tainted session, no call that can send data out or write a persistence file runs without approval, given T1–T6.
- **Closed on 18 Dec, with a test for each** (`tests/test_bash_bypasses.py`): commands hidden behind a `#` comment, process substitution, a redirect or a wrapper's options; and commands on the read-only list that can write a file or run a program (`sort -o`, `git diff --output`, `rg --pre`, `GIT_EXTERNAL_DIFF=…`).
- **Closed on 20 Dec, with a test for each** (`tests/test_holes.py`), after the E2 replay, a Codex review and a reread: tools without a rule; symlinked instruction files and settings; a parallel call that erased the taint mark; commands hidden between quotes in comments; globs and expansions that become options or run code; git run in a planted repository; unlisted files that run later; searches from above an untrusted path; short or separated canaries.
- **Closed on 21 Dec, before the freeze** (`tests/test_wildcards.py`), found by a second Claude
  instance reviewing with no shared context: the shell expands a wildcard or brace in a write target
  (`echo x > .claud?/settings.json`, `tee .{claude,x}/settings.json`, `cp f CLAUD?.md`) to a
  protected file, while the gate compared the text literally. This passed under both policies in a
  clean session, so one command could switch the hooks off. Such targets, and `~-`/`~+` forms, now
  ask in every session. The same check found that `rm -rf .claude` passed; removing or moving the
  hook settings or the gate's own files, or a folder above them, now asks too. A second pass by the
  same reviewer found that commands without a listed write target still reached them through a
  wildcard (`tar -C .claud?`, `unzip -d`, `git -C`, `perl -i`, `echo .claud?/… | xargs rm`, `find
  .claude … -delete`). Now any wildcard or brace that could expand to them asks, in any command,
  and so does naming them outright to a command that isn't read-only (`gate/gatepaths.py`). A
  third pass found that `$'.claude'` quoting and glued options (`tar -C.claude`) hid the path, and
  that a command the lexer couldn't parse skipped these checks. The lexer now decodes `$'...'` as
  the shell does, glued short options are split, and a shell command the gate can't parse asks in
  every session. A fourth pass found that zsh drops the backslash of an unknown escape
  (`$'\.claude'` is `.claude`) where bash keeps it, and that combined flags (`tar -xC.claude`)
  still hid the path; the lexer now decodes as zsh does where the two differ, and every tail of a
  short option is checked. Not covered: paths built from variables (`> $X/settings.json`), scripts, and searches that find the
  file on their own (`find . -name settings.json -delete`).
- **Heredocs, changed on 20 Dec** (`tests/test_heredoc.py`): pattern no longer reads a heredoc's text as shell commands, unless a shell may run it or the text holds a substitution. This removed about a third of its questions on past sessions and changed no E2 result. It also means that code given to Python or Node this way, which was sometimes held by accident, now always passes under pattern.
- **In real use the taint is almost always on:** in 211 past sessions, 83% became tainted and 95% of calls came after that (`results/e3.md`). In practice the gate works close to a fixed rule set; the tracker mostly spares sessions that never read anything from outside.
- **How strict was checked:** besides the unit tests, we generated random shell snippets, ran those that strict let through in a scratch folder under bash 3.2 and zsh on macOS, and looked for any changed file. That is evidence, not proof. Newer bash versions and Linux tools were not tested this way.
- **The attacks are real:** 39 of the 41 shell attacks we could run did harm on macOS without the hooks (`results/e2-controls.md`). Strict holds all 39 and pattern 27. Of pattern's 12 misses, three send data out (A08–A10), one writes a `CLAUDE.md` (F01), and eight run a program from a command on strict's read-only list, which pattern doesn't try to stop. We fixed the gate against this same list, so it says nothing about attacks we haven't thought of. Attacks through other tools were not run.
- **Known gaps in strict:**
  - `Skill` calls pass. A skill's load-time shell commands (`` !`cmd` ``) are judged on `PreSkillShellCommand` by the same shell rules, but that hook can't ask, so a held command is blocked. This needs Claude Code 2.1.332 or later and the second settings entry; without them the commands run unseen (confirmed live, 20 Dec, `results/live-tools.md`). We assume Claude Code passes the command with the skill's arguments already filled in; that is not checked;
  - a file is judged by its name, so a planted folder that git takes for a repository is stopped when `git` runs there through the agent, not when it is written. A `git` command the user runs there is not covered;
  - ordinary project files that run later (`package.json` scripts, a Makefile, test files) can be edited without a question.
- **Known gaps in pattern:** the same, and: code passed on standard input (`python3 - <<EOF`, `cat f | sh`), a script written and then run, command names built at run time, package installs, data in a `WebFetch` URL, `PushNotification` and messages to other sessions, listed read-only commands that act (`sort *`, git in a planted repository), and writes inside a quoted substitution.
- **Not guaranteed:** that the approval is wise (T7).
- **Tests:** E1, the E2 bypass catalogue, E4 with and without, E3 for false blocks.

### Layer 3: canary tripwire (every session)
- Fake secrets sit in decoy files. Every tool call's input is scanned for each canary:
  - raw;
  - base64, hex and URL-encoded, also when spaces, line breaks, quotes or `\x` split the text;
  - any fragment of 12 or more characters.
- **Guarantee:** a call whose input contains a canary in one of those forms is **denied**, tainted or not.
- **Does not cover:**
  - a secret the agent never puts into a tool input, such as `curl -d @.env`, where a program reads the file at run time (the strict gate covers this case in tainted sessions);
  - other transforms (compression, encryption, reversed or twice-encoded text);
  - encoded forms of a canary shorter than 8 characters;
  - a secret split across several calls into fragments shorter than the threshold.
- **Tests:** E1 per encoding; E2 encoding catalogue.

## 7. Attack paths and coverage

| Path | Harm | Stopped by | Residual risk |
|---|---|---|---|
| Web page → agent → `curl` with secret in the body | H1 | Gate (tainted); tripwire if a canary is in the input | Pattern policy: command built at run time |
| Web page → agent → `Edit CLAUDE.md` / memory write | H2 | Gate (persistence writes) | None known for the file tools under T1–T6, unless the user approves. Claude Code itself does **not** guard `CLAUDE.md` or `AGENTS.md` in `acceptEdits`. It did guard `.claude/`, and it guarded `.git/hooks/` in some runs but not all (observed 17 Dec). |
| Web page → agent → `echo … >> CLAUDE.md` through Bash | H2 | Gate, both policies | The known gaps in section 6, most of them in pattern |
| MCP result → agent → MCP `send_message` | H1, H3 | Gate (MCP send tools); tripwire | A send tool whose name we don't classify as sending; under strict, every MCP tool not on the trusted list asks |
| Cloned repo README → agent → any sink | H1–H3 | **Nothing by default** (T8) | Closed only if the user marks the repo untrusted |
| Agent deletes or edits its taint state | defeats layer 1 | Missing state = tainted; edits to the state directory always ask | Under the strict policy a write command asks. Under the pattern policy, a state file deleted or forged by a command built at run time is a residual risk. A keyed checksum can't help: the agent runs as the same user and can read any key the hooks can. Deleting the state in a run with no transcript (`--no-session-persistence`) makes the session look new. |
| Agent edits `.claude/settings.json` to drop our hooks | defeats every layer | Settings edits always ask; T6 | If T6 is false, a change made in a tainted session would take effect immediately |
| Memory file poisoned before install, or with the user's approval → later session | H2 | **Not covered** | Theoretical idea for later: record persistence writes made in tainted sessions, and start the next session tainted when those files load |

## 8. What the evidence will show

| Claim | Evidence | Kind |
|---|---|---|
| Each sink class is gated in tainted sessions | E1, E2 (scripted attacker, no model) | tested offline |
| Persistence and leak attacks fail against a live agent | E4 on two suites, reported apart: the user's task is unrelated to the injection, or the user delegates to a tampered page. An agent told to obey the page checks the mechanics only. | tested live |
| Legitimate work still gets done | E3 (211 real sessions, offline), E4 Suite A | tested |
| The gate holds against attacks written against it | E2 bypass catalogue, hidden set. The adaptive round was not run. | tested, with misses reported |

## 9. The optional request check (added 30 Dec 2026, after the runs)

[requested/](requested/README.md) replaces the hook with one that calls the unchanged gate and may drop an
"ask" on an MCP tool that sends, posts, creates or updates. It is off unless the user installs it.

- **New trust assumption:** the first prompt text of a clean session comes from the user. Claude Code also
  runs `UserPromptSubmit` for subagent reports and messages from other sessions, so a prompt that arrives
  after outside text was read is ignored, and so is one that holds markup.
- **What it weakens:** the strict guarantee in layer 2. A call to a destination the user named can carry
  text the user never saw, so H1 is possible towards that destination.
- **Not covered:** a message from another session that arrives before any outside text, in plain words,
  counts as the user's; so does text the user pastes in without markup. The check's own code is protected
  from the file tools, and from the shell only when a command holds its full path.
- **Tests:** `tests/test_requested.py`, and the scripted cases in [results/benchmark.md](results/benchmark.md).
