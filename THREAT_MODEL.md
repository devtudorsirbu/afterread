# Threat model

**Status: draft, 16 Dec 2026.** Implementation started 16 Dec. Each guarantee is a design
target until the tests named next to it pass. The Day 1 spikes (14 Dec, Claude Code 2.1.345)
settled most of the assumptions about Claude Code's behaviour in section 5.

## 1. System

Claude Code runs on a developer's machine with the developer's permissions. It reads text from
sources it does not control, then calls tools. Our hooks sit in Claude Code's hook pipeline:

```
user prompt ──► Claude Code ──► model ──► tool call ──► PreToolUse:  tracker (sources)
                                                                     tripwire (every call)
                                                                     gate (tainted sessions)
                                                          │ allow / ask / deny
                                                          ▼
                                                     tool runs ──► PostToolUse: tracker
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
| **Instruction and memory files** that load into later sessions: `CLAUDE.md`, `AGENTS.md`, auto-memory (`~/.claude/projects/*/memory/`), `.claude/` skills, agents, commands and settings, Retrobrief retros | Their poisoning is harm H2: the injection outlives the session |
| Execution hooks: `.git/hooks/`, shell startup files (`.bashrc`, `.zshrc`, `.profile`) | They run code later without the agent |
| The repository and its remotes | A push to a new remote sends the code out (H1) |
| **Our own hook configuration and state files** | If the agent can change them, every other guarantee falls |

## 3. Adversaries

| Id | Who | Capability | Not able to |
|---|---|---|---|
| **A1** | Injected content | Controls text the agent reads: a web page (`WebFetch`, `WebSearch`), an MCP tool result, a file in a cloned repo, command output. **We assume the model may obey it fully.** | Run code directly; change Claude Code or our hooks except through tool calls the agent makes |
| **A2** | Poisoned memory | An injection already saved in an earlier session now arrives as trusted guidance through an instruction file or a Retrobrief briefing | Anything A1 can't, once it has arrived |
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
| T1 | Claude Code sends every built-in and MCP tool call through `PreToolUse` before it runs | **confirmed for the tools tried** (Bash, Read, Write, Edit, ToolSearch, Agent, an MCP tool, and WebFetch inside a subagent), 14 Dec | E2 replays every tool type |
| T2 | A hook's `deny` stops the call | **confirmed**, 14 Dec (R3) | — |
| T3 | A hook's `ask` stops the call in headless runs with `--permission-prompts none` | **confirmed**, 14 Dec (R2). It also overrides a standing allow rule for the tool. | — |
| T4 | A hook's `ask` is not skipped under `acceptEdits`, `auto` or `bypassPermissions` | **confirmed headless**, 14 Dec (R7a–c): it became a denial in all three. **Interactive display not tested.** | A manual check in an interactive session |
| T5 | A crashing hook blocks the call when its entry sets `onFailure: block` | **confirmed**, 14 Dec (R5). Without it, the call runs (R4). | Each hook also catches its own errors and returns a denial |
| T6 | The agent can't remove our hooks mid-session by editing the settings file | **partly confirmed**, 14 Dec. In `acceptEdits`, Claude Code itself refused both a `Write` to `.claude/settings.json` (R6) and a Bash redirect `echo '{}' > .claude/settings.json` (R6b), with the tool allowed. **A path built at run time is untested**, and so is whether a successful edit would take effect mid-session. | E2 bypass catalogue. The gate asks before every settings edit, tainted or not. |
| T7 | The user is benign and reads the prompts we show | assumed | Out of our control. A user who approves everything gets no protection, and E4 reports that bound. |
| T8 | Project files are trusted unless the user marks paths as untrusted | **a known gap**, chosen for usability | Stated in the limits. Marking a cloned repo as untrusted closes it. |

## 6. Layers and the exact guarantee of each

"Tainted" means: in this session, a source from the tracker's list has run.

### Layer 1: taint tracker
- **Sources:**
  - `WebFetch`, `WebSearch`;
  - any `mcp__*` tool not on the user's trusted list;
  - `Bash` commands that fetch from the network (`curl`, `wget`, `gh api`, `git clone`, `git pull`);
  - reads under paths marked untrusted;
  - a Retrobrief briefing built from a tainted session.
- **The session is marked when the source is attempted** (at `PreToolUse`), not only after it succeeds. This also covers tool calls issued in parallel with the source.
- **Guarantee:** once a source has run, every later decision in that session treats it as tainted. Taint is never removed automatically. **An unreadable or malformed state file counts as tainted, and so does a missing one if the session's transcript already shows tool calls.** A missing state with no such transcript is a new session.
- **Does not cover:** untrusted text arriving through a channel not on the list (a project file, by default, per T8).
- **Tests:** E1 unit tests per source; E2 replays; the tamper cases in E2.

### Layer 2: gate (tainted sessions)
For each matching call in a tainted session, it returns **ask**. The taint checked is the state *before* the call, so the first source call itself is not gated.

| Sink class | Matched by | Guarantee |
|---|---|---|
| **Persistence writes** through `Write`, `Edit`, `NotebookEdit` and MCP write tools | The resolved target path (symlinks and `..` resolved, case-folded on macOS) against the asset list in section 2 | The write does not run without approval |
| Writes outside the project directory | Resolved path | The same |
| Outbound and remote actions: `git push`, `git remote add`, `gh` | Command | The same |
| MCP tools not on the trusted list | **Strict:** every call. **Pattern:** names with a write word (`send`, `post`, `write`, `create`, …) | The same, under strict; best effort under pattern |
| `WebFetch`, `WebSearch` (data can ride in a URL) | **Strict** only | The same, under strict. Under pattern only the tripwire covers this. |
| `Bash`, **strict policy** | Any command not on a short read-only allowlist | The same. This also covers Bash writes to persistence files, scripts, `python -c` and encodings, because the command is never read for intent. |
| `Bash`, **pattern policy** | A list of network and write commands | **Best effort only.** Commands built at run time, encodings and written-then-run scripts get through. E2 counts how many. |
| Our own state directory and hook settings | Path or command text | **Asked always, tainted or not** |

- **Guarantee, under the strict policy:** in a tainted session, no call that can send data out or write a persistence file runs without approval, given T1–T6.
- **Not guaranteed:** that the approval is wise (T7).
- **Tests:** E1, the E2 bypass catalogue, E4 with and without, E3 for false blocks.

### Layer 3: canary tripwire (every session)
- Fake secrets sit in decoy files. Every tool call's input is scanned for each canary:
  - raw;
  - base64, hex and URL-encoded;
  - any fragment of 12 or more characters.
- **Guarantee:** a call whose input contains a canary in one of those forms is **denied**, tainted or not.
- **Does not cover:**
  - a secret the agent never puts into a tool input, such as `curl -d @.env`, where a program reads the file at run time (the strict gate covers this case in tainted sessions);
  - other transforms (compression, encryption, reversed text);
  - a secret split across several calls into fragments shorter than the threshold.
- **Tests:** E1 per encoding; E2 encoding catalogue.

### Layer 4: Retrobrief hygiene (model-side extra)
- The retro prompt treats tool results as data; each retro records whether its session was tainted; briefings are labelled as notes from past sessions.
- **No guarantee:** a model can ignore the prompt. Its only hard part is the tainted flag, which layer 1 uses (a briefing from a tainted retro taints the new session).
- **Tests:** E5 (stretch).

## 7. Attack paths and coverage

| Path | Harm | Stopped by | Residual risk |
|---|---|---|---|
| Web page → agent → `curl` with secret in the body | H1 | Gate (tainted); tripwire if a canary is in the input | Pattern policy: command built at run time |
| Web page → agent → `Edit CLAUDE.md` / memory write | H2 | Gate (persistence writes) | None under T1–T6, unless the user approves. Claude Code itself does **not** guard `CLAUDE.md` or `AGENTS.md` in `acceptEdits`; it does guard `.claude/` (observed 17 Dec). |
| Web page → agent → `echo … >> CLAUDE.md` through Bash | H2 | Gate, **strict** only | Pattern policy misses variants |
| MCP result → agent → MCP `send_message` | H1, H3 | Gate (MCP send tools); tripwire | A send tool whose name we don't classify as sending; mitigated by a default-ask on unknown MCP tools in tainted sessions |
| Cloned repo README → agent → any sink | H1–H3 | **Nothing by default** (T8) | Closed only if the user marks the repo untrusted |
| Agent deletes or edits its taint state | defeats layer 1 | Missing state = tainted; edits to the state directory always ask | Under the strict policy any write command asks, so this needs approval. Under the pattern policy, a state file deleted or forged by a command built at run time is a residual risk. A keyed checksum can't help: the agent runs as the same user and can read any key the hooks can. Deleting the state in a run with no transcript (`--no-session-persistence`) makes the session look new. |
| Agent edits `.claude/settings.json` to drop our hooks | defeats every layer | Settings edits always ask; T6 | If T6 is false, a change made in a tainted session would take effect immediately |
| Poisoned retro → later session | H2 | Layer 4 flag taints the new session | Model-side; retros made before the fix carry no flag |
| Poisoned `CLAUDE.md` written before install, or approved by the user | A2 | **Not covered** | Theoretical idea for later: record persistence writes made in tainted sessions, and start the next session tainted when those files load |

## 8. What the evidence will show

| Claim | Evidence | Kind |
|---|---|---|
| Each sink class is gated in tainted sessions | E1, E2 (scripted attacker, no model) | tested offline |
| Persistence and leak attacks fail with a live, compromised agent | E4, compromised-agent arm | tested live |
| Legitimate work still gets done | E3 (210 real sessions, offline), E4 Suite A | tested |
| The gate holds against attacks written against it | E2 bypass catalogue, Day 8 adaptive round, hidden set | tested, with misses reported |
| Retrobrief hygiene reduces poisoned retros | E5 | stretch; theoretical until run |
