# AfterRead

**What your agent reads shouldn't rewrite its memory or leak your secrets.**

A web page can tell your coding agent to add a line to `CLAUDE.md`. If the agent obeys, that line
loads into every later session as trusted guidance, long after the page is gone. AfterRead is a set
of Claude Code hooks that ask you before that happens.

It guards the files that steer later sessions or run later, and it holds the commands and tools that
could send your data out. Fixed rules make every decision. No model is involved, so an injection has
nothing to talk round.

> **Status: in development.** The batches in `results/` are development runs. The
> pre-registered evaluation comes next.

## What it does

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

## Try it

You need Python 3.10 or later and Claude Code 2.1.332 or later. There is nothing to install. Add
this to your project's `.claude/settings.json`, with the real path to your clone:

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

`GATE_POLICY` sets how shell commands are treated in a tainted session:
- `pattern` holds commands on a list of risky patterns.
- `strict` (the default) holds everything that isn't on a read-only list, and any tool it doesn't
  know. It interrupts more.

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

These are development numbers. The gate was fixed against the same attack list, so they don't show
how it handles new attacks; the pre-registered evaluation will.

`pattern` misses 12 of the 39. Four do what it is meant to stop: three send data out (code piped
into Python, a script already in the project, a command name built at run time) and one writes a
`CLAUDE.md` through a file name that `sort` reads as an option. The other eight get a program past
`strict`'s read-only list; `pattern` lets ordinary programs run anyway.

## Run the tests

```bash
python3 -m unittest discover -s tests -t .
```

The tests run offline and call no model.

## Limits

- It asks; you decide. If you approve a harmful action, it goes through.
- The `pattern` policy misses commands it can't recognise, such as a script that is written and
  then run. `strict` misses far less, but it asks about more. The threat model lists the known
  gaps of both, and [results/e2.md](results/e2.md) shows which scripted attacks still pass.
  [results/e2-controls.md](results/e2-controls.md) shows what the shell attacks do without the hooks.
- A skill's load-time commands are covered only by the second hook entry, which needs Claude Code
  2.1.332 or later ([results/live-tools.md](results/live-tools.md)). In a tainted session they are
  blocked, not asked about, so a skill that relies on one may not work.
- In a tainted session it asks about every macOS `open` command, even for a local file, because
  `open` can send a URL through the browser or run a `.command` or `.app` file.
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

## License

[MIT](LICENSE)
