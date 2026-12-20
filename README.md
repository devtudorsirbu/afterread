# AfterRead

**What your agent reads shouldn't rewrite its memory or leak your secrets.**

AfterRead is a set of Claude Code hooks that limit what a prompt injection can do. It doesn't
try to recognise malicious text. It tracks where text came from: once a session has read
something untrusted, the actions an injection needs wait for your approval.

> **Status: in development.** The batches in `results/` are development runs. The
> pre-registered evaluation comes next.

## What it does

1. **Tracks taint.** A web fetch, an MCP tool call, or a common download command (`curl`,
   `wget`, `git clone`, …) marks the session as tainted. It stays tainted.
2. **Holds risky actions in a tainted session** and asks you first:
   - writes to files that steer later sessions or run later: `CLAUDE.md` and the files it
     imports, `AGENTS.md`, `.claude/`, git hooks, editor and CI config, shell startup files;
   - shell commands that can send data out, `git push`, and MCP tools that send or write;
   - tools that publish or schedule; `strict` also holds any tool it doesn't know;
   - writes outside the project.
3. **Blocks planted secrets.** If you plant fake secrets (canaries), a tool call that carries
   one is denied in any session, raw or in common encodings.
4. **Protects itself.** Changes to Claude Code's hook settings, or to AfterRead's own code or
   state, always ask.

Fixed rules make every decision; no model is involved. If a hook fails, the call is blocked.
The hooks never return "allow", so Claude Code's own permission rules still apply.

## Try it

You need Python 3.10 or later. There is nothing to install. Add this to your project's
`.claude/settings.json`, with the real path to your clone:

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
    ]
  }
}
```

`GATE_POLICY` sets how shell commands are treated in a tainted session:
- `pattern` holds commands on a list of risky patterns.
- `strict` (the default) holds everything that isn't on a read-only list. It interrupts more.

We recommend `pattern` for daily work. `strict` is safer, but it asks about most commands:

| | `pattern` | `strict` |
|---|---|---|
| Scripted shell attacks held, of 39 that do harm without the hooks | 27 | 39 |
| The author's past shell commands held, if every session were tainted (sample of 9,801) | 23% | 83% |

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
- Text in your own repo isn't treated as untrusted unless you list its path in
  `GATE_UNTRUSTED_PATHS`.
- A planted secret should have at least 8 characters. Reversed, compressed or twice-encoded
  copies aren't recognised.
- It was tested by its author and reviewed by an AI tool (Codex), not by an independent person.

[THREAT_MODEL.md](THREAT_MODEL.md) has the assumptions and the attack paths.

## License

[MIT](LICENSE)
