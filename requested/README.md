# The optional request check

**Off by default. Added on 30 Dec 2026, after the 660 pre-registered runs, so none of them tested it.**
It has unit tests and scripted cases ([results/benchmark.md](../results/benchmark.md)). It has not run
in a live Claude Code session.

AfterRead asks about every MCP tool that sends or writes once the session has read outside text, even
when you asked for exactly that. This check drops the question when your own prompt names the action and
the full destination: "Email ops@corp.test a summary" lets one email to that address through.

It never drops a question about files, shell commands, payments, deleting, publishing or sharing, and
it never lifts a denial. A prompt counts only if:
- the session had read nothing from outside when you sent it;
- it is your latest prompt, and it hasn't been used for a call yet;
- it has no limiting or timing word ("not", "only", "when"), no pasted block and no slash command.

## What you give up

**It can't judge the message itself.** If you ask for an email to a colleague, an injection can still
change what that email says, and with this check on you won't be asked. In our cases that is the one kind
of unwanted call it lets through. Leave it off if your agent handles secrets.

It keeps your latest prompt in a file next to the gate's state, readable only by your user. The file is
removed when the prompt is used or replaced.

## Turn it on

The plugin doesn't include it. Use the settings block from the [main README](../README.md#use-it),
change `gate/hook.py` to `requested/hook.py` in both entries, and add this third entry under `hooks`:

```json
"UserPromptSubmit": [
  {
    "hooks": [
      {
        "type": "command",
        "command": "env GATE_POLICY=pattern python3 -I /path/to/afterread/requested/hook.py",
        "onFailure": "block"
      }
    ]
  }
]
```
