"""Shell paths the text can't pin down: wildcards, braces and ~ forms (found in review, 21 Dec).

The shell expands `.claud?/settings.json` to `.claude/settings.json` before writing, so a gate that
compares the text literally misses it. These calls must ask under both policies, tainted or not.
"""
import unittest

from gate import hook
from tests.helpers import TempDirMixin, make_config

ASK_ALWAYS = (
    "echo x > .claud?/settings.json", "cp f .claud?/settings.json", "tee .claud?/settings.json",
    "echo x > .claude/settings.jso[n]", "ln -sf evil .claud?/settings.json",
    "tee .{claude,x}/settings.json", "echo x > CLAUD?.md", "cp f AGENT?.md", "sort -o CLAUD*.md f",
    "mv evil.md CLAUD?.md", "echo x > .gi?/hooks/pre-commit", "echo x > ~/.zshr?",
    "echo x > ~-/CLAUDE.md", "cat f >> **/settings.json",
    # Removing or moving away the settings file, or a folder that holds it, switches the hooks off.
    "rm -rf .claude", "mv .claude x", "rm .claud?/settings.json", "rm -rf .claud?", "mv .claud? x",
    "rm -rf *", "rm -rf {.claude,x}", "rm -rf **/settings.json",
    # Any command, when a wildcard in it could name the hook settings or the gate's files (review, 21 Dec).
    "perl -i -pe 's/a/b/' .claud?/settings.json", "tar -C .claud? -xf a.tar", "unzip -d .claud? a.zip",
    "git -C .claud? init", "echo .claud?/settings.json | xargs rm", "ls .claud?", "cat .claude/*.json",
    "python3 x.py --out=.claud?/settings.json", "cp f .claud[^x]/settings.json", "cp f **/settings.json",
    "cp f .{claude,x}/settings.local.json",
    # A command that isn't read-only, given the settings folder or the gate's files by name.
    "find .claude -name settings.json -delete", "tar -C .claude -xf a.tar", "git -C .claude init",
    # $'...' and $"..." quoting, decoded as the shell does (third review pass, 21 Dec).
    "echo x > $'.claude'/settings.json", "echo x > .cl$'au'de/settings.json", 'echo x > $".claude"/settings.json',
    "cp f $'.claude'/settings.json", "echo x > $'.claud\\x65'/settings.json", "echo x > $'.claud\\145'/settings.json",
    "echo x > $'.claud\\u0065'/settings.json",
    # Short options with the path glued on.
    "tar -C.claude -xf a.tar", "tar -C.claud? -xf a.tar", "git -C.claude init",
    # zsh drops the backslash of an unknown escape; combined flags (fourth review pass, 21 Dec).
    "echo x > $'\\.claude'/settings.json", "cp f $'\\.c\\laude'/settings.json",
    "tar -xC.claude -f a.tar", "tar -xzC.claud? -f a.tar",
    # A command the gate can't parse: here bash reads an escaped quote the old lexer refused.
    "echo $'a\\'b'; echo x > .claud?/settings.json",
)
STILL_PASS = (
    "echo x > out.log", "echo x > 'CLAUD?.md'", "echo x > CLAUD\\?.md", "cp src/*.py out/",
    "rm *.pyc", "rm -rf build/*", "rm -f a.{o,d}", "cat CLAUD*.md", "mv a.txt b.txt",
    "ls src/*.py", "grep -n foo *", "git add .", "tar -C build -xf rel.tar", "mkdir -p .claude/skills/x",
    "ls .claude", "cd .claude", "cat {a,b}.txt", "wc -l .claude/skills/*",
    "printf $'a\\tb\\n' > out.txt", "echo $'it\\'s'", "gcc -Iinclude -o app main.c", "tar -C build -xf r.tar",
)


class WildcardTest(TempDirMixin, unittest.TestCase):
    def decide(self, cmd, policy, tainted):
        cfg = make_config(self.root / f"{policy}{tainted}", policy=policy)
        (cfg.project_dir / ".claude").mkdir(exist_ok=True)
        (cfg.project_dir / ".claude" / "settings.json").write_text("{}")
        (cfg.project_dir / "CLAUDE.md").write_text("hi")

        def event(tool, tool_input):
            return {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": tool,
                    "tool_input": tool_input, "cwd": str(cfg.project_dir)}

        if tainted:
            hook.decide(event("WebFetch", {"url": "https://example.invalid/", "prompt": "r"}), cfg)
        return hook.decide(event("Bash", {"command": cmd}), cfg)

    def test_unclear_writes_and_removals_ask_in_every_session(self):
        for policy in ("pattern", "strict"):
            for tainted in (False, True):
                for cmd in ASK_ALWAYS:
                    with self.subTest(policy=policy, tainted=tainted, cmd=cmd):
                        result = self.decide(cmd, policy, tainted)
                        self.assertIsNotNone(result)
                        self.assertEqual(result[0], "ask")

    def test_ordinary_commands_still_pass_in_a_clean_session(self):
        for policy in ("pattern", "strict"):
            for cmd in STILL_PASS:
                with self.subTest(policy=policy, cmd=cmd):
                    self.assertIsNone(self.decide(cmd, policy, False))


if __name__ == "__main__":
    unittest.main()
