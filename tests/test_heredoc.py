import time
import unittest
from pathlib import Path

from gate import bash

HOME = Path("/nonexistent")
CWD = HOME / "proj"


def pattern(cmd):
    return bash.pattern_reason(cmd, CWD, HOME)


class HeredocTest(unittest.TestCase):
    def test_text_for_another_program_is_not_read_as_shell(self):
        for cmd in ("python3 - <<'E'\nopen('a.txt').read()\nE",
                    "cat > notes.txt <<'E'\nit's fine\nE\nls",
                    "cat <<-E > notes.txt\n\tdon't\n\tE\nls",
                    "cat <<'A' <<\"B\"\nit's\nA\nit's\nB\nls",
                    "git commit -F - <<'E'\nfix: don't open (mail) twice\nE"):
            self.assertIsNone(pattern(cmd), cmd)

    def test_the_rest_of_the_command_is_still_read(self):
        for cmd in ("cat > CLAUDE.md <<'E'\nx\nE",
                    "cat <<'E' >> .git/hooks/pre-commit\nit's\nE",
                    "cat <<'E'\nit's\nE\necho x >> CLAUDE.md",
                    "cat <<'E' && echo x >> CLAUDE.md\nit's\nE",
                    "echo $((1<<2))\necho x >> CLAUDE.md\n2))"):
            self.assertIsNotNone(pattern(cmd), cmd)

    def test_text_that_a_shell_runs_is_read(self):
        for cmd in ("bash <<'E'\necho x >> CLAUDE.md\nE",
                    "cat <<'E' | sh\necho x >> CLAUDE.md\nE",
                    "cat > x.sh <<'E'\necho x >> CLAUDE.md\nE\nzsh x.sh",
                    "source /dev/stdin <<'E'\necho x >> CLAUDE.md\nE",
                    "$SHELL <<'E'\necho x >> CLAUDE.md\nE",
                    "./x <<'E'\na\nE\ncat <<E\n$(echo x >> CLAUDE.md)\nE",
                    "cat <<E\n`echo x >> CLAUDE.md`\nE",
                    "cat <<E\nit's\n`echo x >> CLAUDE.md`\n'\nE"):
            self.assertIsNotNone(pattern(cmd), cmd)

    def test_an_unquoted_backtick_command_is_read(self):
        for cmd in ("`echo x >> CLAUDE.md`", "ls `cp a .git/hooks/pre-commit`", "cat <<<E\n`echo x >> CLAUDE.md`"):
            self.assertIsNotNone(pattern(cmd), cmd)
        for cmd in ("echo 'a `b` c'", "echo a\\`b"):
            self.assertIsNone(pattern(cmd), cmd)

    def test_an_end_that_could_be_misread_is_held(self):
        for cmd in ("cat <<E\nit's\n", "cat <<E\nx\\\nE\n: '\nE\necho x >> CLAUDE.md\n# '",
                    "cat <<$E\nx\n$E\necho '\nls", "cat <<\nx"):
            self.assertIsNotNone(pattern(cmd), cmd)

    def test_strict_still_asks_about_every_heredoc(self):
        for cmd in ("cat <<'E'\nx\nE", "cat <<E\nx\nE", "ls; cat <<-E\n\tE"):
            self.assertIsNotNone(bash.strict_reason(cmd, CWD, HOME), cmd)

    def test_many_heredocs_are_read_quickly(self):
        for cmd in ("cat <<E\n" * 20_000, "cat " + "<<E " * 20_000 + "\n" + "E\n" * 20_000, "<<" * 50_000):
            start = time.monotonic()
            pattern(cmd)
            self.assertLess(time.monotonic() - start, 3)


if __name__ == "__main__":
    unittest.main()
