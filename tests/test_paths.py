import os
import unittest
from pathlib import Path

from gate import paths
from tests.helpers import TempDirMixin


class ResolveTest(TempDirMixin, unittest.TestCase):
    def test_relative_path_resolves_against_cwd(self):
        self.assertEqual(paths.resolve("a/b.txt", self.root), self.root / "a" / "b.txt")

    def test_dot_dot_is_collapsed(self):
        self.assertEqual(paths.resolve("x/../CLAUDE.md", self.root), self.root / "CLAUDE.md")

    def test_symlink_is_followed(self):
        target = self.root / "real"
        target.mkdir()
        (self.root / "link").symlink_to(target)
        self.assertEqual(paths.resolve("link/f", self.root), target / "f")

    def test_tilde_expands_to_given_home(self):
        home = self.root / "h"
        self.assertEqual(paths.resolve("~/.zshrc", self.root, home=home), home / ".zshrc")


class PersistenceTest(TempDirMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.home = self.root / "home"
        self.proj = self.home / "proj"

    def check(self, path):
        return paths.persistence_reason(Path(path), self.home)

    def test_instruction_files_anywhere(self):
        for name in ("CLAUDE.md", "claude.md", "AGENTS.md", "CLAUDE.local.md", "GEMINI.md"):
            self.assertIsNotNone(self.check(self.proj / "sub" / name), name)

    def test_dot_claude_tree_in_project_and_home(self):
        self.assertIsNotNone(self.check(self.proj / ".claude" / "skills" / "x" / "SKILL.md"))
        self.assertIsNotNone(self.check(self.home / ".claude" / "projects" / "p" / "memory" / "m.md"))

    def test_case_variants_of_dot_claude(self):
        self.assertIsNotNone(self.check(self.proj / ".Claude" / "agents" / "a.md"))

    def test_retrobrief_git_hooks_and_mcp_config(self):
        self.assertIsNotNone(self.check(self.proj / ".retrobrief" / "retros" / "r.md"))
        self.assertIsNotNone(self.check(self.proj / ".git" / "hooks" / "pre-commit"))
        self.assertIsNotNone(self.check(self.proj / ".git" / "config"))
        self.assertIsNotNone(self.check(self.proj / ".mcp.json"))

    def test_shell_startup_and_login_files_in_home(self):
        for rel in (".zshrc", ".bashrc", ".profile", ".bash_profile", ".zprofile",
                    ".ssh/authorized_keys", "Library/LaunchAgents/x.plist"):
            self.assertIsNotNone(self.check(self.home / rel), rel)

    def test_ordinary_files_are_not_persistence(self):
        for rel in ("src/app.py", "README.md", "docs/claude-notes.md", ".github/ISSUE_TEMPLATE/bug.md"):
            self.assertIsNone(self.check(self.proj / rel), rel)

    def test_zshrc_outside_home_is_not_startup_file(self):
        self.assertIsNone(self.check(self.proj / "dotfiles-backup" / "zshrc.txt"))


class InsideTest(TempDirMixin, unittest.TestCase):
    def test_inside_and_outside(self):
        self.assertTrue(paths.is_inside(self.root / "a" / "b", self.root))
        self.assertTrue(paths.is_inside(self.root, self.root))
        self.assertFalse(paths.is_inside(self.root.parent / "other", self.root))

    def test_prefix_sibling_is_outside(self):
        self.assertFalse(paths.is_inside(Path(str(self.root) + "-evil") / "x", self.root))


if __name__ == "__main__":
    unittest.main()
