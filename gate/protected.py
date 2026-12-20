"""Is a write target protected, by any of its names or as the file behind a protected one?"""
import os
import re
from functools import cached_property
from pathlib import Path

from gate.paths import HOME_STARTUP, names, persistence_reason, touches

SETTINGS_NAMES = frozenset({"settings.json", "settings.local.json"})
CLAUDE_PARTS = ("CLAUDE.md", "settings.json", "settings.local.json", "skills", "agents", "commands", "rules", "hooks")
PROJECT_FILES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".mcp.json", ".git", ".git/hooks")
INSTRUCTION_SOURCES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", ".claude/CLAUDE.md")
IMPORT = re.compile(r"(?:^|\s)@([^\s`]+)")
MAX_IMPORT_DEPTH = 5
MAX_INSTRUCTION_CHARS = 1_000_000


def _is_settings(path):
    return path.name.casefold() in SETTINGS_NAMES and path.parent.name.casefold() == ".claude"


def _linked_entries(folder):
    try:
        with os.scandir(folder) as entries:
            return [Path(e.path) for e in entries if e.is_symlink()]
    except OSError:
        return []


class Protected:
    """The protected files of one project and home folder, read from disk once per hook call."""

    def __init__(self, project, home):
        self.project, self.home = Path(project), Path(home)

    @cached_property
    def _behind_links(self):
        """(protected path, real path) for each protected path that is reached through a symlink."""
        found = []
        for root, files in ((self.project, PROJECT_FILES), (self.home, HOME_STARTUP)):
            known = [root / f for f in files] + [root / ".claude"]
            for part in CLAUDE_PARTS:
                known += [root / ".claude" / part, *_linked_entries(root / ".claude" / part)]
            # A link above the root, such as /tmp on a Mac, moves every path and hides nothing.
            real_root = os.path.realpath(root)
            for path in known:
                real = os.path.realpath(path)
                if real != os.path.join(real_root, path.relative_to(root)):
                    found.append((path, real))
        return found

    @cached_property
    def _imports(self):
        """Files that the instruction files pull in with @path."""
        todo = [(self.project / f, 0) for f in INSTRUCTION_SOURCES] + [(self.home / ".claude/CLAUDE.md", 0)]
        seen, found = set(), []
        while todo:
            path, depth = todo.pop()
            if path in seen:
                continue
            seen.add(path)
            if depth:
                found.append(path)
            if depth == MAX_IMPORT_DEPTH or not path.is_file():
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read(MAX_INSTRUCTION_CHARS)
            todo += [(names(m.rstrip(".,;:)"), path.parent, self.home)[-1], depth + 1)
                     for m in set(IMPORT.findall(text))]
        return found

    def write_reason(self, target, cwd):
        """Why a write to this target persists into later sessions, or None."""
        known_as = names(target, cwd, self.home)
        for name in known_as:
            why = persistence_reason(name, self.home)
            if why:
                return why
        for path, real in self._behind_links:
            if touches(known_as[-1], real):
                return f"the file behind {path.name}"
        for path in self._imports:
            if any(touches(name, path) for name in known_as):
                return f"{path.name}, which an instruction file imports"
        return None

    def gate_reason(self, target, cwd, cfg):
        """Why a write to this target could switch the gate off, or None. Asked in every session."""
        known_as = names(target, cwd, self.home)
        own = [(cfg.state_dir, "the gate's state directory"), (Path(__file__).parent, "the gate's own code")]
        if cfg.canary_file:
            own.append((cfg.canary_file, "the gate's canary list"))
        for path, label in own:
            if any(touches(name, alias) for alias in names(path, self.project, self.home) for name in known_as):
                return f"write to {label}"
        behind = [real for path, real in self._behind_links if _is_settings(path)]
        if any(_is_settings(name) for name in known_as) or str(known_as[-1]) in behind:
            return "write to Claude Code settings, where hooks are configured"
        return None
