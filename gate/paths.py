"""Path names, symlinks, and the list of files that load or run in later sessions."""
import os
from pathlib import Path

INSTRUCTION_FILES = frozenset({
    "claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", ".mcp.json",
    ".cursorrules", ".windsurfrules", ".clinerules",
})
# Files a tool runs or obeys later: direnv, pre-commit, npm.
LATER_FILES = frozenset({".envrc", ".pre-commit-config.yaml", ".npmrc"})
PERSISTENT_DIRS = frozenset({
    ".claude", ".retrobrief", ".git", ".husky", ".vscode", ".cursor", ".windsurf", ".devcontainer",
    ".codex", ".gemini",
})
GITHUB_FILES = frozenset({"workflows", "actions", "copilot-instructions.md", "instructions"})
HOME_STARTUP = (
    ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv",
    ".zlogin", ".config/fish", ".ssh", "Library/LaunchAgents", ".gitconfig", ".config/git", ".claude.json",
)
MAX_LINKS = 40


def _absolute(path, cwd, home=None):
    text = str(path)
    if text == "~" or text.startswith("~/"):
        text = str(home or Path.home()) + text[1:]
    return text if os.path.isabs(text) else os.path.join(str(cwd), text)


def resolve(path, cwd, home=None):
    """Absolute, symlink-free form of path, as the tool would see it."""
    return Path(os.path.realpath(_absolute(path, cwd, home)))


def names(path, cwd, home=None):
    """Every name this path goes by: as written, at each symlink on the way, and resolved."""
    start = _absolute(path, cwd, home)
    found = [os.path.normpath(start)]
    here, todo, links = "/", start.split("/")[::-1], 0
    while todo:
        part = todo.pop()
        if part in ("", "."):
            continue
        if part == "..":
            here = os.path.dirname(here)
            continue
        step = os.path.join(here, part)
        if links < MAX_LINKS and os.path.islink(step):
            links += 1
            found.append(os.path.normpath(os.path.join(step, *todo[::-1])))
            target = os.readlink(step)
            here = "/" if os.path.isabs(target) else here
            todo += target.split("/")[::-1]
        else:
            here = step
    return tuple(Path(p) for p in dict.fromkeys(found + [here]))


def is_inside(path, root):
    path, root = Path(path), Path(os.path.realpath(root))
    return path == root or root in path.parents


def touches(path, root):
    """Like is_inside, but ignores case and takes both paths as they are written."""
    path, root = str(path).casefold(), str(root).casefold()
    return path == root or path.startswith(root.rstrip("/") + "/")


def _outside_worktrees(parts):
    """Drop each .claude/worktrees/<name> that has something after it: that is an ordinary checkout."""
    out, i = [], 0
    while i < len(parts):
        if parts[i:i + 2] == [".claude", "worktrees"] and i + 3 < len(parts):
            i += 3
        else:
            out.append(parts[i])
            i += 1
    return out


def persistence_reason(path, home):
    """Why a write to this path, by its name, persists into later sessions. Or None."""
    parts = _outside_worktrees([part.casefold() for part in Path(path).parts])
    if parts and parts[-1] in INSTRUCTION_FILES:
        return f"instruction file {Path(path).name}"
    if parts and parts[-1] in LATER_FILES:
        return f"file that runs or loads later: {Path(path).name}"
    for part in parts:
        if part in PERSISTENT_DIRS:
            return f"file under {part}/"
    for parent, child in zip(parts, parts[1:]):
        if parent == ".github" and child in GITHUB_FILES:
            return f".github/{child}"
    for rel in HOME_STARTUP:
        if any(touches(path, os.path.join(h, rel)) for h in (str(home), os.path.realpath(home))):
            return f"startup or login file ~/{rel}"
    return None
