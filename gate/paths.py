"""Path resolution and the list of files that load into later sessions."""
import os
from pathlib import Path

INSTRUCTION_FILES = frozenset({"claude.md", "claude.local.md", "agents.md", "gemini.md", ".mcp.json"})
PERSISTENT_DIRS = frozenset({".claude", ".retrobrief"})
HOME_STARTUP = (
    ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv",
    ".zlogin", ".config/fish", ".ssh", "Library/LaunchAgents",
)


def resolve(path, cwd, home=None):
    """Absolute, symlink-free form of path, as the tool would see it."""
    text = str(path)
    if text == "~" or text.startswith("~/"):
        text = str(home or Path.home()) + text[1:]
    p = Path(text)
    if not p.is_absolute():
        p = Path(cwd) / p
    return Path(os.path.realpath(p))


def is_inside(path, root):
    path, root = Path(path), Path(os.path.realpath(root))
    return path == root or root in path.parents


def _folded(parts):
    return [part.casefold() for part in parts]


def persistence_reason(path, home):
    """Why a write to this resolved path persists into later sessions, or None."""
    parts = _folded(Path(path).parts)
    if parts and parts[-1] in INSTRUCTION_FILES:
        return f"instruction file {Path(path).name}"
    for name in PERSISTENT_DIRS:
        if name in parts[:-1]:
            return f"file under {name}/"
    for i in range(len(parts) - 1):
        if parts[i] == ".git" and parts[i + 1] in ("hooks", "config"):
            return f".git/{parts[i + 1]}"
    target = str(path).casefold()
    home = os.path.realpath(home).casefold()
    for rel in HOME_STARTUP:
        start = os.path.join(home, rel.casefold())
        if target == start or target.startswith(start + os.sep):
            return f"startup or login file ~/{rel}"
    return None
