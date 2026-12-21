"""Paths whose change switches the gate off, and the shell words that may name them.

Checked in every session, under both policies. A shell word names such a path if:
- it holds a live wildcard or brace that could expand to the path or a folder above it, up to the
  settings folder (`.claud?`, `.{claude,x}`, `**/settings.json`), in any command;
- it is that path or folder written out, given to a command that isn't read-only (`tar -C .claude`);
- it is removed or moved by rm, rmdir, unlink or mv, or is any folder above the path.
A command the gate can't parse asks too. Paths built from variables or by a script are not seen.
"""
import fnmatch
import os
import re
from pathlib import Path

from gate import bash, shell
from gate.paths import names, touches
from gate.protected import SETTINGS_NAMES

BRACE = re.compile(r"\{([^{}]*,[^{}]*)\}")
RANGE = re.compile(r"\{[^{}]*\.\.[^{}]*\}")
MAX_EXPANSIONS = 64


def _targets(cfg):
    """(path, the highest folder that still counts as naming it) for each gate-off path."""
    found = [(root / ".claude" / n, root / ".claude") for root in (cfg.project_dir, cfg.home)
             for n in sorted(SETTINGS_NAMES)]
    code = Path(bash.__file__).parent
    found += [(cfg.state_dir, cfg.state_dir), (code, code)]
    if cfg.canary_file:
        found.append((cfg.canary_file, cfg.canary_file))
    return found


def _chains(cfg):
    """For each gate-off path, under each of its names: the path and each folder up to its limit."""
    chains = []
    for path, limit in _targets(cfg):
        for alias in map(str, names(path, cfg.project_dir, cfg.home)):
            top = os.path.normpath(os.path.join(alias, os.path.relpath(limit, path)))
            chain, here = [], alias
            while touches(here, top):
                chain.append(here)
                if here == top:
                    break
                here = os.path.dirname(here)
            chains.append(chain)
    return chains


def _expand_braces(word):
    found, todo = [], [RANGE.sub("*", word)]
    while todo:
        if len(found) + len(todo) > MAX_EXPANSIONS:
            return None
        text = todo.pop()
        m = BRACE.search(text)
        if not m:
            found.append(text)
            continue
        todo += [text[:m.start()] + alt + text[m.end():] for alt in m.group(1).split(",")]
    return found


def _parts_match(pattern, parts):
    """Shell matching of path components: * and ? skip a leading dot, ** spans folders."""
    if not pattern:
        return not parts
    if pattern[0] == "**":
        return _parts_match(pattern[1:], parts) or (
            bool(parts) and not parts[0].startswith(".") and _parts_match(pattern, parts[1:]))
    if not parts or (parts[0].startswith(".") and not pattern[0].startswith(".")):
        return False
    return fnmatch.fnmatchcase(parts[0], pattern[0].replace("[^", "[!")) and _parts_match(pattern[1:], parts[1:])


def _pattern_names(pattern, chains):
    expanded = _expand_braces(pattern)
    if expanded is None:
        return True
    for text in expanded:
        wanted = os.path.normpath(text).casefold().split("/")
        if any(_parts_match(wanted, p.casefold().split("/")) for chain in chains for p in chain):
            return True
    return False


def _words(seg):
    """Each word as a path could appear in it: whole, the value of --option=value, and each tail of
    a short option, which may carry its value glued on (-C.claude, -xC.claude)."""
    for tok in seg:
        yield tok
        if tok.startswith("-") and "=" in tok:
            yield tok.split("=", 1)[1]
        elif len(tok) > 2 and tok[0] == "-" and tok[1] != "-":
            yield from (tok[k:] for k in range(2, len(tok)))  # flags may be combined: -xC.claude


def _read_only(seg, name, args, folders, cfg):
    return bash.strict_segment_reason(seg, name, args, folders, cfg.home, cfg.project_dir) is None


def names_gate(cmd, cwd, cfg):
    """Does a word in this command name the hook settings or the gate's own files, as above?"""
    parsed = shell.parse(cmd) or []
    chains = _chains(cfg)
    plain = list(shell.with_folders(shell.plain(parsed), cwd, cfg.home))
    for (raw, _n, _a), (seg, name, args, folders) in zip(parsed, plain):
        known = [f for f in folders if f is not None]
        read_only = None
        for word in _words(raw[1:]):
            text = shell.path_text(word, cfg.home)
            if bash.WILDCARD.search(word):
                if any(_pattern_names(os.path.join(f, text), chains) for f in known):
                    return True
                continue
            if read_only is None:
                read_only = _read_only(seg, name, args, folders, cfg)
            if not read_only and any(str(alias).casefold() == p.casefold() for f in known
                                     for alias in names(text, f, cfg.home) for chain in chains for p in chain):
                return True
    return False


def _may_name(pattern, target):
    """Could this shell pattern name the target or a folder above it? Errs towards yes."""
    if "**" in pattern or re.search(r"\{[^}]*/", pattern):
        return True
    wanted = re.sub(r"\{[^}]*\}", "*", os.path.normpath(pattern)).casefold().split("/")
    parts = os.path.normpath(str(target)).casefold().split("/")
    return len(wanted) <= len(parts) and all(fnmatch.fnmatchcase(p, w) for p, w in zip(parts, wanted))


def removes_gate(cmd, cwd, cfg):
    """Does rm, rmdir, unlink or mv take away a gate-off path, or any folder above one?"""
    targets = [alias for path, _limit in _targets(cfg) for alias in names(path, cfg.project_dir, cfg.home)]
    for text, is_pattern, folders in bash.removed_paths(cmd, cwd, cfg.home):
        for folder in (f for f in folders if f is not None):
            if is_pattern and any(_may_name(os.path.join(folder, text), t) for t in targets):
                return True
            if not is_pattern and any(touches(t, alias) for alias in names(text, folder, cfg.home) for t in targets):
                return True
    return False
