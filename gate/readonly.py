"""When a command on the read-only list writes a file or runs another program anyway.

Arguments arrive with quoted specials swapped for stand-ins (see lexer.py), so any $ * ? [ { seen
here is one the shell will act on.
"""
import re

# Commands with options that act. Their arguments must be readable as written: see _opaque().
SENSITIVE = frozenset({"sort", "uniq", "tree", "file", "rg", "find", "git", "printf", "test", "["})
# The shell may do arithmetic on these arguments, and arithmetic on a hostile text can run a program.
ARITHMETIC = frozenset({"printf", "test", "["})
FIND_WRITERS = frozenset({"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"})
# command: (short option letters, long option prefixes, so that abbreviations match too)
RISKY_OPTIONS = {
    "sort": ("o", ("--o", "--co")),
    "tree": ("oR", ()),
    "file": ("C", ("--com",)),
    "rg": ("", ("--pre", "--hostname-bin")),
    "printf": ("v", ()),
    "test": ("v", ()),
    "[": ("v", ()),
}
GIT_READ_ONLY = frozenset({"status", "diff", "log", "show", "rev-parse", "ls-files", "blame",
                           "describe", "shortlog", "grep"})
GIT_LIST_ONLY = frozenset({"branch", "remote", "tag"})
GIT_LIST_OPTION = re.compile(
    r"-[arlv]+|--(all|remotes|list|verbose|show-current|(no-)?merged|(sort|format|color|column)=.*)")
GIT_SAFE_GLOBALS = frozenset({"--no-pager", "-P"})
EXPANSION = re.compile(r"\$[\w{@*#?!$=~^+-]")
GLOB = re.compile(r"[*?\[]")


def _opaque(arg):
    """The shell may turn this into an option we can't see (*, $x, $'-o', {-delete,x})."""
    return (arg.startswith(("$", "{", "*", "?", "[")) or bool(EXPANSION.search(arg))
            or (arg.startswith("-") and bool(set("{*?[") & set(arg))))


def _has_option(args, letters, prefixes):
    for arg in args:
        if arg.startswith("--"):
            if any(arg.startswith(p) for p in prefixes) and not arg.startswith("--pretty"):
                return True
        elif arg.startswith("-") and set(letters) & set(arg[1:]):
            return True
    return False


def git_folders(args):
    """The folders given with git -C, in order."""
    out, i = [], 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-C":
            out += args[i + 1:i + 2]
            i += 1
        i += 1
    return out


def _git_reason(args):
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-C":
            i += 2
        elif args[i] in GIT_SAFE_GLOBALS:
            i += 1
        else:
            return f"git option {args[i].split('=')[0]}"
    sub, rest = (args[i], args[i + 1:]) if i < len(args) else (None, [])
    if sub not in GIT_READ_ONLY and not (sub in GIT_LIST_ONLY and all(GIT_LIST_OPTION.fullmatch(a) for a in rest)):
        return f"git {sub}"
    if _has_option(rest, "", ("--ou",)):
        return f"git {sub} with an output file"
    if sub == "grep" and _has_option(rest, "O", ("--op",)):
        return "git grep that opens a program"
    return None


def _uniq_output(args):
    """What follows uniq's input file. On macOS that is the output file even if it starts with a dash."""
    first = next((i for i, a in enumerate(args) if not a.startswith("-")), len(args))
    return args[first + 1:]


def unsafe_reason(name, args):
    """Why this listed command isn't read-only with these arguments, or None."""
    if name in SENSITIVE and any(_opaque(a) or (name in ARITHMETIC and GLOB.search(a)) for a in args):
        return f"{name} with an argument the shell expands"
    if name == "git":
        return _git_reason(args)
    if name == "find" and FIND_WRITERS & set(args):
        return "find with an action"
    if name == "uniq" and (_uniq_output(args) or any(set("{*?[") & set(a) for a in args)):
        return "uniq with an output file"
    if name in RISKY_OPTIONS and _has_option(args, *RISKY_OPTIONS[name]):
        return f"{name} with an option that writes or runs something"
    return None


def output_files(name, args):
    """Files a listed command writes through its own options (best effort)."""
    if name == "uniq":
        return _uniq_output(args)
    if name not in ("sort", "tree", "git"):
        return []
    out = []
    for i, arg in enumerate(args):
        following = args[i + 1:i + 2]
        if arg.startswith("--ou"):
            out += [arg.split("=", 1)[1]] if "=" in arg else following
        elif name != "git" and arg.startswith("-") and not arg.startswith("--") and "o" in arg:
            attached = arg.split("o", 1)[1]
            out += [attached] if attached else following
    return out
