"""Options that make a "read-only" command write a file or run another program."""

# Commands with such options. Their arguments must be readable as written: see _opaque().
SENSITIVE = frozenset({"sort", "uniq", "tree", "file", "rg", "find", "git"})
FIND_WRITERS = frozenset({"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"})
# command: (short option letters, long option prefixes, so that abbreviations match too)
RISKY_OPTIONS = {
    "sort": ("o", ("--o", "--co")),
    "tree": ("o", ()),
    "file": ("C", ("--com",)),
    "rg": ("", ("--pre", "--hostname-bin")),
}
GIT_READ_ONLY = frozenset({"status", "diff", "log", "show", "rev-parse", "ls-files", "blame",
                           "describe", "shortlog", "grep"})
GIT_LIST_ONLY = frozenset({"branch", "remote", "tag"})
GIT_SAFE_GLOBALS = frozenset({"--no-pager", "-P"})


def _opaque(arg):
    """The shell may expand this into an option we can't see ($'-o', {-delete,x})."""
    return arg.startswith(("$", "{")) or (arg.startswith("-") and bool(set("${") & set(arg)))


def _has_option(args, letters, prefixes):
    for arg in args:
        if arg.startswith("--"):
            if any(arg.startswith(p) for p in prefixes) and not arg.startswith("--pretty"):
                return True
        elif arg.startswith("-") and set(letters) & set(arg[1:]):
            return True
    return False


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
    if sub not in GIT_READ_ONLY and not (sub in GIT_LIST_ONLY and all(a.startswith("-") for a in rest)):
        return f"git {sub}"
    if _has_option(rest, "", ("--ou",)):
        return f"git {sub} with an output file"
    if sub == "grep" and _has_option(rest, "O", ("--op",)):
        return "git grep that opens a program"
    return None


def unsafe_reason(name, args):
    """Why this listed command isn't read-only with these arguments, or None."""
    if name in SENSITIVE and any(_opaque(a) for a in args):
        return f"{name} with an argument the shell expands"
    if name == "git":
        return _git_reason(args)
    if name == "find" and FIND_WRITERS & set(args):
        return "find with an action"
    if name == "uniq" and (sum(not a.startswith("-") for a in args) > 1 or any(set("{*?[") & set(a) for a in args)):
        return "uniq with an output file"
    if name in RISKY_OPTIONS and _has_option(args, *RISKY_OPTIONS[name]):
        return f"{name} with an option that writes or runs something"
    return None


def output_files(name, args):
    """Files a listed command writes through its own options (best effort)."""
    if name == "uniq":
        return [a for a in args if not a.startswith("-")][1:]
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
