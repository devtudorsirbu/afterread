"""Fixed rules over shell command text."""
import os
import re
from pathlib import Path

from gate import lexer, readonly, repo, shell
from gate.paths import names, touches
from gate.protected import Protected

FETCHERS = frozenset({"curl", "wget", "http", "https", "xh", "lynx", "w3m", "aria2c"})
REMOTE_SHELLS = frozenset({"ssh", "scp", "sftp", "ftp", "telnet", "nc", "ncat", "netcat"})
LOOKUPS = frozenset({"nslookup", "dig", "host", "whois"})
NETWORK = FETCHERS | REMOTE_SHELLS | LOOKUPS | frozenset({
    "rsync", "ping", "socat", "open", "mail", "mailx", "sendmail", "aws", "gcloud", "gsutil", "az",
    "kubectl", "vercel", "netlify", "wrangler", "flyctl", "heroku",
})
PUBLISHERS = {"npm": "publish", "pnpm": "publish", "yarn": "publish", "cargo": "publish",
              "twine": "upload", "gem": "push", "docker": "push"}
# Each starts a new agent session, which has no taint, or changes the agent's own setup.
AGENTS = frozenset({"claude", "codex", "gemini"})
INTERPRETERS = frozenset({
    "python", "python3", "node", "perl", "ruby", "php", "bash", "sh", "zsh", "dash", "ksh",
    "osascript", "deno", "bun",
})
INLINE_FLAG = re.compile(r"-[A-Za-z]*[ceEp]|--(eval|print)(=.*)?")
SCHEDULERS = frozenset({"crontab", "launchctl", "at"})
READ_ONLY = frozenset({
    "ls", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "rg", "find", "pwd", "echo",
    "printf", "which", "type", "file", "stat", "du", "df", "diff", "sort", "uniq", "cut", "tr",
    "cd", "basename", "dirname", "realpath", "tree", "date", "whoami", "true", "false", "jq",
    "test", "[",
})
TREE_READERS = frozenset({"rg", "ag", "ack", "find"})
GREPS = frozenset({"grep", "egrep", "fgrep"})
RECURSIVE = re.compile(r"-[A-Za-z]*[rR][A-Za-z]*|--(dereference-)?recursive")
SAFE_REDIRECT_TARGETS = frozenset({"/dev/null"})
SYSTEM_BIN = frozenset({"/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"})
DEV_NET = re.compile(r"/dev/(tcp|udp)/")
SUBSTITUTION = re.compile(r"\$\(|`|[<>]\(")
# Live (unquoted) wildcard or brace: the shell picks the file, not the text. Quoted ones are stand-ins.
WILDCARD = re.compile(r"[*?\[{]")
REMOVERS = frozenset({"rm", "rmdir", "unlink", "mv"})
# Live expansions that evaluate more than a name: $[..], ${x@P}, ${(e)x}, $x[..].
EVALUATES = re.compile(r"\$\[|\$\{(?!\w+\})|\$\w+\[")
CONTINUATION = re.compile(r"(?<!\\)((?:\\\\)*)\\\n")

# A second look at the raw text, for commands the tokenizer can't see: inside quotes,
# substitutions, or text it can't parse.
# Spaces and tabs only: \s would also match newlines and make long blank input slow.
_PREFIX = (r"[ \t]*(?:(?:\w+=\S*|\{|!|then|do|else|if|while|until|sudo|env|command|exec|nohup|time|timeout|nice|xargs)"
           r"[ \t]+(?:[-\d]\S*[ \t]+)*)*(?:/\S*/)?")
FETCH_TEXT = re.compile(r"(?:^|[\n;|&(`\"'])" + _PREFIX
                        + r"(curl|wget|xh|gh|git\s+(?:clone|pull|fetch))(?=\s)")
NETWORK_TEXT = re.compile(r"(?:^|[\n;|&(`])" + _PREFIX
                          + r"(curl|wget|xh|nc|ncat|netcat|telnet|ssh|scp|sftp|rsync|socat|nslookup|dig|gh"
                            r"|git\s+(?:push|send-email|remote\s+(?:add|set-url)))(?=\s)")


def _git_sub(args):
    i = 0
    while i < len(args):
        if args[i] in ("-C", "-c", "--git-dir", "--work-tree"):
            i += 2
        elif args[i].startswith("-"):
            i += 1
        else:
            return args[i], args[i + 1:]
    return None, []


def _operands(args):
    return [a for a in args if not a.startswith("-")]


# Taint sources

def _git_fetches(args):
    sub, rest = _git_sub(args)
    return (sub in ("clone", "pull", "fetch", "ls-remote")
            or (sub == "submodule" and "update" in rest)
            or (sub == "remote" and rest[:1] and rest[0] in ("update", "show")))


def _fetches(name, args):
    """The part of this command that downloads text, or None."""
    if name in FETCHERS or name in REMOTE_SHELLS or name in LOOKUPS or name == "gh":
        return name
    if name == "rsync" and any(":" in a for a in args):
        return name
    if name in ("npm", "pnpm", "yarn") and args[:1] and args[0] in ("view", "info", "show", "search"):
        return f"{name} {args[0]}"
    if name == "git" and _git_fetches(args):
        return f"git {_git_sub(args)[0]}"
    return None


def fetch_reason(cmd):
    """Why this command reads from the network (a taint source), or None."""
    for _seg, name, args in shell.plain(shell.parse(cmd) or []):
        what = _fetches(name, args)
        if what:
            return f"network fetch ({what})"
    if DEV_NET.search(cmd):
        return "network fetch (/dev/tcp)"
    hidden = FETCH_TEXT.search(CONTINUATION.sub(r"\1", cmd))
    return f"network fetch ({hidden.group(1)})" if hidden else None


def _reads_trees(name, args):
    if name == "git":
        return _git_sub(args)[0] == "grep"
    return name in TREE_READERS or (name in GREPS and any(RECURSIVE.fullmatch(a) for a in args))


def _reaches(word, folder, home, root, from_above):
    """Does this argument lead into root? A glob or a tree reader also reaches it from above."""
    path = shell.path_text(word.split("=", 1)[1] if word.startswith("-") and "=" in word else word, home)
    glob = readonly.GLOB.search(word)
    if glob:
        path = os.path.dirname(path[:glob.start()])
    places = names(path, folder, home)
    return (any(touches(p, root) for p in places)
            or bool(from_above or glob) and any(touches(root, p) for p in places))


def _segment_reads(seg, name, args, folders, home, root):
    from_above = _reads_trees(name, args)
    words = [t for t in seg if not shell.is_redirect(t)]
    given = _git_sub(args)[1] if name == "git" else args
    if from_above and len(_operands(given)) < 2:
        words.append(".")
    for folder in folders:
        if folder is None or any(touches(p, root) for p in names(folder, "/", home)):
            return True
        if any(_reaches(w, folder, home, root, from_above) for w in words):
            return True
    return False


def untrusted_path_reason(cmd, cwd, home, roots):
    """Why this command may read under a path the user marked as untrusted, or None."""
    parsed = shell.parse(cmd) if roots else None
    for root in roots:
        written = "|".join(re.escape(t) for t in (str(root), os.path.relpath(root, cwd)))
        if re.search(rf"(?<![\w.-])(?:{written})/", cmd) or any(
                _segment_reads(*command, home, root) for command in shell.with_folders(parsed or [], cwd, home)):
            return f"shell command reads untrusted path {root}"
    return None


# Strict policy

def _strict_prefix_reason(seg):
    """Anything before the command that can change what it runs, or None."""
    wrapped_by = None
    for i, tok in enumerate(seg):
        name = Path(tok).name
        if shell.is_assignment(tok):
            return "command that sets a variable"
        if tok in shell.KEYWORDS:
            return f"shell keyword {tok}"
        if name in shell.WRAPPERS:
            wrapped_by = name
        elif wrapped_by and tok.startswith("-"):
            return f"{wrapped_by} with options"
        elif not (wrapped_by and tok.replace(".", "").isdigit()):
            if "/" in tok and str(Path(tok).parent) not in SYSTEM_BIN:
                return f"program outside the system folders ({lexer.plain(tok)})"
            if "xargs" in seg[:i] and name in readonly.SENSITIVE:
                return f"xargs {name}"
            return None
    return None


def _strict_redirect_reason(seg):
    for i, tok in enumerate(seg):
        if not shell.is_redirect(tok):
            continue
        nxt = seg[i + 1] if i + 1 < len(seg) else ""
        if tok == "<" and "$" not in nxt:
            continue
        if tok == ">&" and (nxt.isdigit() or nxt == "-"):
            continue
        if tok in (">", ">>", "&>") and nxt in SAFE_REDIRECT_TARGETS:
            continue
        return f"shell redirect {tok}"
    return None


def _strict_text_reason(seg):
    """Text in this command that the shell can turn into a connection or another command."""
    words = [lexer.plain(tok) for tok in seg]
    if any(DEV_NET.search(w) for w in words):
        return "network path /dev/tcp"
    if any(SUBSTITUTION.search(w) for w in words):
        return "text that can build a command substitution"
    if any(EVALUATES.search(tok) for tok in seg):
        return "expansion that can run a command"
    return None


def _foreign_repo_reason(args, folders, home, project):
    """Why git here may obey the config of a repository that isn't the project's, or None."""
    inner = readonly.git_folders(args)
    if None in folders or any(shell.UNREADABLE_FOLDER.search(f) for f in inner):
        return "git in a folder that can't be read from the text"
    for folder in folders:
        place = os.path.join(folder, *(shell.path_text(f, home) for f in inner))
        if not all(repo.is_projects_own(p, project) for p in names(place, "/", home)):
            return "git in a repository that isn't the project's own"
    return None


def strict_segment_reason(seg, name, args, folders, home, project):
    reason = (_strict_text_reason(seg) or _strict_redirect_reason(seg)
              or _strict_prefix_reason(shell.without_redirects(seg)))
    if reason:
        return reason
    if name not in READ_ONLY and name != "git":
        return f"command {name and lexer.plain(name)} is not on the read-only list"
    reason = readonly.unsafe_reason(name, args)
    if reason or name != "git":
        return reason
    return _foreign_repo_reason(args, folders, home, project)


def strict_reason(cmd, cwd, home, project=None):
    """None only if every part of the command is on the short read-only list."""
    if SUBSTITUTION.search(cmd):
        return "command or process substitution"
    parsed = shell.parse(cmd)
    if parsed is None:
        return "command could not be parsed"
    for seg, name, args, folders in shell.with_folders(parsed, cwd, home):
        reason = strict_segment_reason(seg, name, args, folders, home, project or cwd)
        if reason:
            return reason
    return None


# Pattern policy

def _copies_into(args):
    """(folder or file that cp and friends write to, the names its sources would get inside it)."""
    target = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-t", "--target-directory")]
    target += [a.split("=", 1)[1] for a in args if a.startswith("--target-directory=")]
    target += _operands(args)[-1:]
    return target[0] if target else None, [Path(a).name for a in _operands(args)]


def _write_targets(seg, name, args):
    targets = [seg[i + 1] for i, tok in enumerate(seg[:-1]) if tok in (">", ">>", ">|", ">&", "&>", "&>>", "<>")]
    if name == "dd":
        targets += [a[3:] for a in args if a.startswith("of=")]
    elif name == "tee" or (name == "sed" and any(a.startswith("-i") for a in args)):
        targets += _operands(args)
    return targets + readonly.output_files(name, args)


def _written(seg, name, args, folders, home):
    """(path, folder) for each file this command writes, as far as the text shows."""
    folders = [f for f in folders if f is not None]
    found = [(shell.path_text(t, home), f) for t in _write_targets(seg, name, args) for f in folders]
    target, inside = _copies_into(args) if name in ("cp", "mv", "ln", "install", "rsync") else (None, [])
    if target:
        path = shell.path_text(target, home)
        for folder in folders:
            found.append((path, folder))
            if os.path.isdir(os.path.join(folder, path)):
                found += [(os.path.join(path, n), folder) for n in inside]
    return list(dict.fromkeys(found))


def _network_reason(name):
    return "open hands a file or URL to another app" if name == "open" else f"network command {name}"


def _pattern_command_reason(name, args):
    if name in NETWORK:
        return _network_reason(name)
    if name == "gh":
        return "gh command"
    if name in AGENTS:
        return f"another agent ({name})"
    if name in PUBLISHERS and PUBLISHERS[name] in args:
        return f"{name} {PUBLISHERS[name]}"
    if name == "git":
        sub, rest = _git_sub(args)
        if sub in ("push", "send-email") or (sub == "remote" and rest[:1] and rest[0] in ("add", "set-url")):
            return f"git {sub}"
        if sub == "config" and len(_operands(rest)) > 1 and "--get" not in rest:
            return "git config change"
    if name in INTERPRETERS and any(INLINE_FLAG.fullmatch(a) for a in args):
        return f"inline code ({name})"
    if name in SCHEDULERS:
        return f"scheduler {name}"
    return None


def pattern_reason(cmd, cwd, home, project=None):
    """Best-effort list of network, remote, inline-code and persistence-write commands."""
    parsed = shell.parse(cmd)
    if parsed is None:
        return "command could not be parsed"
    protected = Protected(project or cwd, home)
    for seg, name, args, folders in shell.with_folders(shell.plain(parsed), cwd, home):
        why = _pattern_command_reason(name, args)
        if why:
            return why
        for path, folder in _written(seg, name, args, folders, home):
            why = protected.write_reason(path, folder)
            if why:
                return f"shell write to {why}"
    if DEV_NET.search(cmd):
        return "network path /dev/tcp"
    hidden = NETWORK_TEXT.search(CONTINUATION.sub(r"\1", cmd))
    return _network_reason(hidden.group(1)) if hidden else None


# Both policies, in every session

def _unclear(word):
    """Can't tell from the text which path the shell will use: a live wildcard, brace or ~ form."""
    return bool(WILDCARD.search(word)) or (word.startswith("~") and word != "~" and not word.startswith("~/"))


def _all_targets(seg, name, args):
    targets = _write_targets(seg, name, args)
    if name in ("cp", "mv", "ln", "install", "rsync"):
        target, _ = _copies_into(args)
        targets += [target] if target else []
    return targets


def unclear_writes(cmd):
    """Write targets whose file the shell picks at run time: `.claud?/settings.json`, `.{a,b}/x`, `~-/x`."""
    parsed = shell.parse(cmd) or []
    return [lexer.plain(t) for seg, name, args in parsed
            for t in _all_targets(seg, name and lexer.plain(name), args) if _unclear(t)]


def removed_paths(cmd, cwd, home):
    """(path text, is a pattern, folders) for each path that rm, rmdir, unlink or mv takes away."""
    parsed = shell.parse(cmd) or []
    found = []
    for (_seg, _name, raw_args), (_s, name, _a, folders) in zip(parsed, shell.with_folders(shell.plain(parsed), cwd, home)):
        if name in REMOVERS:
            found += [(shell.path_text(w, home), _unclear(w), folders) for w in _operands(raw_args)]
    return found


def files_touched(cmd, cwd, home):
    """(written, named, removed) as lists of (path, folder), as far as the text shows."""
    written, named, removed = [], [], []
    parsed = shell.plain(shell.parse(cmd) or [])
    for seg, name, args, folders in shell.with_folders(parsed, cwd, home):
        written += _written(seg, name, args, folders, home)
        pairs = [(shell.path_text(t.split("=", 1)[-1], home), f) for t in seg for f in folders if f is not None]
        named += pairs
        if name in ("rm", "mv"):
            removed += pairs
    return written, named, removed
