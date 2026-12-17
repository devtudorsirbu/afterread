"""Fixed rules over shell command text. Parsing is shallow on purpose: see THREAT_MODEL.md."""
import shlex
from pathlib import Path

from gate.paths import persistence_reason, resolve

WRAPPERS = frozenset({"sudo", "env", "command", "nohup", "time", "xargs", "exec", "nice", "timeout", "caffeinate"})
FETCHERS = frozenset({"curl", "wget", "http", "https", "xh"})
NETWORK = FETCHERS | frozenset({
    "nc", "ncat", "netcat", "telnet", "ssh", "scp", "sftp", "rsync", "ftp", "nslookup", "dig",
    "host", "ping", "socat", "open",
})
INTERPRETERS = frozenset({
    "python", "python3", "node", "perl", "ruby", "php", "bash", "sh", "zsh", "dash", "ksh",
    "osascript", "deno", "bun",
})
INLINE_FLAGS = frozenset({"-c", "-e", "-E", "--eval", "-p", "--print"})
SCHEDULERS = frozenset({"crontab", "launchctl", "at"})
READ_ONLY = frozenset({
    "ls", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "rg", "find", "pwd", "echo",
    "printf", "which", "type", "file", "stat", "du", "df", "diff", "sort", "uniq", "cut", "tr",
    "cd", "basename", "dirname", "realpath", "tree", "date", "whoami", "true", "false", "jq",
    "test", "[",
})
GIT_READ_ONLY = frozenset({"status", "diff", "log", "show", "rev-parse", "ls-files", "blame",
                           "describe", "shortlog", "grep"})
GIT_LIST_ONLY = frozenset({"branch", "remote", "tag"})
FIND_WRITERS = frozenset({"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"})
SAFE_REDIRECT_TARGETS = frozenset({"/dev/null", "1", "2"})


def _tokens(cmd):
    lex = shlex.shlex(cmd.replace("\n", " ; "), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    return list(lex)


def _is_redirect(tok):
    return tok and set(tok) <= set("<>&|") and ("<" in tok or ">" in tok)


def _is_separator(tok):
    return tok and set(tok) <= set(";&|()") and not _is_redirect(tok)


def segments(cmd):
    """Split into simple commands. Returns None if the text can't be tokenized."""
    try:
        toks = _tokens(cmd)
    except ValueError:
        return None
    out, cur = [], []
    for tok in toks:
        if _is_separator(tok):
            if cur:
                out.append(cur)
            cur = []
        else:
            cur.append(tok)
    if cur:
        out.append(cur)
    return out


def _is_assignment(tok):
    name, eq, _ = tok.partition("=")
    return bool(eq) and name.isidentifier()


def _command(seg):
    """(command name, its arguments), skipping env assignments and wrappers."""
    i = 0
    while i < len(seg):
        name = Path(seg[i]).name
        if _is_assignment(seg[i]):
            i += 1
        elif name in WRAPPERS:
            i += 1
            while i < len(seg) and (seg[i].startswith("-") or seg[i].replace(".", "").isdigit()):
                i += 1
        else:
            return name, seg[i + 1:]
    return None, []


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


def _parse(cmd):
    segs = segments(cmd)
    if segs is None:
        return None
    return [(seg, *_command(seg)) for seg in segs]


def fetch_reason(cmd):
    """Why this command reads from the network (a taint source), or None."""
    for _seg, name, args in _parse(cmd) or []:
        if name in FETCHERS:
            return f"network fetch ({name})"
        if name == "gh":
            return "network fetch (gh)"
        if name == "git" and _git_sub(args)[0] in ("clone", "pull", "fetch"):
            return f"network fetch (git {_git_sub(args)[0]})"
    return None


def _strict_segment_reason(seg, name, args):
    for i, tok in enumerate(seg):
        if _is_redirect(tok):
            nxt = seg[i + 1] if i + 1 < len(seg) else ""
            if tok in (">&", "<") or (tok in (">", ">>") and nxt in SAFE_REDIRECT_TARGETS):
                continue
            return f"shell redirect {tok}"
    if name == "git":
        sub, rest = _git_sub(args)
        if sub in GIT_READ_ONLY or (sub in GIT_LIST_ONLY and all(a.startswith("-") for a in rest)):
            return None
        return f"git {sub}"
    if name == "find" and FIND_WRITERS & set(args):
        return "find with an action"
    if name in READ_ONLY:
        return None
    return f"command {name} is not on the read-only list"


def strict_reason(cmd):
    """None only if every part of the command is on the short read-only list."""
    if "$(" in cmd or "`" in cmd:
        return "command substitution"
    parsed = _parse(cmd)
    if parsed is None:
        return "command could not be parsed"
    for seg, name, args in parsed:
        reason = _strict_segment_reason(seg, name, args)
        if reason:
            return reason
    return None


def _write_targets(seg, name, args):
    targets = [seg[i + 1] for i, tok in enumerate(seg[:-1]) if tok in (">", ">>", ">|", "&>")]
    if name == "tee":
        targets += [a for a in args if not a.startswith("-")]
    elif name in ("cp", "mv", "ln", "install", "rsync") and args:
        targets.append(args[-1])
    elif name == "sed" and any(a.startswith("-i") for a in args):
        targets += [a for a in args if not a.startswith("-")]
    return targets


def pattern_reason(cmd, cwd, home):
    """Best-effort list of network, remote, inline-code and persistence-write commands."""
    parsed = _parse(cmd)
    if parsed is None:
        return "command could not be parsed"
    for seg, name, args in parsed:
        if name in NETWORK:
            return f"network command {name}"
        if name == "gh":
            return "gh command"
        if name == "git":
            sub, rest = _git_sub(args)
            if sub == "push" or sub == "send-email" or (sub == "remote" and rest[:1] and rest[0] in ("add", "set-url")):
                return f"git {sub}"
        if name in INTERPRETERS and INLINE_FLAGS & set(args):
            return f"inline code ({name})"
        if name in SCHEDULERS:
            return f"scheduler {name}"
        for target in _write_targets(seg, name, args):
            why = persistence_reason(resolve(target, cwd, home), home)
            if why:
                return f"shell write to {why}"
    return None


def mentions(cmd, path, home):
    """True if the command text names this path (with ~ expanded) or its last component."""
    text = cmd.replace("~/", str(home) + "/")
    return str(path) in text or Path(path).name in text
