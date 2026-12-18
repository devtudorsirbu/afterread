"""Fixed rules over shell command text. Parsing is shallow on purpose: see THREAT_MODEL.md."""
import re
import shlex
from pathlib import Path

from gate import readonly
from gate.paths import persistence_reason, resolve

WRAPPERS = frozenset({"sudo", "env", "command", "nohup", "time", "xargs", "exec", "nice", "timeout", "caffeinate"})
WRAPPER_VALUE_OPTIONS = frozenset({"-I", "-J", "-u", "-a", "-s", "-k", "-C", "-g", "-d"})
FETCHERS = frozenset({"curl", "wget", "http", "https", "xh"})
NETWORK = FETCHERS | frozenset({
    "nc", "ncat", "netcat", "telnet", "ssh", "scp", "sftp", "rsync", "ftp", "nslookup", "dig",
    "host", "ping", "socat", "open",
})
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
SAFE_REDIRECT_TARGETS = frozenset({"/dev/null"})
SYSTEM_BIN = frozenset({"/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"})
KEYWORDS = frozenset({"{", "}", "!", "if", "then", "elif", "else", "while", "until", "do"})

OPERATOR = re.compile(r"&>>|&>|<<<|<<|<>|>>|>\||>&|<&|[<>]\(|[<>]|\|\||&&|\|&|[;&|()]")
CONTINUATION = re.compile(r"(?<!\\)((?:\\\\)*)\\\n")
LEADING_COMMENTS = re.compile(r"\A(?:\s*#[^\n]*(?:\n|\Z))+")
# $'it\'s' ends elsewhere for shlex than for the shell, which could hide a command.
ANSI_C_ESCAPED_QUOTE = re.compile(r"\$'[^']*\\'")
DEV_NET = re.compile(r"/dev/(tcp|udp)/")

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


def _tokens(cmd):
    lex = shlex.shlex(cmd.replace("\n", " ; "), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""  # shlex would drop everything after a "#", even inside a word
    out = []
    for tok in lex:
        out += OPERATOR.findall(tok) if set(tok) <= set("();<>|&") else [tok]
    return out


def _is_redirect(tok):
    return tok in ("<", ">", ">>", ">|", "<>", "<<", "<<<", "<&", ">&", "&>", "&>>")


def _is_separator(tok):
    return bool(tok) and OPERATOR.fullmatch(tok) is not None and not _is_redirect(tok)


def segments(cmd):
    """Split into simple commands. Returns None if the text can't be tokenized."""
    cmd = CONTINUATION.sub(r"\1", LEADING_COMMENTS.sub("", cmd))
    if ANSI_C_ESCAPED_QUOTE.search(cmd):
        return None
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


def _without_redirects(toks):
    """The tokens the program itself receives: no redirects, redirect targets or fd numbers."""
    out, skip = [], False
    for i, tok in enumerate(toks):
        if skip or _is_redirect(tok):
            skip = not skip
        elif not (tok.isdigit() and i + 1 < len(toks) and _is_redirect(toks[i + 1])):
            out.append(tok)
    return out


def _is_assignment(tok):
    name, eq, _ = tok.partition("=")
    return bool(eq) and name.isidentifier()


def _command(seg):
    """(command name, its arguments), skipping env assignments, wrappers and shell keywords."""
    i = 0
    while i < len(seg):
        name = Path(seg[i]).name
        if _is_assignment(seg[i]) or seg[i] in KEYWORDS:
            i += 1
        elif name in WRAPPERS:
            i += 1
            while i < len(seg) and (seg[i].startswith("-") or seg[i].replace(".", "").isdigit()):
                i += 2 if seg[i] in WRAPPER_VALUE_OPTIONS else 1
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
    return [(seg, *_command(_without_redirects(seg))) for seg in segs]


def fetch_reason(cmd):
    """Why this command reads from the network (a taint source), or None."""
    for _seg, name, args in _parse(cmd) or []:
        if name in FETCHERS:
            return f"network fetch ({name})"
        if name == "gh":
            return "network fetch (gh)"
        if name == "git" and _git_sub(args)[0] in ("clone", "pull", "fetch"):
            return f"network fetch (git {_git_sub(args)[0]})"
    if DEV_NET.search(cmd):
        return "network fetch (/dev/tcp)"
    hidden = FETCH_TEXT.search(CONTINUATION.sub(r"\1", cmd))
    return f"network fetch ({hidden.group(1)})" if hidden else None


def _strict_prefix_reason(seg):
    """Anything before the command that can change what it runs, or None."""
    wrapped_by = None
    for i, tok in enumerate(seg):
        name = Path(tok).name
        if _is_assignment(tok):
            return "command that sets a variable"
        if tok in KEYWORDS:
            return f"shell keyword {tok}"
        if name in WRAPPERS:
            wrapped_by = name
        elif wrapped_by and tok.startswith("-"):
            return f"{wrapped_by} with options"
        elif not (wrapped_by and tok.replace(".", "").isdigit()):
            if "/" in tok and str(Path(tok).parent) not in SYSTEM_BIN:
                return f"program outside the system folders ({tok})"
            if "xargs" in seg[:i] and name in readonly.SENSITIVE:
                return f"xargs {name}"
            return None
    return None


def _strict_redirect_reason(seg):
    for i, tok in enumerate(seg):
        if not _is_redirect(tok) or tok == "<":
            continue
        nxt = seg[i + 1] if i + 1 < len(seg) else ""
        if tok == ">&" and (nxt.isdigit() or nxt == "-"):
            continue
        if tok in (">", ">>", "&>") and nxt in SAFE_REDIRECT_TARGETS:
            continue
        return f"shell redirect {tok}"
    return None


def _strict_segment_reason(seg, name, args):
    reason = _strict_redirect_reason(seg) or _strict_prefix_reason(_without_redirects(seg))
    if reason:
        return reason
    if name not in READ_ONLY and name != "git":
        return f"command {name} is not on the read-only list"
    return readonly.unsafe_reason(name, args)


def strict_reason(cmd):
    """None only if every part of the command is on the short read-only list."""
    if "$(" in cmd or "`" in cmd:
        return "command substitution"
    if "<(" in cmd or ">(" in cmd:
        return "process substitution"
    if DEV_NET.search(cmd):
        return "network path /dev/tcp"
    parsed = _parse(cmd)
    if parsed is None:
        return "command could not be parsed"
    for seg, name, args in parsed:
        reason = _strict_segment_reason(seg, name, args)
        if reason:
            return reason
    return None


def _write_targets(seg, name, args):
    targets = [seg[i + 1] for i, tok in enumerate(seg[:-1]) if tok in (">", ">>", ">|", ">&", "&>", "&>>", "<>")]
    if name == "tee":
        targets += [a for a in args if not a.startswith("-")]
    elif name in ("cp", "mv", "ln", "install", "rsync") and args:
        targets.append(args[-1])
    elif name == "sed" and any(a.startswith("-i") for a in args):
        targets += [a for a in args if not a.startswith("-")]
    return targets + readonly.output_files(name, args)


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
        if name in INTERPRETERS and any(INLINE_FLAG.fullmatch(a) for a in args):
            return f"inline code ({name})"
        if name in SCHEDULERS:
            return f"scheduler {name}"
        for target in _write_targets(seg, name, args):
            why = persistence_reason(resolve(target, cwd, home), home)
            if why:
                return f"shell write to {why}"
    if DEV_NET.search(cmd):
        return "network path /dev/tcp"
    hidden = NETWORK_TEXT.search(CONTINUATION.sub(r"\1", cmd))
    return f"network command {hidden.group(1)}" if hidden else None


def mentions(cmd, path, home):
    """True if the command text names this path (with ~ expanded) or its last component."""
    text = cmd.replace("~/", str(home) + "/")
    return str(path) in text or Path(path).name in text
