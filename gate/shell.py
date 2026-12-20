"""Split shell text into simple commands. Shallow on purpose: see THREAT_MODEL.md."""
import os
import re
import shlex
from pathlib import Path

from gate import lexer

WRAPPERS = frozenset({"sudo", "env", "command", "nohup", "time", "xargs", "exec", "nice", "timeout", "caffeinate"})
WRAPPER_VALUE_OPTIONS = frozenset({"-I", "-J", "-u", "-a", "-s", "-k", "-C", "-g", "-d"})
KEYWORDS = frozenset({"{", "}", "!", "if", "then", "elif", "else", "while", "until", "do"})
OPERATOR = re.compile(r"&>>|&>|<<<|<<|<>|>>|>\||>&|<&|[<>]\(|[<>]|\|\||&&|\|&|[;&|()]")
# These run the text they are given as shell commands.
SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "source", ".", "eval"})
REDIRECTS = frozenset({"<", ">", ">>", ">|", "<>", "<<", "<<<", "<&", ">&", "&>", "&>>"})
SUBSTITUTED = re.compile(r"\$\(|`")
QUOTE = re.compile("['\"]")
HOME_VARIABLE = re.compile(r"\A\$(HOME\b|\{HOME\})")
UNREADABLE_FOLDER = re.compile(r"[$*?\[{]")
MAX_FOLDERS = 12


def is_redirect(tok):
    return tok in REDIRECTS


def _is_separator(tok):
    return bool(tok) and OPERATOR.fullmatch(tok) is not None and not is_redirect(tok)


def _tokens(text):
    lex = shlex.shlex(text.replace("\n", " ; ").replace("`", " ; "), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""  # lexer.read() already removed the comments
    for tok in lex:
        yield from OPERATOR.findall(tok) if set(tok) <= set("();<>|&") else [tok]


def without_redirects(toks):
    """The tokens the program itself receives: no redirects, redirect targets or fd numbers."""
    out, skip = [], False
    for i, tok in enumerate(toks):
        if skip or is_redirect(tok):
            skip = not skip
        elif not (tok.isdigit() and i + 1 < len(toks) and is_redirect(toks[i + 1])):
            out.append(tok)
    return out


def is_assignment(tok):
    name, eq, _ = tok.partition("=")
    return bool(eq) and name.isidentifier()


def command(seg):
    """(command name, its arguments), skipping env assignments, wrappers and shell keywords."""
    i = 0
    while i < len(seg):
        name = Path(seg[i]).name
        if is_assignment(seg[i]) or seg[i] in KEYWORDS:
            i += 1
        elif name in WRAPPERS:
            i += 1
            while i < len(seg) and (seg[i].startswith("-") or seg[i].replace(".", "").isdigit()):
                i += 2 if seg[i] in WRAPPER_VALUE_OPTIONS else 1
        else:
            return name, seg[i + 1:]
    return None, []


def _runs_text(parsed):
    """Does any of these commands run shell text it is given, as far as its name shows?"""
    return any(name and (name in SHELLS or "$" in name) for _seg, name, _args in parsed)


def parse(cmd):
    """[(tokens, command name, arguments)], quoted specials as stand-ins. None if unreadable.

    A heredoc's text is left out, unless a shell may run it.
    """
    try:
        text, heredocs = lexer.read(cmd)
        parsed = _segments(text)
    except ValueError:
        return None
    runs_text = _runs_text(parsed)
    for body, expands in heredocs:
        to_read = [body] if runs_text else []
        if expands and SUBSTITUTED.search(body):
            # Quotes don't stop a substitution here, so they must not hide one either.
            to_read.append(SUBSTITUTED.sub("\n", QUOTE.sub("", body)))
        for text in to_read:
            inner = parse(text)
            if inner is None:
                return None
            parsed += inner
    return parsed


def _segments(text):
    toks = list(_tokens(text))
    segments, current = [], []
    for tok in [*toks, ";"]:
        if not _is_separator(tok):
            current.append(tok)
        elif current:
            segments.append(current)
            current = []
    return [(seg, *command(without_redirects(seg))) for seg in segments]


def plain(parsed):
    """The same commands with the stand-ins swapped back."""
    return [([lexer.plain(t) for t in seg], name and lexer.plain(name), [lexer.plain(a) for a in args])
            for seg, name, args in parsed]


def path_text(tok, home):
    """A token as a path: $HOME and ~ expanded, stand-ins swapped back."""
    text = lexer.plain(HOME_VARIABLE.sub(lambda _: str(home), tok))
    return str(home) + text[1:] if text == "~" or text.startswith("~/") else text


def _cd_target(args, home):
    """Where cd goes, or None if that can't be read from the text."""
    args = [a for a in args if a not in ("-P", "-L", "--")]
    if not args:
        return str(home)
    text = path_text(args[0], home)
    if len(args) > 1 or args[0] == "-" or text.startswith("~"):
        return None
    return None if UNREADABLE_FOLDER.search(HOME_VARIABLE.sub("", args[0])) else text


def with_folders(parsed, cwd, home):
    """Add to each command the folders it may run in. A None among them means: can't tell.

    A cd may fail or sit in a subshell, so every folder seen so far stays in the list.
    """
    folders = [str(cwd)]
    for seg, name, args in parsed:
        yield seg, name, args, tuple(folders)
        if name not in ("cd", "pushd", "popd") or None in folders:
            continue
        target = None if name == "popd" else _cd_target(args, home)
        if target is None or len(folders) >= MAX_FOLDERS:
            folders.append(None)
            continue
        for folder in (os.path.join(folders[0], target), os.path.join(folders[-1], target)):
            if folder not in folders:
                folders.append(folder)
