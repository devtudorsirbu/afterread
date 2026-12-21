"""Read shell quoting once, left to right, so later rules know which characters are live.

A special character that is quoted or escaped is swapped for a private-use stand-in. Whatever is
left in the text is live: the shell will act on it. plain() swaps the stand-ins back.
"""
import re

SPECIAL = "$*?[]{}();<>|&#~!\n`"
QUOTED = {ord(c): chr(0xE000 + i) for i, c in enumerate(SPECIAL)}
PLAIN = {0xE000 + i: c for i, c in enumerate(SPECIAL)}
IN_DOUBLE_QUOTES = {code: mark for code, mark in QUOTED.items() if chr(code) not in "$`"}
ORDINARY = re.compile(r"[^\\'\"#$\s;|&()<>]+")
DOUBLE_QUOTE_STOP = re.compile(r'["\\]')
WORD_BREAK = frozenset(" \t\n;|&()<>")
HEREDOC = re.compile(r"""<<(-?)[ \t]*((?:'[^'\n]*'|"[^"\n]*"|\\[^\n]|[^\s'"\\;|&()<>])+)""")
ANSI_C_ESCAPE = re.compile(
    r"\\(?:([0-7]{1,3})|x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|c(.)|(.))", re.S)
ANSI_C_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
                 "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


def plain(text):
    return text.translate(PLAIN)


def _double_quoted(cmd, i):
    """(text, index after the closing quote) for the double quote opened just before i."""
    out = ['"']
    while True:
        stop = DOUBLE_QUOTE_STOP.search(cmd, i)
        if not stop:
            raise ValueError("no closing quotation")
        out.append(cmd[i:stop.start()].translate(IN_DOUBLE_QUOTES))
        i = stop.end()
        if stop.group() == '"':
            return "".join(out) + '"', i
        escaped = cmd[i:i + 1]
        if escaped and escaped in "$`":
            out.append(QUOTED[ord(escaped)])
        elif escaped != "\n":
            out.append("\\" + escaped)
        i += 1


def _ansi_c_char(match):
    octal, hex_byte, short_code, long_code, control, other = match.groups()
    if control is not None:
        return chr(ord(control) & 0x1F)
    if other is not None:
        return ANSI_C_SIMPLE.get(other, other)
    number = octal or hex_byte or short_code or long_code
    code = int(number, 8 if octal else 16)
    if code > 0x10FFFF:
        raise ValueError("escape out of range")
    return chr(code & 0xFF if octal else code)


def _ansi_c(cmd, i):
    """The text of $'...' from after its opening quote, as bash or zsh decodes it, and the end.

    Where the two differ, zsh wins: \\u and \\U are decoded, and an unknown escape loses its
    backslash (bash 3.2 keeps both as text, which names no protected file). The text ends at a NUL,
    as a file name does.
    """
    out = []
    while i < len(cmd):
        if cmd[i] == "'":
            return "".join(out).split("\0")[0], i + 1
        match = ANSI_C_ESCAPE.match(cmd, i) if cmd[i] == "\\" else None
        if cmd[i] == "\\" and not match:
            break
        out.append(_ansi_c_char(match) if match else cmd[i])
        i = match.end() if match else i + 1
    raise ValueError("no closing quotation")


def _heredoc(cmd, i):
    """(end marker, tabs may precede it, the shell expands the text) for the << at i."""
    found = HEREDOC.match(cmd, i)
    if not found or set("$`") & set(found.group(2)):
        raise ValueError("heredoc without a readable end marker")
    word = found.group(2)
    return re.sub(r"""['"\\]""", "", word), bool(found.group(1)), not set("'\"\\") & set(word)


def _heredoc_text(cmd, i, heredoc):
    """(text, index of the newline that ends its last line) for the heredoc whose text starts at i."""
    marker, tabs, expands = heredoc
    start = i
    while i < len(cmd):
        end = cmd.find("\n", i)
        end = len(cmd) if end < 0 else end
        line = cmd[i:end]
        if (line.lstrip("\t") if tabs else line) == marker:
            return cmd[start:i], end
        if expands and line.endswith("\\"):
            break  # the shell joins the next line, so it may not be the end marker
        i = end + 1
    raise ValueError("heredoc without a clear end")


def read(cmd):
    """(the command as the shell sees it, [(text, the shell expands it) for each heredoc]).

    The command comes without comments, line continuations and heredoc texts, and with quoted
    specials swapped for stand-ins. $'...' comes decoded, and $"..." as plain double quotes. Raises
    ValueError if a quote or heredoc has no clear end.
    """
    out, i, at_word_start = [], 0, True
    waiting, texts, in_arithmetic = [], [], False
    while i < len(cmd):
        c = cmd[i]
        if c == "\n" and waiting:
            for heredoc in waiting:
                text, i = _heredoc_text(cmd, i + 1, heredoc)
                texts.append((text, heredoc[2]))
            out.append("\n")
            waiting, at_word_start = [], True
            i += i < len(cmd)
        elif cmd.startswith("<<", i) and not in_arithmetic:
            here_string = cmd.startswith("<<<", i)
            if not here_string:
                waiting.append(_heredoc(cmd, i))
            out.append("<<<" if here_string else "<<")
            i, at_word_start = i + len(out[-1]), True
        elif c == "\\":
            escaped = cmd[i + 1:i + 2]
            if escaped != "\n":
                out.append(escaped.translate(QUOTED) if escaped and escaped in SPECIAL else "\\" + escaped)
                at_word_start = False
            i += 2
        elif c == "#" and at_word_start:
            end = cmd.find("\n", i)
            i = len(cmd) if end < 0 else end
        elif c == "'":
            end = cmd.find("'", i + 1)
            if end < 0:
                raise ValueError("no closing quotation")
            out.append("'" + cmd[i + 1:end].translate(QUOTED) + "'")
            i, at_word_start = end + 1, False
        elif cmd.startswith("$'", i):
            text, i = _ansi_c(cmd, i + 2)
            out.append("'" + text.translate(QUOTED).replace("'", "'\\''") + "'")
            at_word_start = False
        elif cmd.startswith('$"', i):
            i += 1  # bash reads $"..." as "..."; zsh keeps the $, which names no protected file
        elif c == '"':
            text, i = _double_quoted(cmd, i + 1)
            out.append(text)
            at_word_start = False
        else:
            run = ORDINARY.match(cmd, i)
            out.append(run.group() if run else c)
            at_word_start = not run and c in WORD_BREAK
            if cmd.startswith(("((", "))"), i):
                in_arithmetic = c == "("
            i = run.end() if run else i + 1
    if waiting:
        raise ValueError("heredoc without text")
    return "".join(out), texts
