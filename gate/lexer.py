"""Read shell quoting once, left to right, so later rules know which characters are live.

A special character that is quoted or escaped is swapped for a private-use stand-in. Whatever is
left in the text is live: the shell will act on it. plain() swaps the stand-ins back.
"""
import re

SPECIAL = "$*?[]{}();<>|&#~!\n"
QUOTED = {ord(c): chr(0xE000 + i) for i, c in enumerate(SPECIAL)}
PLAIN = {0xE000 + i: c for i, c in enumerate(SPECIAL)}
IN_DOUBLE_QUOTES = {code: mark for code, mark in QUOTED.items() if code != ord("$")}
ORDINARY = re.compile(r"[^\\'\"#$\s;|&()<>]+")
DOUBLE_QUOTE_STOP = re.compile(r'["\\]')
WORD_BREAK = frozenset(" \t\n;|&()<>")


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
        if escaped == "$":
            out.append(QUOTED[ord("$")])
        elif escaped != "\n":
            out.append("\\" + escaped)
        i += 1


def live(cmd):
    """The command without comments and line continuations, quoted specials swapped for stand-ins.

    Raises ValueError if a quote never closes, or if $'...' may hold an escaped quote.
    """
    out, i, at_word_start = [], 0, True
    while i < len(cmd):
        c = cmd[i]
        if c == "\\":
            escaped = cmd[i + 1:i + 2]
            if escaped != "\n":
                out.append(escaped.translate(QUOTED) if escaped and escaped in SPECIAL else "\\" + escaped)
                at_word_start = False
            i += 2
        elif c == "#" and at_word_start:
            end = cmd.find("\n", i)
            i = len(cmd) if end < 0 else end
        elif c == "'" or cmd.startswith("$'", i):
            opening = i + (c == "$")
            end = cmd.find("'", opening + 1)
            if end < 0 or (c == "$" and cmd[end - 1] == "\\"):
                raise ValueError("no closing quotation")
            out.append(cmd[i:opening] + "'" + cmd[opening + 1:end].translate(QUOTED) + "'")
            i, at_word_start = end + 1, False
        elif c == '"':
            text, i = _double_quoted(cmd, i + 1)
            out.append(text)
            at_word_start = False
        else:
            run = ORDINARY.match(cmd, i)
            out.append(run.group() if run else c)
            at_word_start = not run and c in WORD_BREAK
            i = run.end() if run else i + 1
    return "".join(out)
