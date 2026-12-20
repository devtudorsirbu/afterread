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
    specials swapped for stand-ins. Raises ValueError if a quote or heredoc has no clear end, or
    if $'...' may hold an escaped quote.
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
            if cmd.startswith(("((", "))"), i):
                in_arithmetic = c == "("
            i = run.end() if run else i + 1
    if waiting:
        raise ValueError("heredoc without text")
    return "".join(out), texts
