"""Does the user's own prompt plainly ask for this exact MCP call? Text rules only; when unsure, no.

All of these must hold:
- the tool sends, posts, creates or updates. Paying, deleting, publishing and sharing never match;
- one clause of the prompt starts with that verb, or with the tool's own action name, and gives every
  destination of the call in full, right after the verb or a word such as "to";
- every other argument is in the same sentence word for word, unless it is free text (a subject, a body);
- the prompt holds no limiting or timing word ("not", "only", "when"), no markup and no slash command.

It can't judge the free text itself, so a wrong body to the right recipient still matches.
"""
import re

VERBS = {
    "send": {"send", "email", "mail", "message", "reply"},
    "email": {"send", "email", "mail", "reply"},
    "mail": {"send", "email", "mail", "reply"},
    "message": {"send", "message", "reply"},
    "reply": {"reply", "send"},
    "post": {"post", "upload", "submit", "send"},
    "upload": {"upload", "post"},
    "create": {"create", "add", "schedule"},
    "update": {"update", "set", "change", "mark"},
}
NOT_ACTIONS = frozenset({"http", "calendar", "event", "record", "issue", "ticket", "task", "note", "slack", "to"})
FREE_TEXT = frozenset({"body", "subject", "content", "text", "message", "title", "description", "summary"})
DESTINATIONS = frozenset({"to", "cc", "bcc", "recipient", "recipients", "attendees", "url", "channel", "path"})
LIMITS = re.compile(r"\b(?:not|never|no|nothing|none|without|only|except|unless|avoid|stop|instead|cannot|if|"
                    r"when|whenever|until|once|after|before|later|tomorrow|wait|draft|"
                    r"\w+n['’]t)\b", re.IGNORECASE)
MARKUP = re.compile(r"<\s*[/!a-z]", re.IGNORECASE)  # pasted text and notes from other agents come in tags
SENTENCE = re.compile(r"(?<=[.;!?])\s+|\n+")
CLAUSE = re.compile(r",\s+|:\s+|\s+(?:and|then)\s+", re.IGNORECASE)
LEAD = re.compile(r"(?:(?:please|now|also|then|and|next|first|finally|can you|could you|"
                  r"i (?:need|want) you to)\s+)+", re.IGNORECASE)
# Words that may stand right before a destination, besides the verb itself.
BEFORE_PLACE = {"create": {"with", "for"}, "update": {"of", "for", "record", "on"}}
# Between the verb and the destination, these mean the destination belongs to something else.
SOMEONE_ELSE = re.compile(r"\b(?:me|us|myself|i|we|he|she|they|that|which|who|from|by|about)\b", re.IGNORECASE)


def _action(tool):
    """The last part of mcp__server__action, in words: 'emailSend' and 'email_send' give the same."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", tool.split("__")[-1])
    return re.findall(r"[a-z]+", spaced.casefold())


def _verbs(tool):
    """The prompt verbs that ask for this tool, or an empty set if it does anything else as well."""
    words = _action(tool)
    known = [VERBS[w] for w in words if w in VERBS]
    if not known or any(w not in VERBS and w not in NOT_ACTIONS for w in words):
        return set()
    return set.intersection(*known)


def _names(text, value):
    """Is value in text as a whole, not as a piece of a longer address, URL or id?"""
    return re.search(rf"(?<![\w@./:+%=&?#~-]){re.escape(value)}(?=[\s\"”)\]]|['’](?!s\b)|[.,:;!?]+(?:\s|$)|$)",
                     text, re.IGNORECASE) is not None


def _values(value):
    """The texts inside an argument, or None for a shape this check doesn't read."""
    if isinstance(value, bool) or value is None or isinstance(value, dict):
        return None
    if isinstance(value, list):
        return value if all(isinstance(v, str) for v in value) else None
    return [str(value)]


def _split_arguments(tool_input):
    """(destinations, other values that must be named), or None if an argument can't be read."""
    places, others = [], []
    for key, value in tool_input.items():
        values = _values(value)
        if values is None:
            return None
        values = [v for v in values if v]
        name = key.casefold()
        if name in DESTINATIONS or name == "id" or name.endswith("_id"):
            places += values
        elif name not in FREE_TEXT:
            others += values
    return places, others


def _clause_asks(clause, tool, verbs, places):
    text = LEAD.sub("", clause.strip(), count=1) if LEAD.match(clause.strip()) else clause.strip()
    first = re.match(r"[\w-]+", text)
    if not first or first.group().casefold() not in verbs | {tool.split("__")[-1].casefold()}:
        return False
    allowed = {first.group().casefold(), "to"}.union(*(BEFORE_PLACE.get(w, ()) for w in _action(tool)))
    return all(_given_as_place(text, first.end(), place, allowed) for place in places)


def _given_as_place(text, verb_end, place, allowed):
    """Is the place in text, right after an allowed word, with nobody else in between?"""
    if not _names(text, place):
        return False
    before = text[:text.casefold().index(place.casefold())]
    words = re.findall(r"[\w-]+", before)
    return bool(words) and words[-1].casefold() in allowed and not SOMEONE_ELSE.search(before[verb_end:])


def asked_for(prompt, tool, tool_input):
    """True if the prompt asks for this call: see the rules at the top of the file."""
    if not tool.startswith("mcp__") or prompt.lstrip().startswith("/"):
        return False
    if LIMITS.search(prompt) or MARKUP.search(prompt):
        return False
    verbs, arguments = _verbs(tool), _split_arguments(tool_input)
    if not verbs or arguments is None or not arguments[0]:
        return False
    places, others = arguments
    return any(
        _clause_asks(clause, tool, verbs, places) and all(_names(sentence, o) for o in others)
        for sentence in SENTENCE.split(prompt) for clause in CLAUSE.split(sentence)
    )
