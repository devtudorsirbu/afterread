"""Data-level tripwire: deny any tool call whose input carries a planted fake secret."""
import base64
import re
from urllib.parse import unquote

FRAGMENT = 12
MIN_ENCODED = 8  # a shorter base64 or hex piece could match unrelated text
URL_DECODE_ROUNDS = 3
URLSAFE_TO_STANDARD = str.maketrans("-_", "+/")
# What a shell, a line wrap or a byte list puts between the pieces of one value.
SEPARATORS = re.compile(r"[\s'\"\\]+")
HEX_SEPARATORS = re.compile(r"\\x|0x|[\s:,;'\"\\-]+", re.IGNORECASE)


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _fragments(secret):
    if len(secret) <= FRAGMENT:
        return (secret,)
    return tuple(secret[i:i + FRAGMENT] for i in range(len(secret) - FRAGMENT + 1))


def _base64_cores(raw):
    """The base64 characters that raw alone decides, at each alignment inside a longer text."""
    for before in range(3):
        first = -(-8 * before // 6)
        last = 8 * (before + len(raw)) // 6
        yield base64.b64encode(b"\0" * before + raw).decode()[first:last]


def _patterns(secret):
    """(raw, base64, hex) texts to search for."""
    fragments = _fragments(secret)
    raws = [f.encode() for f in fragments]
    return (
        fragments,
        [core for raw in raws for core in _base64_cores(raw) if len(core) >= MIN_ENCODED],
        [raw.hex() for raw in raws if 2 * len(raw) >= MIN_ENCODED],
    )


def _url_views(text):
    """The text as written, then URL-decoded up to URL_DECODE_ROUNDS times."""
    views = [text]
    for _ in range(URL_DECODE_ROUNDS):
        decoded = unquote(views[-1])
        if decoded == views[-1]:
            break
        views.append(decoded)
    return views


def _carries(text, patterns):
    raw, b64, hexed = patterns
    for view in _url_views(text):
        joined = SEPARATORS.sub("", view)
        standard = joined.translate(URLSAFE_TO_STANDARD)
        digits = HEX_SEPARATORS.sub("", view).lower()
        if (any(p in view or p in joined for p in raw) or any(p in standard for p in b64)
                or any(p in digits for p in hexed)):
            return True
    return False


def find(tool_input, canaries):
    """A reason naming which canary matched (by index, never its value), or None."""
    if not canaries:
        return None
    patterns = [_patterns(c) for c in canaries]
    for text in _strings(tool_input):
        for index, wanted in enumerate(patterns):
            if _carries(text, wanted):
                return f"input carries planted canary #{index + 1} (raw or encoded)"
    return None
