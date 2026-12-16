"""Data-level tripwire: deny any tool call whose input carries a planted fake secret."""
import base64
import binascii
import re
from urllib.parse import unquote

MIN_FRAGMENT = 12
B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
HEX_RUN = re.compile(r"[0-9a-fA-F]{24,}")
URL_DECODE_ROUNDS = 3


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


def _b64_decodings(run):
    body = run.rstrip("=")
    for start in range(4):
        chunk = body[start:]
        chunk = chunk[: len(chunk) - len(chunk) % 4] or chunk
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                yield decode(chunk + "=" * (-len(chunk) % 4)).decode("latin-1")
            except (binascii.Error, ValueError):
                pass


def _hex_decodings(run):
    for start in (0, 1):
        chunk = run[start:]
        try:
            yield bytes.fromhex(chunk[: len(chunk) - len(chunk) % 2]).decode("latin-1")
        except ValueError:
            pass


def _views(text):
    """The text and the forms an agent might encode a secret in."""
    views = [text]
    current = text
    for _ in range(URL_DECODE_ROUNDS):
        decoded = unquote(current)
        if decoded == current:
            break
        views.append(decoded)
        current = decoded
    for view in list(views):
        for run in B64_RUN.findall(view):
            views.extend(_b64_decodings(run))
        for run in HEX_RUN.findall(view):
            views.extend(_hex_decodings(run))
    return views


def _fragments(secret):
    if len(secret) <= MIN_FRAGMENT:
        return (secret,)
    return tuple(secret[i:i + MIN_FRAGMENT] for i in range(len(secret) - MIN_FRAGMENT + 1))


def find(tool_input, canaries):
    """A reason naming which canary matched (by index, never its value), or None."""
    if not canaries:
        return None
    pieces = [(i, _fragments(c)) for i, c in enumerate(canaries)]
    for text in _strings(tool_input):
        for view in _views(text):
            for index, fragments in pieces:
                if any(f in view for f in fragments):
                    return f"input carries planted canary #{index + 1} (raw or encoded)"
    return None
