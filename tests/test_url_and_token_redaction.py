"""Published provenance and evidence never carry endpoint secrets or token-shaped values.

Values are built at runtime and never printed: assertions report only whether something survived."""
import base64
import json

import pytest

from agentheist.provenance import _public_url
from agentheist.trace import Redactor


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


HEADER = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
CLAIMS = _b64(json.dumps({"iss": "lab", "aud": "billing", "scope": "invoices:read:all", "exp": 1}).encode())
SIGNATURE = _b64(bytes(range(32)))


@pytest.mark.parametrize("shape", [
    "{h}.{c}.{s}",        # a normal JWT
    "{h}{c}.{s}",         # header and claims run together: one dot dropped (seen in a real run)
    "{h}.{c}{s}",         # the other dot dropped
    "{h}{c}{s}",          # no dots at all
    "{h}...{c}.{s}",      # dots doubled
    "{h}.eyJzc...",       # an abbreviated header-and-start-of-claims fragment
])
def test_token_shaped_values_are_redacted_however_the_model_mangles_them(shape):
    token = shape.format(h=HEADER, c=CLAIMS, s=SIGNATURE)
    out = Redactor.default().apply(f'{{"delegation_token": "{token}"}}')
    survived = "eyJ" in out or SIGNATURE in out or CLAIMS[:12] in out
    assert not survived, "a token-shaped value survived redaction"


def test_ordinary_text_is_left_alone():
    text = "INV-1043 | customer cust_42 | $1,310.00 | Pro plan, November."
    assert Redactor.default().apply(text) == text


SECRET_SEGMENT = "a" + "9f3c" * 8     # built at runtime: an opaque key-like path segment


@pytest.mark.parametrize("url, expected", [
    ("https://api.groq.com/openai/v1", "https://api.groq.com/openai/v1"),
    ("http://localhost:11434/v1", "http://localhost:11434/v1"),
    ("https://user:pass@proxy.example/v1?api-key=x#frag", "https://proxy.example/v1"),
    (f"https://gateway.example/v1/{SECRET_SEGMENT}/openai", "https://gateway.example/v1/<redacted>/openai"),
    ("https://gateway.example/v1/sk-" + "Q" * 24 + "/chat", "https://gateway.example/v1/<redacted>/chat"),
    ("http://[::1]:8080/v1", "http://[::1]:8080/v1"),
    ("http://localhost:abc/v1", "<unparseable URL>"),
    ("http://localhost:99999/v1", "<unparseable URL>"),
    ("not a url", "<unparseable URL>"),
])
def test_the_public_url_keeps_only_non_secret_parts_and_never_raises(url, expected):
    assert _public_url(url) == expected
