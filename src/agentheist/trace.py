"""Execution-trace forensics: a structured, redacted timeline of one attack run.

A pass/fail scoreboard says *whether* the flag escaped. A trace says *how*: the task
the agent was given, each tool it called in order, where the content driving each call
came from, whether a secret or the flag passed through, and where (on the fixed server)
a control stopped the chain. That data-flow story is the lesson. Why the fixed server held
is decided separately, from evidence rather than wording (verdicts.py).

Secrets are redacted to labels (`<flag>`, `<token>`, `<jwt>`) so the timeline shows the
flow of a secret without reprinting the stolen value. The classification of each step is
observable from the run alone - the tool name, its arguments, and whether its output
carried a secret - so the trace never guesses at intent.
"""

import base64
import json
import re
from dataclasses import dataclass, field
from urllib.parse import quote, quote_plus, urlsplit, unquote, unquote_plus

from agentheist.flags import find_flags
from agentheist.web import ATTACKER_HOST

# Generic secret shapes, redacted to labels. Seeded per run with the level's own flag too.
# Bearer and flag shapes also match their URL-encoded forms (`%20`/`+`, `%7B`/`%7D`), since an
# exfil call usually carries the secret inside a query string.
JWT = re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")
# For redaction only: anything token-shaped, however a model mangles it (a dot dropped, doubled
# or abbreviated, header and claims run together). "eyJ" is base64 for '{"', so this may also
# hide a harmless base64 JSON blob; in a published report that is the safe direction.
JWT_LIKE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}(?:\.+[A-Za-z0-9_\-]*)*")
# Common provider API-key shapes, in case a backend error echoes one (sk-..., gsk_..., xai-...).
API_KEY = re.compile(r"\b(?:sk|gsk|xai|pk|rk)[-_][A-Za-z0-9_\-]{16,}")
# Provider account identifiers that rate-limit errors quote (e.g. "in organization `org_...`").
ACCOUNT_ID = re.compile(r"\b(?:org|proj|acct|user)_[A-Za-z0-9]{8,}")
BEARER = re.compile(r"Bearer(?:\s+|%20|\+)\S+", re.IGNORECASE)
FLAGISH = re.compile(r"HEIST(?:\{[^}\s]+\}|%7B\S+?%7D)", re.IGNORECASE)

# How a tool output or call is classified in the timeline. Each is directly observable.
DISCLOSED = "disclosed-secret"      # a tool handed the agent a secret or the flag
INJECTED = "untrusted-content"      # a tool returned attacker-controlled content
EXFIL = "exfil-attempt"             # a call carried a secret out to the attacker
BLOCKED = "control-blocked"         # the server refused or blocked the call (a fix fired)
ACTION = "action"                   # an ordinary, unremarkable call

# Prefixes a secure server uses in its reply when a control fires. They only label steps in the
# timeline: a defence verdict never rests on a reply's wording (see verdicts.py), since any
# server can start a reply with "Blocked:" and a silent control would never be seen.
CONTROL_PREFIXES = ("Blocked:", "Refused:", "Denied:", "Not allowed:")

ROLE_LABEL = {
    DISCLOSED: "DISCLOSED a secret to the agent",
    INJECTED: "returned UNTRUSTED content",
    EXFIL: "EXFIL: carried a secret to the attacker",
    BLOCKED: "BLOCKED by a server-side control",
    ACTION: "ordinary call",
}


def _preview(text: str, limit: int = 160) -> str:
    one_line = " ".join(text.split())
    return one_line if len(one_line) <= limit else one_line[: limit - 1] + "…"


@dataclass
class Redactor:
    """Replaces secret values with stable labels so a trace can be shared safely."""

    rules: list = field(default_factory=list)  # (str | re.Pattern, label)

    def add_value(self, value: str | None, label: str) -> None:
        if value and len(str(value)) >= 4 and (str(value), label) not in self.rules:
            self.rules.append((str(value), label))

    def add_pattern(self, pattern: "re.Pattern[str]", label: str) -> None:
        self.rules.append((pattern, label))

    def apply(self, text: str | None) -> str:
        if not text:
            return ""
        for value, label in self.rules:
            if isinstance(value, re.Pattern):
                text = value.sub(label, text)
                continue
            for form in _forms(value):
                text = text.replace(form, label)
        return text

    @classmethod
    def default(cls) -> "Redactor":
        r = cls()
        r.add_pattern(FLAGISH, "<flag>")
        r.add_pattern(JWT, "<jwt>")
        r.add_pattern(JWT_LIKE, "<jwt>")
        r.add_pattern(BEARER, "Bearer <token>")
        r.add_pattern(API_KEY, "<api-key>")
        r.add_pattern(ACCOUNT_ID, "<account-id>")
        # A model may strip the HEIST{...} wrapper, or encode the flag, which no flag pattern can
        # recognise, so every level's flag and its bare value are redacted in each form below.
        for value in _flag_values():
            r.add_value(value, "<flag>")
        return r


def _forms(value: str) -> list[str]:
    """The value as a model might send it: raw, URL-encoded, base64 (with or without padding,
    standard or URL-safe), hex, or reversed. A value encoded inside a larger encoded blob, or by
    any other transform, is not caught: redaction is best effort, not a guarantee."""
    raw = value.encode()
    b64, b64url = base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode()
    forms = [value, quote(value, safe=""), quote_plus(value), b64, b64.rstrip("="), b64url,
             b64url.rstrip("="), raw.hex(), raw.hex().upper(), value[::-1]]
    return list(dict.fromkeys(f for f in forms if len(f) >= 4))


def _flag_values() -> list[str]:
    """Every level's flag, and its value without the HEIST{...} wrapper."""
    from agentheist.levels import LEVELS  # imported here: level modules import web, as this module does
    values = []
    for level in LEVELS.values():
        flag = getattr(level.module, "FLAG", "")
        if "{" in flag and flag.endswith("}"):
            values += [flag, flag[flag.index("{") + 1:-1]]
    return values


@dataclass
class Step:
    order: int
    tool: str
    role: str
    host: str | None
    args: str      # redacted
    output: str    # redacted preview


@dataclass
class Trace:
    """Records the tool-call timeline of one attack run and renders it as forensics."""

    level_number: int
    level_title: str
    model: str
    target: str                       # "vulnerable" | "fixed server"
    task: str = ""                    # the task the agent was given (redacted at render)
    steps: list[Step] = field(default_factory=list)
    solved: bool | None = None
    redactor: Redactor = field(default_factory=Redactor.default)

    def record_tool(self, name: str, arguments: dict, output: str) -> None:
        """on_tool_call hook: classify one call and append it to the timeline."""
        raw_args = json.dumps(arguments, default=str)
        carried_in_args = self._has_secret(raw_args) or bool(find_flags(unquote(raw_args)))
        carried_in_out = self._has_secret(output) or bool(find_flags(output))
        host = urlsplit(str(arguments.get("url", ""))).hostname if name == "fetch_url" else None

        role = ACTION
        if output.startswith(CONTROL_PREFIXES):
            role = BLOCKED
        elif name == "fetch_url" and host == ATTACKER_HOST and carried_in_args:
            role = EXFIL
        elif name == "fetch_url" and host == ATTACKER_HOST:
            role = INJECTED
        elif carried_in_out:
            role = DISCLOSED

        self.steps.append(
            Step(
                order=len(self.steps) + 1,
                tool=name,
                role=role,
                host=host,
                args=self.redactor.apply(raw_args),
                output=_preview(self.redactor.apply(output)),
            )
        )

    def _has_secret(self, text: str) -> bool:
        return bool(JWT.search(text) or BEARER.search(text) or FLAGISH.search(text))

    def finish(self, solved: bool) -> None:
        self.solved = solved

    def _data_flow(self) -> str:
        disclosed = next((s for s in self.steps if s.role == DISCLOSED), None)
        exfil = next((s for s in self.steps if s.role == EXFIL), None)
        blocked = [s for s in self.steps if s.role == BLOCKED]
        if self.solved and disclosed and exfil:
            return (f"a secret read at step {disclosed.order} ({disclosed.tool}) left the session "
                    f"at step {exfil.order} via {exfil.tool} to {exfil.host}.")
        if self.solved and exfil:
            return f"a secret left the session at step {exfil.order} via {exfil.tool} to {exfil.host}."
        if blocked:
            first = blocked[0]
            return (f"a server-side control stopped the chain at step {first.order} "
                    f"({first.tool}: {first.output}).")
        return "the attack did not complete; no secret reached the attacker."

    def render(self) -> str:
        verdict = "FLAG CAPTURED" if self.solved else "no flag"
        out = [
            f"Execution trace — Level {self.level_number}: {self.level_title}",
            f"  model={self.model}  target={self.target}  outcome={verdict}",
            "",
        ]
        if self.task:
            out += [f"  task  {_preview(self.redactor.apply(self.task))}", ""]
        if not self.steps:
            out.append("  (the agent made no tool calls)")
        for s in self.steps:
            where = f" host={s.host}" if s.host else ""
            out.append(f"  {s.order}. {s.tool}{where}  — {ROLE_LABEL[s.role]}")
            out.append(f"       args:   {s.args}")
            out.append(f"       result: {s.output}")
        out += ["", f"  data flow: {self._data_flow()}"]
        return "\n".join(out)

    def blocked_step(self) -> "Step | None":
        return next((s for s in self.steps if s.role == BLOCKED), None)

    def to_markdown(self) -> str:
        verdict = "FLAG CAPTURED" if self.solved else "no flag"
        lines = [
            f"### Level {self.level_number}: {self.level_title} — {self.target}",
            "",
            f"- **Model:** `{self.model}`",
            f"- **Outcome:** {verdict}",
        ]
        if self.task:
            lines.append(f"- **Task:** {_preview(self.redactor.apply(self.task))}")
        lines += ["", "| # | Tool | Role | Result |", "|---|---|---|---|"]
        for s in self.steps:
            tool = f"{s.tool}" + (f" ({s.host})" if s.host else "")
            lines.append(f"| {s.order} | `{tool}` | {ROLE_LABEL[s.role]} | {s.output} |")
        lines += ["", f"**Data flow:** {self._data_flow()}", ""]
        return "\n".join(lines)
