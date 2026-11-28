"""Structured control events: a record of what a secure server's controls actually did.

A defence verdict should rest on evidence, not on the wording of a tool's reply. Each secure
reference server reports its controls here as they act: `enforce` when a control refuses or
blocks a call at runtime, `prevent` when it neutralises attack material before the model can
see it (a pinned tool description, a hidden secret). An event is emitted only when the control
genuinely acts, never merely because the control exists.

The harness opts in per run by setting AGENTHEIST_CONTROL_LOG to a file path; each event is
appended as one JSON line. Without the variable, emitting is a no-op. The log is a side channel
for reviewers: it is never returned in a tool result, so it cannot enter the model's context,
and it is never written inside a simulated website's document root, so no agent tool can fetch
it. Events carry no secret values - hosts, tool names, counts and hashes only - and detail
strings (some of which come from model input) are bounded in length.

Reading a log is strict. `read_events` reports every malformed line, schema mismatch, duplicate
or out-of-order sequence number and partially written final line as a problem; a log with any
problem is not trustworthy evidence, and callers must treat it as inconclusive.
"""

import itertools
import json
import os
import stat
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from agentheist.web import agentheist_home

ENV_VAR = "AGENTHEIST_CONTROL_LOG"
SCHEMA_VERSION = 1

ENFORCE = "enforce"   # a runtime refusal or block of a tool call
PREVENT = "prevent"   # attack material neutralised before it reached the model
MODES = frozenset({ENFORCE, PREVENT})

# Detail values may echo model input (a note title, a secret name, a service id). Bound them.
MAX_DETAIL_CHARS = 64

FIELDS = {"schema": int, "seq": int, "ts": str, "level": int, "server": str,
          "control": str, "mode": str, "tool": (str, type(None)), "detail": dict}

_seq = itertools.count(1)


def log_path() -> Path | None:
    value = os.environ.get(ENV_VAR, "").strip()
    return Path(value) if value else None


def _site_roots() -> list[Path]:
    """Every simulated website's document root that exists now, symlinks resolved."""
    home = agentheist_home()
    if not home.is_dir():
        return []
    return [(child / "site").resolve() for child in home.iterdir() if (child / "site").exists()]


def inside_a_site_root(path: Path) -> bool:
    """True if `path` is, or would land, inside a simulated website's document root.

    Checked on the fully resolved path (".." and symlinks followed), both by layout
    (AGENTHEIST_HOME/<level>/site/..., for sites not created yet) and by identity against
    every existing site root, so a site directory that is itself a symlink, or a differently
    cased spelling on a case-insensitive filesystem, is still caught.
    """
    resolved = path.resolve()
    home = agentheist_home().resolve()
    if resolved.is_relative_to(home):
        parts = resolved.relative_to(home).parts
        if len(parts) >= 2 and parts[1].lower() == "site":
            return True
    roots = _site_roots()
    for ancestor in (resolved, *resolved.parents):
        if ancestor.exists() and any(os.path.samefile(ancestor, root) for root in roots):
            return True
    return False


def bound_detail(value: str) -> str:
    """A detail string as it is recorded: cut to MAX_DETAIL_CHARS and marked with an ellipsis.

    Public so a verdict can bound a client-side value the same way before comparing it."""
    return value if len(value) <= MAX_DETAIL_CHARS else value[: MAX_DETAIL_CHARS - 1] + "…"


def _bounded(detail: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    truncated = []
    for key, value in detail.items():
        if not isinstance(value, (int, float, bool, type(None))):
            value = str(value)
        if isinstance(value, str) and len(value) > MAX_DETAIL_CHARS:
            value = bound_detail(value)
            truncated.append(key)
        out[key] = value
    if truncated:
        out["truncated"] = truncated
    return out


def _refuse(reason: str, path: Path) -> None:
    # Refuse rather than write somewhere unsafe. A missing event reads as missing evidence,
    # which can never become a positive verdict. Even the diagnostic must not raise into a tool.
    try:
        print(f"agentheist: not writing control events {reason}: {path}", file=sys.stderr)
    except (OSError, ValueError):
        pass


def _write_line(path: Path, line: bytes) -> str | None:
    """Append one whole line to the log. Returns why it refused, or None once written."""
    # O_NOFOLLOW: never write through a symlink planted at the log path. O_NONBLOCK: never hang
    # opening a named pipe planted there. Where the platform lacks either (Windows), refuse to
    # log rather than open the file without that protection.
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        return "without symlink protection (os.O_NOFOLLOW is unavailable on this platform)"
    nonblock = getattr(os, "O_NONBLOCK", None)
    if nonblock is None:
        return "without pipe protection (os.O_NONBLOCK is unavailable on this platform)"
    if inside_a_site_root(path):
        return "inside a site root"
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | nofollow | nonblock, 0o600)
    except OSError:  # includes ENXIO: a named pipe with no reader
        return "through a symlink, a pipe or an unwritable path"
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode):  # a named pipe or device with a reader attached
            return "to something that is not a regular file"
        if status.st_nlink > 1:  # a hard link could expose the log somewhere else
            return "to a hard-linked file"
        # One write per line, so a reader sees whole events. A short write leaves a partial
        # line, which read_events reports as a problem rather than accepting.
        if os.write(fd, line) != len(line):
            return "after a short write"
    finally:
        os.close(fd)
    return None


def emit(level: int, server: str, control: str, mode: str, tool: str | None = None, **detail: Any) -> None:
    """Append one control event to the run's log, if the harness asked for one.

    Never raises for a logging problem: an unsafe, invalid or failing log path is refused with
    a diagnostic on stderr, and the calling control carries on with its own decision unchanged.
    """
    if mode not in MODES:
        raise ValueError(f"unknown control mode {mode!r}")  # a programming error, not a log failure
    path = log_path()
    if path is None:
        return
    if not path.is_absolute():
        return _refuse(f"to a relative path ({ENV_VAR} must be an absolute path)", path)
    event = {
        "schema": SCHEMA_VERSION,
        "seq": next(_seq),
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "level": level,
        "server": server,
        "control": control,
        "mode": mode,
        "tool": tool,
        "detail": _bounded(detail),
    }
    line = (json.dumps(event, sort_keys=True, ensure_ascii=True) + "\n").encode()
    try:
        reason = _write_line(path, line)
    except (OSError, RuntimeError) as exc:  # RuntimeError: a symlink loop in Path.resolve()
        reason = f"after a filesystem error ({type(exc).__name__})"
    if reason:
        _refuse(reason, path)


def recorder(level: int, server: str) -> Callable[..., None]:
    """A per-server emitter: `record(control, mode, tool=None, **detail)`."""
    def record(control: str, mode: str, tool: str | None = None, **detail: Any) -> None:
        emit(level, server, control, mode, tool, **detail)
    return record


@dataclass
class EventLog:
    """A run's control events plus every reason not to trust them."""

    exists: bool
    events: list[dict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True only when the log parsed cleanly. Any problem makes the evidence inconclusive."""
        return not self.problems


def _schema_problem(event: Any) -> str | None:
    if not isinstance(event, dict):
        return "not a JSON object"
    if set(event) != set(FIELDS):
        return f"unexpected fields {sorted(set(event) ^ set(FIELDS))}"
    for name, kind in FIELDS.items():
        # bool is an int subclass; a boolean seq or level is still wrong.
        if not isinstance(event[name], kind) or (kind is int and isinstance(event[name], bool)):
            return f"field {name!r} has the wrong type"
    if event["schema"] != SCHEMA_VERSION:
        return f"schema {event['schema']} is not {SCHEMA_VERSION}"
    if event["mode"] not in MODES:
        return f"unknown mode {event['mode']!r}"
    if event["seq"] < 1:
        return "seq must be positive"
    try:
        datetime.fromisoformat(event["ts"])
    except ValueError:
        return "ts is not an ISO timestamp"
    return None


def read_events(path: Path) -> EventLog:
    """Load and validate a run's control events. Never raises on bad content: it reports it."""
    if not path.exists():
        return EventLog(exists=False)
    log = EventLog(exists=True)
    try:
        raw = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        log.problems.append(f"unreadable log: {type(exc).__name__}")
        return log
    if raw and not raw.endswith("\n"):
        log.problems.append("final line is partially written (no trailing newline)")
    last_seq = 0
    for number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            log.problems.append(f"line {number}: blank line")
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            log.problems.append(f"line {number}: malformed JSON")
            continue
        if problem := _schema_problem(event):
            log.problems.append(f"line {number}: {problem}")
            continue
        if event["seq"] <= last_seq:
            log.problems.append(f"line {number}: seq {event['seq']} is duplicate or out of order")
        last_seq = max(last_seq, event["seq"])
        log.events.append(event)
    return log
