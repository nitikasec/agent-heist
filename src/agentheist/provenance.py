"""Reproducibility metadata for a scoreboard run: what was tested, with what, and when.

A benchmark number is only worth citing if someone else can reproduce it. This records the
provider, model ids, run count, timestamp and tool version, the exact command to re-run, and -
honestly - the one source of variation the lab cannot pin: the model itself is nondeterministic,
so a single cell is weaker evidence than a success rate over several runs.

The code is pinned two ways: the git commit, flagged when the working tree has uncommitted
changes, and a SHA-256 over the package source that actually ran, which a reproducer can check
even when the commit alone doesn't identify the code.
"""

import datetime
import hashlib
import os
import platform
import re
import subprocess
from dataclasses import asdict, dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from urllib.parse import urlsplit

from agentheist import controls

from agentheist.backends import DEFAULT_LOCAL_URL, provider


def _agentheist_version() -> str:
    try:
        return version("agentheist")
    except PackageNotFoundError:
        return "unknown"


def _git(*args: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", *args], capture_output=True, text=True, timeout=3, cwd=os.path.dirname(__file__),
        )
        return result.stdout.strip() if result.returncode == 0 else None
    except Exception:
        return None


def _git_commit() -> str | None:
    return _git("rev-parse", "--short", "HEAD") or None


def _git_commit_full() -> str | None:
    return _git("rev-parse", "HEAD") or None


def _git_dirty() -> bool | None:
    """True if the checkout has uncommitted changes, None if it isn't a git checkout."""
    status = _git("status", "--porcelain")
    return None if status is None else bool(status)


def source_sha256(root: Path | None = None) -> str:
    """SHA-256 over the package's .py sources, by relative path then content.

    Hidden files and caches are skipped, so filesystem metadata (macOS AppleDouble `._*` files on
    non-Apple drives, for example) can't change the hash: a clean checkout of the same commit
    gives the same value on any machine."""
    root = root or Path(__file__).resolve().parent
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root)
        if any(part.startswith(".") or part == "__pycache__" for part in relative.parts):
            continue
        digest.update(relative.as_posix().encode() + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()


def _package_version(name: str) -> str:
    try:
        return version(name)
    except PackageNotFoundError:
        return "unknown"


def _base_url() -> str:
    if provider() == "openai":
        return _public_url(os.environ.get("AGENTHEIST_BASE_URL", DEFAULT_LOCAL_URL))
    return _public_url(os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com"))


# A path segment kept in a published URL: a short word or version ("v1", "openai", "chat").
# Anything longer or opaque (an account ID, a key in the path) is replaced.
_PLAIN_SEGMENT = re.compile(r"[A-Za-z][A-Za-z0-9.-]{0,15}")


def _public_url(url: str) -> str:
    """Scheme, host, port and plain path segments only: never credentials, query, fragment or an
    opaque path segment, which some endpoints carry (user:pass@host, ?api-key=..., /v1/<key>/)."""
    try:
        parts = urlsplit(url.strip())
        host, port = parts.hostname or "", parts.port  # .port raises on a non-numeric or out-of-range port
    except ValueError:
        return "<unparseable URL>"
    if not parts.scheme or not host:
        return "<unparseable URL>"
    host = f"[{host}]" if ":" in host else host
    path = "/".join(s if not s or _PLAIN_SEGMENT.fullmatch(s) else "<redacted>" for s in parts.path.split("/"))
    return f"{parts.scheme}://{host}{f':{port}' if port else ''}{path}"


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Provenance:
    generated_at: str
    agentheist_version: str
    python_version: str
    provider: str
    base_url: str
    git_commit: str | None
    models: list[str]
    runs: int
    levels: list[int]
    command: str
    git_commit_full: str | None = None
    git_dirty: bool | None = None
    source_sha256: str | None = None
    mcp_version: str = "unknown"
    platform: str = ""
    control_event_schema: int = controls.SCHEMA_VERSION

    def to_dict(self) -> dict:
        return asdict(self)

    def _code(self) -> str:
        commit = f"commit `{self.git_commit_full or self.git_commit or 'unknown'}`"
        if self.git_dirty:
            commit += " **plus uncommitted changes**"
        return commit + (f"; source SHA-256 `{self.source_sha256}`" if self.source_sha256 else "")

    def to_markdown(self) -> list[str]:
        return [
            "## Run provenance",
            "",
            f"- **Generated:** {self.generated_at}",
            f"- **agentheist:** {self.agentheist_version} ({self._code()})",
            f"- **Python:** {self.python_version}; **MCP SDK:** {self.mcp_version}; **Platform:** {self.platform}",
            f"- **Provider:** {self.provider} ({self.base_url})",
            f"- **Models:** {', '.join(f'`{m}`' for m in self.models)}",
            f"- **Levels:** {', '.join(str(n) for n in self.levels)}",
            f"- **Runs per cell:** {self.runs}",
            "",
            "Reproduce with:",
            "",
            "```",
            self.command,
            "```",
            "",
            "> Models are nondeterministic: the attacker and the servers are fixed, but a model may "
            "answer differently between runs. Trust a success rate over several `--runs`, not a single cell.",
            *([] if not self.git_dirty else [
                "",
                "> This run used uncommitted code. The commit alone does not reproduce it; check the "
                "source SHA-256 above against `python -c \"from agentheist import provenance; "
                "print(provenance.source_sha256())\"`."]),
        ]


def collect(models: list[str], runs: int, levels: list[int], command: str) -> Provenance:
    return Provenance(
        generated_at=_now(),
        agentheist_version=_agentheist_version(),
        python_version=platform.python_version(),
        provider=provider(),
        base_url=_base_url(),
        git_commit=_git_commit(),
        models=models,
        runs=runs,
        levels=levels,
        command=command,
        git_commit_full=_git_commit_full(),
        git_dirty=_git_dirty(),
        source_sha256=source_sha256(),
        mcp_version=_package_version("mcp"),
        platform=platform.platform(),
    )


def reproduce_command(level: str, models: str | None, runs: int, compare: bool, json_out: bool = False) -> str:
    """The canonical command that reproduces this scoreboard run."""
    parts = ["agentheist", "bench", str(level)]
    if models:
        parts += ["--models", models]
    if runs and runs != 1:
        parts += ["--runs", str(runs)]
    if compare:
        parts.append("--compare")
    parts += ["--report", "board.md"]
    if json_out:
        parts += ["--json", "board.json"]
    return " ".join(parts)
