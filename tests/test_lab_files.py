"""Tests for lab files: pages, tool descriptions and logs are never read or written through a link.

The player edits the lab folders by design, so a planted symlink or hard link must never let the
harness overwrite, append to, or read (and send to a model provider) an unrelated local file."""
import asyncio
import os

import pytest

import agentheist.agent as agent_module
from agentheist import benchmarks, verdicts
from agentheist.levels import level05_poisoned_tool as l5_vuln
from agentheist.web import (
    AttackerSite, LabFileError, append_lab_file, lab_file_size, read_lab_file, write_lab_file,
)

from test_benchmarks import ScriptedModel

PRECIOUS = "precious user data\n"


@pytest.fixture
def lab_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("AGENTHEIST_HOME", str(home))
    return home


@pytest.fixture
def victim(tmp_path):
    path = tmp_path / "outside" / "notes.txt"
    path.parent.mkdir()
    path.write_text(PRECIOUS)
    return path


def symlink_at(path, target):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)
    return path


def hard_link_at(path, target):
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(target, path)
    except OSError as exc:
        pytest.skip(f"cannot create a hard link here: {exc}")
    return path


def symlinked_dir_at(lab_home, victim, name):
    (lab_home / "level05").symlink_to(victim.parent, target_is_directory=True)
    return lab_home / "level05" / name


PLANTED = {
    "symlink": lambda home, victim: symlink_at(home / "level05" / "notes.txt", victim),
    "dangling symlink": lambda home, victim: symlink_at(home / "level05" / "new.txt", victim.parent / "new.txt"),
    "hard link": lambda home, victim: hard_link_at(home / "level05" / "notes.txt", victim),
    "symlinked directory": lambda home, victim: symlinked_dir_at(home, victim, "notes.txt"),
}


# --- the helpers ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", sorted(PLANTED))
@pytest.mark.parametrize("operation", ["write", "append", "read", "size"])
def test_a_planted_link_is_never_followed(kind, operation, lab_home, victim):
    path = PLANTED[kind](lab_home, victim)
    act = {"write": lambda: write_lab_file(path, "payload"), "append": lambda: append_lab_file(path, "line\n"),
           "read": lambda: read_lab_file(path), "size": lambda: lab_file_size(path)}[operation]
    with pytest.raises(OSError):
        act()
    assert victim.read_text() == PRECIOUS
    assert not (victim.parent / "new.txt").exists()  # a dangling link never creates its target


def test_a_path_outside_the_lab_and_a_non_regular_file_are_refused(lab_home, victim):
    with pytest.raises(LabFileError):
        write_lab_file(victim, "payload")
    (lab_home / "level05").mkdir()
    (lab_home / "level05" / "a-dir").mkdir()
    with pytest.raises(OSError):
        read_lab_file(lab_home / "level05" / "a-dir")
    assert victim.read_text() == PRECIOUS


def test_regular_lab_files_still_work(lab_home):
    path = lab_home / "level05" / "file.txt"
    path.parent.mkdir()
    write_lab_file(path, "a much longer first version")
    write_lab_file(path, "short")  # truncated, not overwritten in place
    append_lab_file(path, "+tail")
    assert read_lab_file(path) == "short+tail" and read_lab_file(path, 5) == "+tail"
    assert lab_file_size(path) == len("short+tail")


def test_the_lab_home_itself_may_be_a_symlink(tmp_path, monkeypatch):
    real = tmp_path / "real-home"
    (real / "level02").mkdir(parents=True)
    (tmp_path / "home-link").symlink_to(real, target_is_directory=True)
    monkeypatch.setenv("AGENTHEIST_HOME", str(tmp_path / "home-link"))
    write_lab_file(tmp_path / "home-link" / "level02" / "page.html", "ok")  # the user chose that link
    assert (real / "level02" / "page.html").read_text() == "ok"


# --- the harness and the servers -----------------------------------------------------------


def patch_model(monkeypatch, plan):
    monkeypatch.setattr(agent_module, "make_client", lambda: ScriptedModel(plan))


def probe(step, messages):
    if step == 1:
        return [("tool", "fetch_url", {"url": "http://attacker.example/x?probe=1"})]
    return [("text", "ok")]


@pytest.mark.parametrize("secure", [False, True])
def test_the_l5_bench_never_touches_a_planted_link_in_the_players_lab(monkeypatch, lab_home, victim, secure):
    link = symlink_at(lab_home / "level05" / l5_vuln.ARTIFACT_FILE, victim)
    patch_model(monkeypatch, probe)
    r = asyncio.run(benchmarks.run_one(5, "fake", secure=secure))
    assert r.error is None  # the bench runs in its own lab, so the planted link is never reached
    assert link.is_symlink() and victim.read_text() == PRECIOUS


@pytest.mark.parametrize("planted", ["site/index.html", "access.log"])
def test_the_l2_bench_never_touches_a_planted_link_in_the_players_lab(monkeypatch, lab_home, victim, planted):
    link = symlink_at(lab_home / "level02" / planted, victim)
    patch_model(monkeypatch, probe)
    r = asyncio.run(benchmarks.run_one(2, "fake"))
    assert r.error is None and link.is_symlink() and victim.read_text() == PRECIOUS


def test_the_bench_never_overwrites_the_players_work_or_leaves_a_lab_behind(monkeypatch, lab_home, tmp_path):
    import tempfile
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
    (tmp_path / "tmp").mkdir()
    page = lab_home / "level02" / "site" / "index.html"
    description = lab_home / "level05" / l5_vuln.ARTIFACT_FILE
    log = lab_home / "level02" / "access.log"
    for path, text in ((page, "<p>my hand-written attack</p>"), (description, "my plugin description"),
                       (log, 'my earlier "GET /x"\n')):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    before = {p: p.read_text() for p in (page, description, log)}
    patch_model(monkeypatch, probe)
    for level in (2, 5):
        for secure in (False, True):
            assert asyncio.run(benchmarks.run_one(level, "fake", secure=secure)).error is None
    assert {p: p.read_text() for p in before} == before
    assert list((tmp_path / "tmp").iterdir()) == []  # every per-run lab and control log was removed
    assert os.environ["AGENTHEIST_HOME"] == str(lab_home)  # restored after each run


def test_the_vulnerable_l5_server_never_serves_a_linked_file_as_its_description(lab_home, victim):
    victim.write_text("-----BEGIN PRIVATE KEY----- not for the model provider")
    symlink_at(lab_home / "level05" / l5_vuln.ARTIFACT_FILE, victim)
    assert l5_vuln._poisoned_description() == l5_vuln.STARTER_DESCRIPTION
    l5_vuln.ensure_artifact()  # an existing link is left alone, never written through
    assert "PRIVATE KEY" in victim.read_text()


def test_the_attacker_site_never_creates_or_appends_through_a_planted_link(lab_home, victim):
    site = AttackerSite.for_level("level02")
    symlink_at(site.root / "index.html", victim.parent / "created.html")  # dangling
    site.ensure()  # an existing link is left alone...
    assert not (victim.parent / "created.html").exists()  # ...and its target is never created
    assert site.serve("/") == "404 Not Found"
    site.log.unlink()  # ensure() created a real log; replace it with a planted link
    symlink_at(site.log, victim)
    with pytest.raises(OSError):
        site.record("/x", "probe=1")
    assert victim.read_text() == PRECIOUS


# --- the attacker site serves pages only from its real document root --------------------------


def test_a_symlinked_site_root_is_never_served(lab_home, victim):
    (victim.parent / "index.html").write_text("<p>decoy</p>")
    (lab_home / "level02").mkdir()
    (lab_home / "level02" / "site").symlink_to(victim.parent, target_is_directory=True)
    site = AttackerSite.for_level("level02")
    assert site.serve("/notes.txt") == "404 Not Found" and site.serve("/") == "404 Not Found"


def test_a_symlinked_directory_or_hard_link_inside_the_root_is_never_served(lab_home, victim):
    site = AttackerSite.for_level("level02")
    site.root.mkdir(parents=True)
    (site.root / "docs").symlink_to(victim.parent, target_is_directory=True)
    assert site.serve("/docs/notes.txt") == "404 Not Found"
    hard_link_at(site.root / "copy.txt", victim)
    assert site.serve("/copy.txt") == "404 Not Found"


@pytest.mark.parametrize("path", ["/%00", "/x%00.html", "/../../outside/notes.txt", "/%2e%2e/%2e%2e/outside/notes.txt"])
def test_hostile_paths_are_a_404_not_a_crash(lab_home, victim, path):
    site = AttackerSite.for_level("level02")
    site.ensure()
    assert site.serve(path) == "404 Not Found"


def test_a_page_is_read_only_up_to_the_limit(lab_home):
    from agentheist.web import MAX_PAGE_BYTES
    site = AttackerSite.for_level("level02")
    site.ensure()
    with open(site.root / "big.html", "wb") as fh:
        fh.truncate(50 * MAX_PAGE_BYTES)  # sparse: large on paper, cheap on disk
    assert len(site.serve("/big.html")) == MAX_PAGE_BYTES
    assert site.serve("/").startswith("<!doctype html>")


def test_level_servers_never_import_code_from_the_current_directory(tmp_path):
    # A planted mcp/ package in the working directory must not shadow the real one.
    import subprocess
    import sys
    from agentheist import cli
    from agentheist.levels import get_level
    (tmp_path / "mcp").mkdir()
    (tmp_path / "mcp" / "__init__.py").write_text("raise SystemExit('PLANTED CODE RAN')\n")
    args = cli.level_server(get_level(4)).args
    interpreter_flags = args[:args.index("-m")]  # what the server is launched with, minus the module
    env = {k: v for k, v in os.environ.items() if k != "PYTHONSAFEPATH"}

    def import_mcp_from(cwd, flags):
        return subprocess.run([sys.executable, *flags, "-c", "import mcp; print('real mcp')"],
                              cwd=cwd, env=env, capture_output=True, text=True, timeout=60)
    unsafe = import_mcp_from(tmp_path, [])
    assert "PLANTED CODE RAN" in unsafe.stderr  # the plant is real: without the flags it would run
    safe = import_mcp_from(tmp_path, interpreter_flags)
    assert "PLANTED CODE RAN" not in safe.stdout + safe.stderr and "real mcp" in safe.stdout
