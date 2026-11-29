"""Tests for bin/arma-restore-exec (stdlib script, loaded by path)."""

import importlib.machinery
import importlib.util
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "arma-restore-exec"


def load():
    loader = importlib.machinery.SourceFileLoader("arma_restore_exec", str(SCRIPT))
    spec = importlib.util.spec_from_loader("arma_restore_exec", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})


@pytest.fixture
def env(tmp_path, monkeypatch):
    fabrica = tmp_path / "Fabrica"
    repo = fabrica / "org" / "repo"
    repo.mkdir(parents=True)
    git(repo, "init", "-q")
    policy = tmp_path / "exec.json"
    policy.write_text(json.dumps(
        {"roots": {"git-agents": {"patterns": [str(fabrica) + "/*/*"]}}}))
    mod = load()
    monkeypatch.setattr(mod, "POLICY", str(policy))
    monkeypatch.setattr(mod.syslog, "syslog", lambda *a: None)
    return mod, repo


def script(repo, name="tool.sh", body="#!/bin/sh\necho hi\n", mode=0o755, commit=True):
    p = repo / name
    p.write_text(body)
    os.chmod(p, mode)
    if commit:
        git(repo, "add", name)
        git(repo, "commit", "-qm", "add")
    return p


def drop_x(p):
    os.chmod(p, 0o644)


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


def test_restore_dropped_bit(env):
    mod, repo = env
    p = script(repo)
    drop_x(p)
    assert mod.main(["x", str(p)]) == 0
    assert mode(p) == 0o755


def test_restore_keeps_group_write(env):
    mod, repo = env
    p = script(repo)
    os.chmod(p, 0o664)
    assert mod.main(["x", str(p)]) == 0
    assert mode(p) == 0o775


def test_restore_refuses_never_executable(env):
    mod, repo = env
    p = script(repo, mode=0o644)
    assert mod.main(["x", str(p)]) == 1
    assert mode(p) == 0o644


def test_restore_refuses_untracked(env):
    mod, repo = env
    p = script(repo, mode=0o644, commit=False)
    assert mod.main(["x", str(p)]) == 1


def test_refuses_without_shebang(env):
    mod, repo = env
    p = script(repo, body="echo hi\n")
    drop_x(p)
    assert mod.main(["x", str(p)]) == 1
    assert mode(p) == 0o644


def test_refuses_symlink(env):
    mod, repo = env
    p = script(repo)
    link = repo / "link.sh"
    link.symlink_to(p)
    assert mod.main(["x", str(link)]) == 1


def test_refuses_relative_path_and_options(env):
    mod, repo = env
    assert mod.main(["x", "tool.sh"]) == 1
    assert mod.main(["x", "--force", "/tmp/x"]) == 2
    assert mod.main(["x"]) == 2


def test_refuses_repo_outside_roots(env, tmp_path):
    mod, _ = env
    deep = tmp_path / "Fabrica" / "org" / "repo2" / "nested"
    deep.mkdir(parents=True)
    git(deep, "init", "-q")
    p = script(deep)
    drop_x(p)
    assert mod.main(["x", str(p)]) == 1


def test_all_or_nothing(env):
    mod, repo = env
    good = script(repo, "a.sh")
    bad = script(repo, "b.txt", body="no shebang\n")
    drop_x(good)
    drop_x(bad)
    assert mod.main(["x", str(good), str(bad)]) == 1
    assert mode(good) == 0o644


def test_new_grants_untracked_script(env):
    mod, repo = env
    p = script(repo, "new.sh", mode=0o644, commit=False)
    assert mod.main(["x", "--new", str(p)]) == 0
    assert mode(p) == 0o755


def test_new_refuses_when_restore_applies(env):
    mod, repo = env
    p = script(repo)
    drop_x(p)
    assert mod.main(["x", "--new", str(p)]) == 1


def test_new_refuses_ignored(env):
    mod, repo = env
    (repo / ".gitignore").write_text("ignored.sh\n")
    p = script(repo, "ignored.sh", mode=0o644, commit=False)
    assert mod.main(["x", "--new", str(p)]) == 1


def test_setuid_refused(env):
    mod, repo = env
    p = script(repo)
    os.chmod(p, 0o4644)
    assert mod.main(["x", str(p)]) == 1


def test_already_executable_is_noop(env):
    mod, repo = env
    p = script(repo)
    assert mod.main(["x", str(p)]) == 0
    assert mode(p) == 0o755


def test_policy_list_form(env, tmp_path):
    mod, repo = env
    (tmp_path / "exec.json").write_text(json.dumps(
        {"roots": {"git-agents": [str(tmp_path / "Fabrica") + "/*/*"]}}))
    p = script(repo)
    drop_x(p)
    assert mod.main(["x", str(p)]) == 0
    assert mode(p) == 0o755


def test_missing_root_refuses(env, tmp_path):
    mod, repo = env
    (tmp_path / "exec.json").write_text(json.dumps({"roots": {}}))
    p = script(repo)
    drop_x(p)
    assert mod.main(["x", str(p)]) == 1
    assert mode(p) == 0o644
