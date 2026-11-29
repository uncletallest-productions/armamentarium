"""Tests for bin/arma-restore-exec (stdlib script, loaded by path). Stdlib unittest only,
like the rest of the suite: python -m unittest discover -s tests"""

import importlib.machinery
import importlib.util
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


class TestRestoreExec(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(os.path.realpath(self.tmp.name))
        self.fabrica = self.t / "Fabrica"
        self.repo = self.fabrica / "org" / "repo"
        self.repo.mkdir(parents=True)
        git(self.repo, "init", "-q")
        self.policy = self.t / "exec.json"
        self.write_policy({"roots": {"git-agents": {"patterns": [str(self.fabrica) + "/*/*"]}}})
        self.mod = load()
        self.patches = [mock.patch.object(self.mod, "POLICY", str(self.policy)),
                        mock.patch.object(self.mod.syslog, "syslog", lambda *a: None)]
        for p in self.patches:
            p.start()
        self._out = mock.patch("sys.stdout", new_callable=lambda: open(os.devnull, "w"))
        self._err = mock.patch("sys.stderr", new_callable=lambda: open(os.devnull, "w"))
        self._out.start()
        self._err.start()

    def tearDown(self):
        self._out.stop()
        self._err.stop()
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def write_policy(self, data):
        self.policy.write_text(json.dumps(data))

    def script(self, name="tool.sh", body="#!/bin/sh\necho hi\n", m=0o755, commit=True,
               repo=None):
        repo = repo or self.repo
        p = repo / name
        p.write_text(body)
        os.chmod(p, m)
        if commit:
            git(repo, "add", name)
            git(repo, "commit", "-qm", "add")
        return p

    def run_(self, *args):
        return self.mod.main(["arma-restore-exec", *map(str, args)])

    # restore

    def test_restore_dropped_bit(self):
        p = self.script()
        os.chmod(p, 0o644)
        self.assertEqual(self.run_(p), 0)
        self.assertEqual(mode(p), 0o755)

    def test_restore_keeps_group_write(self):
        p = self.script()
        os.chmod(p, 0o664)
        self.assertEqual(self.run_(p), 0)
        self.assertEqual(mode(p), 0o775)

    def test_restore_refuses_never_executable(self):
        p = self.script(m=0o644)
        self.assertEqual(self.run_(p), 1)
        self.assertEqual(mode(p), 0o644)

    def test_restore_refuses_untracked(self):
        p = self.script(m=0o644, commit=False)
        self.assertEqual(self.run_(p), 1)

    def test_already_executable_is_noop(self):
        p = self.script()
        self.assertEqual(self.run_(p), 0)
        self.assertEqual(mode(p), 0o755)

    # bounds

    def test_refuses_without_shebang(self):
        p = self.script(body="echo hi\n")
        os.chmod(p, 0o644)
        self.assertEqual(self.run_(p), 1)
        self.assertEqual(mode(p), 0o644)

    def test_refuses_symlink(self):
        p = self.script()
        link = self.repo / "link.sh"
        link.symlink_to(p)
        self.assertEqual(self.run_(link), 1)

    def test_refuses_relative_path_and_options(self):
        self.assertEqual(self.run_("tool.sh"), 1)
        self.assertEqual(self.run_("--force", "/tmp/x"), 2)
        self.assertEqual(self.run_(), 2)

    def test_refuses_repo_outside_roots(self):
        deep = self.fabrica / "org" / "repo2" / "nested"
        deep.mkdir(parents=True)
        git(deep, "init", "-q")
        p = self.script(repo=deep)
        os.chmod(p, 0o644)
        self.assertEqual(self.run_(p), 1)

    def test_setuid_refused(self):
        p = self.script()
        os.chmod(p, 0o4644)
        self.assertEqual(self.run_(p), 1)

    def test_all_or_nothing(self):
        good = self.script("a.sh")
        bad = self.script("b.txt", body="no shebang\n")
        os.chmod(good, 0o644)
        os.chmod(bad, 0o644)
        self.assertEqual(self.run_(good, bad), 1)
        self.assertEqual(mode(good), 0o644)

    # --new

    def test_new_grants_untracked_script(self):
        p = self.script("new.sh", m=0o644, commit=False)
        self.assertEqual(self.run_("--new", p), 0)
        self.assertEqual(mode(p), 0o755)

    def test_new_refuses_when_restore_applies(self):
        p = self.script()
        os.chmod(p, 0o644)
        self.assertEqual(self.run_("--new", p), 1)

    def test_new_refuses_ignored(self):
        (self.repo / ".gitignore").write_text("ignored.sh\n")
        p = self.script("ignored.sh", m=0o644, commit=False)
        self.assertEqual(self.run_("--new", p), 1)
        self.assertEqual(mode(p), 0o644)

    # policy

    def test_policy_list_form(self):
        self.write_policy({"roots": {"git-agents": [str(self.fabrica) + "/*/*"]}})
        p = self.script()
        os.chmod(p, 0o644)
        self.assertEqual(self.run_(p), 0)
        self.assertEqual(mode(p), 0o755)

    def test_missing_root_refuses(self):
        self.write_policy({"roots": {}})
        p = self.script()
        os.chmod(p, 0o644)
        self.assertEqual(self.run_(p), 1)
        self.assertEqual(mode(p), 0o644)


if __name__ == "__main__":
    unittest.main()
