"""The shipped config examples must load with the real loaders and behave as documented,
so the README and examples can't drift from the code. Pure; runs nothing."""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from armamentarium.exec_policy import decide, load_policy

CONFIG = Path(__file__).resolve().parent.parent / "config"


class TestExecExample(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(os.path.realpath(self.tmp.name))
        self.repo = t / "projects" / "someone" / "repo"   # the example's ~/projects/*/*
        self.repo.mkdir(parents=True)
        self.env = mock.patch.dict(os.environ, {"HOME": str(t)})
        self.env.start()
        p = t / "exec.json"
        shutil.copy(CONFIG / "exec.example.json", p)
        os.chmod(p, 0o644)   # the loader refuses group/world-writable policies
        self.policy = load_policy(p)

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_is_valid_json_with_notes(self):
        data = json.loads((CONFIG / "exec.example.json").read_text())
        self.assertIn("_notes", data)

    def test_reads_allowed(self):
        for argv in (["uptime"], ["df", "-h"], ["ping", "-c", "2", "example.org"],
                     ["journalctl", "--no-pager", "-b", "-n", "5"]):
            self.assertTrue(decide(argv, "anyhost", self.policy, [], local="anyhost").allowed, argv)

    def test_shell_and_unlisted_refused(self):
        for argv in (["bash", "-c", "true"], ["sh"], ["rm", "-rf", "/tmp/x"],
                     ["journalctl", "--no-pager", "--vacuum-time=1s"]):
            self.assertFalse(decide(argv, "anyhost", self.policy, [], local="anyhost").allowed, argv)

    def test_status_allowed_push_needs_grant_and_says_how(self):
        repo = str(self.repo)
        self.assertTrue(decide(["git", "-C", repo, "status", "-s"], "anyhost",
                               self.policy, [], local="anyhost").allowed)
        d = decide(["git", "-C", repo, "push"], "anyhost", self.policy, [], local="anyhost")
        self.assertFalse(d.allowed)
        self.assertIn("arma-elevate exec git-push", d.hint)

    def test_git_add_takes_named_files_only(self):
        repo = str(self.repo)
        (self.repo / "a.py").write_text("a")
        (self.repo / "b.py").write_text("b")
        add = ["git", "-C", repo, "add"]
        self.assertTrue(decide(add + [repo + "/a.py", repo + "/b.py"], "anyhost",
                               self.policy, [], local="anyhost").allowed)
        for bad in ([repo], ["."], ["-A"], ["-p", repo + "/a.py"], []):
            self.assertFalse(decide(add + bad, "anyhost", self.policy, [], local="anyhost").allowed, bad)

    def test_restore_exec_rules(self):
        repo = str(self.repo)
        (self.repo / "t.sh").write_text("#!/bin/sh\n")
        tool = "/usr/local/bin/arma-restore-exec"
        self.assertTrue(decide([tool, repo + "/t.sh"], "anyhost", self.policy, [], local="anyhost").allowed)
        for bad in ([repo], ["-x"], ["/etc/passwd"], []):
            self.assertFalse(decide([tool] + bad, "anyhost", self.policy, [], local="anyhost").allowed, bad)
        d = decide([tool, "--new", repo + "/t.sh"], "anyhost", self.policy, [], local="anyhost")
        self.assertFalse(d.allowed)
        self.assertIn("arma-elevate exec restore-exec-new", d.hint)

    def test_example_sets_agent_identity(self):
        self.assertEqual(self.policy.git_identity["name"], "Cognate (armamentarium)")


class TestRemoteTargetExample(unittest.TestCase):
    """config/arma-exec.example.json: the target-side policy for remote exec."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        p = Path(os.path.realpath(self.tmp.name)) / "exec.json"
        shutil.copy(CONFIG / "arma-exec.example.json", p)
        os.chmod(p, 0o644)
        self.policy = load_policy(p)

    def tearDown(self):
        self.tmp.cleanup()

    def d(self, argv):
        return decide(argv, "target", self.policy, [], local="target")

    def test_zfs_reads_allowed(self):
        for argv in (["zfs", "version"],
                     ["zfs", "list", "-t", "snapshot", "-o", "name,used,creation", "-H", "-p"],
                     ["zfs", "list", "-r", "-d", "1", "reliquary/root"],
                     ["zfs", "get", "-H", "-o", "name,value", "used,compression", "reliquary/root"],
                     ["zfs", "holds", "-r", "reliquary/root/Substratum@daily-2026-12-03"],
                     ["zpool", "status", "-x"], ["zpool", "list", "-H", "-p"], ["uptime"]):
            self.assertTrue(self.d(argv).allowed, argv)

    def test_nothing_that_changes_zfs(self):
        for argv in (["zfs", "destroy", "reliquary/root@x"], ["zfs", "rollback", "pool/a@x"],
                     ["zfs", "snapshot", "pool/a@x"], ["zfs", "set", "atime=off", "pool/a"],
                     ["zfs", "send", "pool/a@x"], ["zfs", "release", "keep", "pool/a@x"],
                     ["zfs", "diff", "pool/a@x"], ["zpool", "scrub", "pool"],
                     ["zfs", "list", "-o", "name;id"], ["zfs", "get", "all", "/etc"]):
            self.assertFalse(self.d(argv).allowed, argv)

    def test_every_rule_is_always_and_pathless(self):
        for r in self.policy.rules.values():
            self.assertEqual(r.mode, "always", r.name)
            self.assertFalse(r.sudo, r.name)
            specs = r.argv + r.args + [v for v in r.options.values() if v]
            self.assertFalse(any(s.startswith(("{path:", "{file:")) for s in specs), r.name)


if __name__ == "__main__":
    unittest.main()
