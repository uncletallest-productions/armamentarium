"""Remote arma_exec v0: the caller's ssh route (exec_runner) and the target's shim (exec_shim).

End-to-end tests use a fake `ssh` that runs the real shim in a child process with a target
policy, so the whole path (caller decide -> ssh argv -> SSH_ORIGINAL_COMMAND -> shim decide ->
run -> JSON reply -> caller parse) is exercised without a network. Run as a NON-root user: the
shim refuses to run as root, by design.
"""

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from armamentarium import exec_runner, exec_shim
from armamentarium.exec_runner import SAFE_PATH, execute
from armamentarium.mcp_router.config import local_host

ME = local_host()
TARGET = "target-host"
REPO = Path(__file__).resolve().parent.parent
ROOT = os.geteuid() == 0

FAKE_SSH = """#!{python}
import json, os, subprocess, sys
from pathlib import Path
cfg = json.loads(Path(__file__).with_name("fake-ssh.json").read_text())
Path(cfg["argv_log"]).write_text(json.dumps(sys.argv[1:]))
mode = cfg["mode"]
if mode == "unreachable":
    sys.stderr.write("ssh: connect to host target-host port 22: No route to host\\n")
    sys.exit(255)
if mode == "garbage":
    print("Welcome to target-host! (motd)")
    sys.exit(0)
if mode == "sleep":
    import time; time.sleep(30); sys.exit(0)
payload = sys.argv[-1]
env = {{"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""),
        "SSH_ORIGINAL_COMMAND": payload, "SSH_CONNECTION": "10.0.0.20 5555 10.0.0.10 22",
        "PYTHONPATH": {repo!r}}}
code = ("import sys; from pathlib import Path; from armamentarium.exec_shim import main; "
        "sys.exit(main(policy_path=Path(%r), owners={{%d}}))" % (cfg["policy"], os.geteuid()))
r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
sys.stdout.write(r.stdout); sys.stderr.write(r.stderr)
sys.exit(r.returncode)
"""


def write_policy(path: Path, rules: dict, roots=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o755)
    path.write_text(json.dumps({"version": 1, "roots": roots or {}, "rules": rules}))
    path.chmod(0o644)


@unittest.skipIf(ROOT, "the shim refuses to run as root; run tests as yourself")
class ShimTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(os.path.realpath(self.tmp.name))
        self.policy = self.t / "etc" / "exec.json"
        write_policy(self.policy, {
            "true": {"mode": "always", "argv": ["true"]},
            "echo": {"mode": "always", "argv": ["echo"], "args": ["{word}"]},
            "elev": {"mode": "elevated", "argv": ["false"]},
        })
        self.patches = [mock.patch.object(exec_runner, "EXEC_LOG", self.t / "exec.log"),
                        mock.patch.dict(os.environ, {"HOME": str(self.t)})]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def shim(self, request, owners=None, raw=False):
        env = {} if request is None else {
            "SSH_ORIGINAL_COMMAND": request if raw else json.dumps(request),
            "SSH_CONNECTION": "10.0.0.20 5555 10.0.0.10 22"}
        out = []
        with mock.patch.object(sys, "stdout") as so:
            so.write.side_effect = out.append
            rc = exec_shim.main(self.policy, owners if owners is not None else {os.geteuid()},
                                environ=env)
        self.assertEqual(rc, 0)
        return json.loads("".join(out))

    def test_allowed_runs(self):
        r = self.shim({"v": 1, "argv": ["echo", "hi"]})
        self.assertTrue(r["allowed"], r["reason"])
        self.assertEqual(r["stdout"], "hi\n")

    def test_unlisted_refused(self):
        for argv in (["bash", "-c", "id"], ["echo", "a;id"], ["echo", "--help"]):
            self.assertFalse(self.shim({"v": 1, "argv": argv})["allowed"], argv)

    def test_elevated_refused_no_grants_on_target(self):
        self.assertFalse(self.shim({"v": 1, "argv": ["false"]})["allowed"])

    def test_interactive_login_refused(self):
        r = self.shim(None)
        self.assertFalse(r["allowed"])
        self.assertIn("interactive login", r["reason"])

    def test_malformed_requests(self):
        for raw in ("ls -la", "[]", '{"v":2,"argv":["true"]}', '{"argv":["true"]}',
                    '{"v":1,"argv":"true"}', '{"v":1,"argv":[]}', '{"v":1,"argv":[1]}',
                    '{"v":1,"argv":["true"],"host":"x"}', "x" * (exec_shim.MAX_REQUEST + 1)):
            r = self.shim(raw, raw=True)
            self.assertFalse(r["allowed"], raw[:40])
            self.assertTrue(r["reason"].startswith("refused by shim"), r["reason"])

    def test_policy_owner_must_be_trusted(self):
        # production passes {0}: a policy the cognate account owns (could edit) is refused
        r = self.shim({"v": 1, "argv": ["true"]}, owners={0})
        self.assertFalse(r["allowed"])
        self.assertIn("not owned by root", r["reason"])

    def test_writable_policy_dir_refused(self):
        os.chmod(self.policy.parent, 0o777)
        r = self.shim({"v": 1, "argv": ["true"]})
        self.assertFalse(r["allowed"])
        self.assertIn("group/world-writable", r["reason"])

    def test_writable_policy_file_refused(self):
        self.policy.chmod(0o666)
        self.assertFalse(self.shim({"v": 1, "argv": ["true"]})["allowed"])

    def test_logs_client(self):
        self.shim({"v": 1, "argv": ["true"]})
        line = json.loads((self.t / "exec.log").read_text().splitlines()[-1])
        self.assertEqual(line["via"], "shim")
        self.assertEqual(line["client"], "10.0.0.20")


class RemoteCallerTests(unittest.TestCase):
    """The caller side, with a fake ssh on the runner's PATH."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(os.path.realpath(self.tmp.name))
        self.bin = self.t / "bin"
        self.bin.mkdir()
        ssh = self.bin / "ssh"
        ssh.write_text(FAKE_SSH.format(python=sys.executable, repo=str(REPO)))
        ssh.chmod(0o755)
        self.key = self.t / "cognate_ed25519"
        self.key.write_text("not a real key")
        self.caller = self.t / "caller" / "exec.json"
        self.target = self.t / "target" / "exec.json"
        write_policy(self.caller, {
            "zfs-list": {"mode": "always", "hosts": ["*", TARGET], "argv": ["zfs", "list"],
                         "options": {"-o": "{columns}", "-H": None}, "args": ["{dataset?}"]},
            "echo": {"mode": "always", "hosts": ["*", TARGET], "argv": ["echo"],
                     "args": ["{word}"]},
            "echo-star": {"mode": "always", "argv": ["printf"], "args": ["{word}"]},
            "elev": {"mode": "elevated", "hosts": [TARGET], "argv": ["false"]},
            "cat": {"mode": "always", "hosts": [TARGET], "argv": ["cat"], "args": ["{path:etc}"]},
            "sudo-r": {"mode": "always", "sudo": True, "hosts": [TARGET], "argv": ["id"]},
            # the caller allows `uname -a` on the target; the target's own policy does not
            "uname": {"mode": "always", "hosts": [TARGET], "argv": ["uname", "-a"]},
        }, roots={"etc": ["/etc/*"]})
        write_policy(self.target, {
            "echo": {"mode": "always", "argv": ["echo"], "args": ["{word}"]},
        })
        self.argv_log = self.t / "ssh-argv.json"
        self.set_mode("shim")
        self.patches = [
            mock.patch.object(exec_runner, "EXEC_LOG", self.t / "exec.log"),
            mock.patch.object(exec_runner, "SAFE_PATH", f"{self.bin}:{SAFE_PATH}"),
            mock.patch.object(exec_runner, "REMOTE_KEY", self.key),
            mock.patch.dict(os.environ, {"HOME": str(self.t)}),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def set_mode(self, mode):
        (self.bin / "fake-ssh.json").write_text(json.dumps(
            {"mode": mode, "argv_log": str(self.argv_log), "policy": str(self.target)}))

    def call(self, argv, host=TARGET):
        return execute(argv, host, policy_path=self.caller, grants=[])

    def ssh_argv(self):
        return json.loads(self.argv_log.read_text())

    @unittest.skipIf(ROOT, "the shim refuses to run as root")
    def test_end_to_end_allowed(self):
        r = self.call(["echo", "hello"])
        self.assertTrue(r.allowed, r.reason)
        self.assertEqual(r.exit_code, 0)
        self.assertEqual(r.stdout, "hello\n")
        self.assertTrue(r.reason.startswith(f"[{TARGET}] allowed by 'echo'"), r.reason)

    @unittest.skipIf(ROOT, "the shim refuses to run as root")
    def test_target_policy_wins(self):
        # defense in depth: the caller's rule allows it, the target's policy does not
        r = self.call(["uname", "-a"])
        self.assertFalse(r.allowed)
        self.assertIn(f"[{TARGET}]", r.reason)
        self.assertIn("no rule runs 'uname'", r.reason)

    def test_ssh_argv_is_locked_down(self):
        self.set_mode("garbage")
        self.call(["echo", "hi"])
        a = self.ssh_argv()
        for opt in ("IdentitiesOnly=yes", "BatchMode=yes", "ControlMaster=no",
                    "ClearAllForwardings=yes", "ForwardAgent=no"):
            self.assertIn(opt, a)
        self.assertEqual(a[a.index("-i") + 1], str(self.key))
        self.assertEqual(a[a.index("-l") + 1], "cognate")
        self.assertEqual(a[-3:-1], ["--", TARGET])   # host after --: never parsed as an option
        self.assertEqual(json.loads(a[-1]), {"v": 1, "argv": ["echo", "hi"]})

    def test_star_never_reaches_remote(self):
        r = self.call(["printf", "x"])
        self.assertFalse(r.allowed)
        self.assertIn("'*' means this host only", r.reason)
        self.assertFalse(self.argv_log.exists())   # ssh never ran

    def test_unnamed_host_refused(self):
        for host in ("sisyphus", "-oProxyCommand=id"):
            r = self.call(["echo", "hi"], host=host)
            self.assertFalse(r.allowed, host)
        self.assertFalse(self.argv_log.exists())

    def test_elevated_remote_refused_without_hint(self):
        r = self.call(["false"])
        self.assertFalse(r.allowed)
        self.assertIn("remote grants are not built yet", r.reason)
        self.assertEqual(r.hint, "")

    def test_path_slot_remote_refused(self):
        r = self.call(["cat", "/etc/hostname"])
        self.assertFalse(r.allowed)
        self.assertIn("path slot", r.reason)
        self.assertFalse(self.argv_log.exists())

    def test_sudo_remote_refused(self):
        r = self.call(["id"])
        self.assertFalse(r.allowed)
        self.assertIn("sudo", r.reason)

    def test_missing_key_says_how(self):
        self.key.unlink()
        r = self.call(["echo", "hi"])
        self.assertFalse(r.allowed)
        self.assertIn("ssh-keygen -t ed25519", r.reason)

    def test_unreachable(self):
        self.set_mode("unreachable")
        r = self.call(["echo", "hi"])
        self.assertFalse(r.allowed)
        self.assertIn("unreachable", r.reason)
        self.assertIn("No route to host", r.reason)

    def test_garbage_reply_is_not_an_answer(self):
        self.set_mode("garbage")
        r = self.call(["echo", "hi"])
        self.assertFalse(r.allowed)
        self.assertIn("no valid answer", r.reason)

    def test_timeout(self):
        self.set_mode("sleep")
        with mock.patch.object(exec_runner, "REMOTE_EXTRA_TIMEOUT", 0):
            pol = json.loads(self.caller.read_text())
            pol["rules"]["echo"]["timeout"] = 1
            write_policy(self.caller, pol["rules"], roots=pol["roots"])
            t0 = time.time()
            r = self.call(["echo", "hi"])
        self.assertFalse(r.allowed)
        self.assertTrue(r.timed_out)
        self.assertLess(time.time() - t0, 15)

    def test_local_still_local(self):
        r = execute(["echo", "here"], None, policy_path=self.caller, grants=[])
        self.assertTrue(r.allowed, r.reason)
        self.assertEqual(r.stdout, "here\n")
        self.assertFalse(self.argv_log.exists())


class ParseShimTests(unittest.TestCase):
    def test_parse(self):
        ok = exec_runner._parse_shim('{"allowed": true, "reason": "x", "exit_code": 0, "extra": 1}')
        self.assertTrue(ok.allowed)
        for bad in ("", "nope", "[]", '{"allowed": "yes", "reason": "x"}', '{"reason": "x"}'):
            self.assertIsNone(exec_runner._parse_shim(bad), bad)


if __name__ == "__main__":
    unittest.main()
