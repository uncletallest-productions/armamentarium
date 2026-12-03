"""exec_shim -- the target side of remote arma_exec. Runs as the ``cognate`` user, as the
forced command of its one ssh key, and is the ONLY gate on the target.

    authorized_keys (owned by root, in ~cognate/.ssh/, so cognate can't add keys):
      restrict,command="/opt/armamentarium/bin/arma-exec-shim",from="<caller LAN>,<caller tailnet>" ssh-ed25519 AAAA... cognate@hecate

Install on the target into a ROOT-OWNED venv (the cognate account must not be able to change
the code it runs; a venv also ignores the user site directory):
    sudo python3 -m venv /opt/armamentarium
    sudo /opt/armamentarium/bin/pip install --no-deps <armamentarium source>
``--no-deps`` is enough: the shim and the runner are stdlib only (the MCP server is not imported).

sshd puts whatever the caller asked for in SSH_ORIGINAL_COMMAND and runs the shim instead. The
shim reads it as JSON ``{"v": 1, "argv": [...]}``, checks the argv against THIS host's own policy
(``/etc/arma-exec/exec.json``, root-owned, so neither the caller nor the cognate account can
widen it), runs it through the same runner as a local arma_exec (fixed PATH, minimal env, no
shell, timeout, output cap, git hardening), and prints one JSON object: the ExecResult.

What the caller's allowlist says doesn't matter here. Editing the caller's exec.json, or calling
ssh by hand with this key, gets exactly what this host's policy allows and nothing more. No
grants exist on the target in v0, so only ``always`` rules run.

Every call, refused or run, is logged by the runner (~cognate/.local/state/armamentarium/exec.log)
with the client address from SSH_CONNECTION.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from typing import Optional, Set

from . import exec_runner
from .exec_runner import ExecResult

SHIM_POLICY = Path("/etc/arma-exec/exec.json")
MAX_REQUEST = 64 * 1024


def _reply(result: ExecResult) -> int:
    sys.stdout.write(result.to_json() + "\n")
    sys.stdout.flush()
    return 0


def _refuse(reason: str) -> int:
    return _reply(ExecResult(False, f"refused by shim: {reason}"))


def _dir_ok(d: Path, owners: Set[int]) -> Optional[str]:
    """The policy's directory must be as locked down as the file: owned by a trusted uid and not
    group/world-writable, or the file could be swapped by rename."""
    try:
        st = d.stat()
    except OSError as exc:
        return f"policy directory {d} unreadable: {exc}"
    if not stat.S_ISDIR(st.st_mode):
        return f"{d} is not a directory"
    if st.st_uid not in owners:
        return f"policy directory {d} is not owned by root"
    if st.st_mode & 0o022:
        return f"policy directory {d} is group/world-writable (mode {st.st_mode & 0o777:o})"
    return None


def parse_request(raw: Optional[str]):
    """SSH_ORIGINAL_COMMAND -> argv list, or (None, reason)."""
    if raw is None:
        return None, ("no command (interactive login is not allowed for this account; "
                      "send {\"v\":1,\"argv\":[...]})")
    if len(raw) > MAX_REQUEST:
        return None, f"request larger than {MAX_REQUEST} bytes"
    try:
        req = json.loads(raw)
    except ValueError:
        return None, "request is not JSON (expected {\"v\":1,\"argv\":[...]})"
    if not isinstance(req, dict) or req.get("v") != 1 or set(req) != {"v", "argv"}:
        return None, "request must be exactly {\"v\":1,\"argv\":[...]}"
    argv = req["argv"]
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        return None, "argv must be a non-empty list of strings"
    return argv, None


def main(policy_path: Path = SHIM_POLICY, owners: Optional[Set[int]] = None,
         environ=None) -> int:
    env = os.environ if environ is None else environ
    owners = {0} if owners is None else owners
    if os.geteuid() == 0:
        return _refuse("running as root; the shim runs only as the unprivileged cognate account")
    bad = _dir_ok(Path(policy_path).parent, owners)
    if bad:
        return _refuse(bad)
    argv, why = parse_request(env.get("SSH_ORIGINAL_COMMAND"))
    if argv is None:
        return _refuse(why)
    client = (env.get("SSH_CONNECTION") or "").split(" ")[0] or None
    # grants=[]: no remote grants in v0, so elevated rules always refuse here
    result = exec_runner.execute(argv, None, policy_path=Path(policy_path), grants=[],
                                 owners=owners, log_extra={"via": "shim", "client": client})
    return _reply(result)
