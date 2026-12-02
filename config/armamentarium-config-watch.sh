#!/usr/bin/env bash
# armamentarium-config-watch.sh — optional automatic-capture layer.
#
# `armamentarium config capture` (config_sync.py) is deliberately a plain,
# explicit, scriptable verb — nothing in it watches anything. This script is
# the separate, optional wrapper that makes capture automatic: it watches the
# directories holding this host's tracked files and calls `armamentarium
# config capture` after one of them changes.
#
# WHY NOT a systemd .path unit with PathModified=: tried first, and it's
# broken for this class of file. Every writer worth trusting here (labwc,
# kanshi, this project's own atomic-write helpers) writes via temp-file +
# rename, which the kernel reports as IN_MOVE_SELF on the OLD inode, not
# IN_MODIFY — so PathModified= silently never fires. So this watches the
# *directories* for close_write/moved_to/create and filters by filename.
#
# Capture is a full, hash-based scan ("event = hint, full scan = truth"), so a
# burst of events needs only one capture, run after the burst settles.
#
# Environment (all optional):
#   ARMA_BIN            the armamentarium CLI. Default: the venv's binary, then
#                       PATH. The venv comes first because ~/bin and ~/.local/bin
#                       are user-writable, and a PATH lookup could find a shadow.
#   ARMA_FLEET_ROOT     the fleet-config store, passed through to capture. Needed
#                       on a host without ~/Datasets/Profectionis (e.g. the server
#                       that exports it).
#   ARMA_WATCH_DEBOUNCE seconds to let a burst settle before capturing (default 2).
#
# Exit 78 (EX_CONFIG) = misconfigured; the unit sets RestartPreventExitStatus=78
# so systemd doesn't restart it every few seconds forever. Exit 0 after the
# tracked list itself changes, so Restart=always relaunches with the new list.
#
# Requires: inotify-tools (inotifywait).

set -euo pipefail

TRACKED_FILE="${HOME}/.config/armamentarium/tracked.txt"   # authoritative (config_sync.py, 2026-11-24)
DEBOUNCE="${ARMA_WATCH_DEBOUNCE:-2}"

die_config() { echo "config error: $*" >&2; exit 78; }

resolve_arma() {
  if [ -n "${ARMA_BIN:-}" ]; then
    [ -x "$ARMA_BIN" ] || die_config "ARMA_BIN=$ARMA_BIN is not executable"
    echo "$ARMA_BIN"; return
  fi
  local venv="${HOME}/.venvs/armamentarium/bin/armamentarium"
  if [ -x "$venv" ]; then echo "$venv"; return; fi
  command -v armamentarium || die_config "armamentarium not found (set ARMA_BIN)"
}

command -v inotifywait >/dev/null || die_config "inotifywait missing: apt install inotify-tools"
ARMA="$(resolve_arma)"
[ -f "$TRACKED_FILE" ] || die_config "no tracked list at $TRACKED_FILE"

# Tracked paths are relative to ~/.config. Watch each one's parent directory
# (inotify watches directories, not files). No -r: recursion on e.g. ~/.config/Claude
# would watch every session directory for nothing.
mapfile -t TRACKED < <(grep -vE '^\s*(#|$)' "$TRACKED_FILE" | sed "s|^|${HOME}/.config/|")
[ "${#TRACKED[@]}" -gt 0 ] || die_config "$TRACKED_FILE lists nothing"

declare -A WATCH_DIRS
WATCH_DIRS["$(dirname "$TRACKED_FILE")"]=1          # notice edits to the list itself
for f in "${TRACKED[@]}"; do
  d="$(dirname "$f")"
  if [ -d "$d" ]; then WATCH_DIRS["$d"]=1
  else echo "skip (no such directory yet): $d" >&2
  fi
done

is_tracked() {
  local p="$1" f
  for f in "${TRACKED[@]}"; do [ "$p" = "$f" ] && return 0; done
  return 1
}

capture() {
  echo "capturing ($ARMA config capture)"
  "$ARMA" config capture || echo "capture failed; will retry on the next change" >&2
}

echo "arma: $ARMA"
echo "store: ${ARMA_FLEET_ROOT:-default resolution}"
echo "watching ${#WATCH_DIRS[@]} director(y|ies) for ${#TRACKED[@]} tracked file(s)"

# One capture at start: catches anything changed while the watcher wasn't running.
capture

# Process substitution, not a pipe: the loop must run in this shell so `exit`
# ends the script (systemd then reaps inotifywait with the rest of the cgroup).
while read -r changed; do
  if [ "$changed" = "$TRACKED_FILE" ]; then
    echo "tracked list changed; exiting so systemd restarts with the new list"
    exit 0
  fi
  is_tracked "$changed" || continue

  # Let the burst settle, drain whatever else arrived, then capture once.
  relist=0
  sleep "$DEBOUNCE"
  while read -r -t 0.2 more; do
    [ "$more" = "$TRACKED_FILE" ] && relist=1
  done
  echo "change detected: $changed"
  capture
  if [ "$relist" -eq 1 ]; then
    echo "tracked list changed; exiting so systemd restarts with the new list"
    exit 0
  fi
done < <(inotifywait -m -q -e close_write -e moved_to -e create --format '%w%f' "${!WATCH_DIRS[@]}")
