"""Tests for the session list the Oraculum Dock/Undock pickers show (dock.scan_sessions).

2026-12-03 (Jerry): both pickers gained a last-active date and newest-first order. The
date is Desktop's own `lastActivityAt` (epoch ms) from the sidecar, falling back to the
sidecar's mtime. Dedup still happens in `dirs` order (the roaming store first, so its
copy wins) BEFORE sorting, so ordering never changes which copy is offered.

Stdlib unittest only, like the rest of the suite: python -m unittest discover -s tests
"""

import json
import os
import tempfile
import unittest
from pathlib import Path

from armamentarium import dock


def _session(base: Path, sid: str, title: str, last=None, mtime=None) -> None:
    (base / sid).mkdir(parents=True)
    data = {"title": title, "userSelectedFolders": ["/home/t/Datasets"]}
    if last is not None:
        data["lastActivityAt"] = last
    sc = base / f"{sid}.json"
    sc.write_text(json.dumps(data))
    if mtime is not None:
        os.utime(sc, (mtime, mtime))


class SessionListTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.store, self.archive = self.tmp / "store", self.tmp / "archive"
        self.store.mkdir(); self.archive.mkdir()
        # no local Claude tree in a test: docked status stays unknown, which is fine here
        self._orig = dock.discover_local
        dock.discover_local = lambda *a, **k: (_ for _ in ()).throw(dock.DockError("none"))

    def tearDown(self):
        dock.discover_local = self._orig

    def scan(self):
        return dock.scan_sessions([str(self.store), str(self.archive)])

    def test_newest_first_across_dirs(self):
        _session(self.archive, "local_a", "old archive", last=1_000)
        _session(self.store, "local_b", "middle store", last=2_000)
        _session(self.archive, "local_c", "newest archive", last=3_000)
        self.assertEqual([s["title"] for s in self.scan()],
                         ["newest archive", "middle store", "old archive"])

    def test_last_activity_reported(self):
        _session(self.archive, "local_a", "x", last=1_789_588_046_856)
        self.assertEqual(self.scan()[0]["last_activity_ms"], 1_789_588_046_856)

    def test_mtime_fallback_when_desktop_left_no_stamp(self):
        _session(self.archive, "local_a", "no stamp", mtime=1_700_000_000)
        self.assertEqual(self.scan()[0]["last_activity_ms"], 1_700_000_000_000)

    def test_bogus_stamp_falls_back_to_mtime(self):
        _session(self.archive, "local_a", "bad stamp", last="yesterday", mtime=1_700_000_000)
        self.assertEqual(self.scan()[0]["last_activity_ms"], 1_700_000_000_000)

    def test_dedup_still_prefers_the_store_even_when_the_archive_copy_is_newer(self):
        # The store copy is the working one (it went through dock's path_map); sorting must
        # not let a newer-stamped archive duplicate replace it.
        _session(self.store, "local_same", "store copy", last=1_000)
        _session(self.archive, "local_same", "archive copy", last=9_000)
        got = self.scan()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["title"], "store copy")
        self.assertTrue(got[0]["path"].startswith(str(self.store)))


class ShortFolderLayoutTest(unittest.TestCase):
    """Desktop from ~2026-09 names a session's folder by the UUID's first 8 hex
    (local_9dec3a5b-....json -> 9dec3a5b/). The sidecar is the identity; the folder name
    is kept as found because the sidecar's cwd points at it."""

    SID = "local_9dec3a5b-435c-45e1-bfdc-394ba8069d69"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.src = self.tmp / "src"; self.src.mkdir()
        (self.src / "9dec3a5b").mkdir()
        (self.src / "9dec3a5b" / "audit.jsonl").write_text("{}\n")
        (self.src / f"{self.SID}.json").write_text(json.dumps({
            "title": "short layout", "lastActivityAt": 5,
            "cwd": "/x/local-agent-mode-sessions/" + "a" * 36 + "/" + "b" * 36 + "/9dec3a5b",
            "userSelectedFolders": []}))
        self._orig = dock.discover_local
        dock.discover_local = lambda *a, **k: (_ for _ in ()).throw(dock.DockError("none"))

    def tearDown(self):
        dock.discover_local = self._orig

    def test_listed(self):
        got = dock.scan_sessions([str(self.src)])
        self.assertEqual([s["session_id"] for s in got], [self.SID])
        self.assertEqual(Path(got[0]["path"]).name, "9dec3a5b")

    def test_resolve_short_folder(self):
        d, sc, sid = dock.resolve_session(str(self.src / "9dec3a5b"))
        self.assertEqual((d.name, sc.name, sid), ("9dec3a5b", f"{self.SID}.json", self.SID))

    def test_resolve_full_folder_unchanged(self):
        (self.src / "local_x").mkdir(); (self.src / "local_x.json").write_text("{}")
        d, sc, sid = dock.resolve_session(str(self.src / "local_x"))
        self.assertEqual((d.name, sid), ("local_x", "local_x"))

    def test_ambiguous_short_folder_refused(self):
        (self.src / "local_9dec3a5b-0000-0000-0000-000000000000.json").write_text("{}")
        with self.assertRaises(dock.DockError):
            dock.resolve_session(str(self.src / "9dec3a5b"))

    def test_other_names_refused(self):
        (self.src / "notes").mkdir()
        with self.assertRaises(dock.DockError):
            dock.resolve_session(str(self.src / "notes"))

    def test_full_layout_preferred_when_both_exist(self):
        (self.src / self.SID).mkdir()
        self.assertEqual(dock.session_dir_for(self.src / f"{self.SID}.json").name, self.SID)

    def _dock_env(self):
        root = self.tmp / "root"
        dock.discover_local = lambda *a, **k: ("a" * 36, "b" * 36)
        orig = dock.resolve_root
        dock.resolve_root = lambda r=None: root
        self.addCleanup(lambda: setattr(dock, "resolve_root", orig))
        return root / ("a" * 36) / ("b" * 36)

    def test_dock_keeps_the_short_name(self):
        dev = self._dock_env()
        p = dock.build_plan(str(self.src / "9dec3a5b"), {})
        self.assertEqual((p.session_id, p.dst_dir.name), (self.SID, "9dec3a5b"))
        self.assertFalse(p.collision)
        dock.apply_plan(p, {})
        self.assertTrue((dev / "9dec3a5b" / "audit.jsonl").exists())
        self.assertTrue((dev / f"{self.SID}.json").exists())
        self.assertFalse((dev / self.SID).exists())

    def test_dock_sees_a_copy_in_the_other_layout_as_a_collision(self):
        dev = self._dock_env()
        (dev / self.SID).mkdir(parents=True)               # already docked, old layout
        (dev / f"{self.SID}.json").write_text("{}")
        p = dock.build_plan(str(self.src / "9dec3a5b"), {})
        self.assertTrue(p.collision)
        with self.assertRaises(dock.DockError):
            dock.apply_plan(p, {})
        dock.apply_plan(p, {}, force=True)
        self.assertFalse((dev / self.SID).exists(), "--force must not leave both layouts")
        self.assertTrue((dev / "9dec3a5b").is_dir())

    def test_undock_keeps_the_short_name_and_replaces_an_old_full_copy(self):
        from armamentarium import roaming
        store = self.tmp / "store"; store.mkdir()
        (store / self.SID).mkdir()                         # stale copy, old layout
        (store / f"{self.SID}.json").write_text("{}")
        orig = (roaming._base, roaming._store_dir, roaming.checkin)
        roaming._base = lambda account=None, create=False: self.tmp
        roaming._store_dir = lambda base: store
        roaming.checkin = lambda sid, account=None: None
        try:
            r = roaming.undock(str(self.src / "9dec3a5b"))
        finally:
            roaming._base, roaming._store_dir, roaming.checkin = orig
        self.assertEqual(r["undocked"], self.SID)
        self.assertTrue((store / "9dec3a5b" / "audit.jsonl").exists())
        self.assertFalse((store / self.SID).exists(), "stale old-layout copy would shadow it")
        self.assertEqual(json.loads((store / f"{self.SID}.json").read_text())["title"],
                         "short layout")


class CliFormatTest(unittest.TestCase):
    def test_fmt_ms(self):
        from armamentarium import cli
        self.assertRegex(cli._fmt_ms(1_789_588_046_856), r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$")
        self.assertEqual(cli._fmt_ms(None).strip(), "?")


if __name__ == "__main__":
    unittest.main()
