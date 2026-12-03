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


class CliFormatTest(unittest.TestCase):
    def test_fmt_ms(self):
        from armamentarium import cli
        self.assertRegex(cli._fmt_ms(1_789_588_046_856), r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$")
        self.assertEqual(cli._fmt_ms(None).strip(), "?")


if __name__ == "__main__":
    unittest.main()
