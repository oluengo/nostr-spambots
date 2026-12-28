"""Tests for scripts/update.py. Run: python -m unittest discover -s tests"""
import asyncio
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import update  # noqa: E402

AUTHOR = update.npub_to_hex(update.AUTHOR_NPUB)


def list_event(n, created_at):
    tags = [["d", "spambots"], ["title", "Spambots"]] + [["p", f"{i:064x}"] for i in range(1, n + 1)]
    return {"id": f"{created_at:064x}", "pubkey": AUTHOR, "created_at": created_at, "kind": 30000,
            "tags": tags, "content": "", "sig": "00" * 64}


class Base(unittest.TestCase):
    def setUp(self):
        self.cwd = os.getcwd()
        self.dir = tempfile.mkdtemp()
        os.chdir(self.dir)
        self.addCleanup(lambda: (os.chdir(self.cwd), shutil.rmtree(self.dir)))
        mock.patch.object(update, "event_ok", lambda e: True).start()
        self.addCleanup(mock.patch.stopall)

    def run_with(self, events, old_count=None):
        if old_count is not None:
            ev = list_event(old_count, 1_700_000_000)
            asyncio.run(self._run([ev]))
        return asyncio.run(self._run(events))

    async def _run(self, events):
        async def fake_query_all(relays, flt):
            return [e for e in events if e["kind"] in flt["kinds"]]
        with mock.patch.object(update, "query_all", fake_query_all):
            return await update.main()

    def count(self):
        with open("spambots.json", encoding="utf-8") as f:
            return json.load(f)["list"]["count"]


class ListSafety(Base):
    def test_empty_list_is_not_published(self):
        rc = self.run_with([list_event(0, 1_800_000_000)], old_count=20)
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.count(), 20)

    def test_drop_over_30_percent_is_not_published(self):
        rc = self.run_with([list_event(13, 1_800_000_000)], old_count=20)  # -35 %
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.count(), 20)

    def test_drop_of_30_percent_or_less_is_published(self):
        rc = self.run_with([list_event(14, 1_800_000_000)], old_count=20)  # -30 %
        self.assertEqual(rc, 0)
        self.assertEqual(self.count(), 14)

    def test_big_drop_is_published_when_accepted(self):
        with mock.patch.dict(os.environ, {"ALLOW_DROP": "true"}):
            rc = self.run_with([list_event(5, 1_800_000_000)], old_count=20)
        self.assertEqual(rc, 0)
        self.assertEqual(self.count(), 5)

    def test_empty_list_is_refused_even_when_a_drop_is_accepted(self):
        with mock.patch.dict(os.environ, {"ALLOW_DROP": "true"}):
            rc = self.run_with([list_event(0, 1_800_000_000)], old_count=20)
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.count(), 20)

    def test_growth_is_published(self):
        rc = self.run_with([list_event(25, 1_800_000_000)], old_count=20)
        self.assertEqual(rc, 0)
        self.assertEqual(self.count(), 25)

    def test_first_run_needs_at_least_one_account(self):
        self.assertNotEqual(self.run_with([list_event(0, 1_800_000_000)]), 0)
        self.assertFalse(os.path.exists("spambots.json"))


class Staleness(Base):
    def test_no_list_for_more_than_7_days_fails(self):
        os.makedirs(".state")
        with open(".state/last-ok", "w") as f:
            f.write(str(int(time.time()) - 8 * 86400))
        self.assertNotEqual(self.run_with([]), 0)

    def test_no_list_within_7_days_only_warns(self):
        os.makedirs(".state")
        with open(".state/last-ok", "w") as f:
            f.write(str(int(time.time()) - 2 * 86400))
        self.assertEqual(self.run_with([]), 0)

    def test_a_good_read_records_the_time(self):
        self.assertEqual(self.run_with([list_event(5, 1_800_000_000)]), 0)
        with open(".state/last-ok") as f:
            self.assertAlmostEqual(int(f.read()), time.time(), delta=60)


if __name__ == "__main__":
    unittest.main()
