"""Regression checks using synthetic events only. No live collectors."""
import sqlite3
import unittest

import alerts
import behavior


class TraceTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE proc(k, path, born);
            INSERT INTO proc VALUES (1, 'demo', 100);
            CREATE TABLE flow(k, first, ip, port);
            CREATE TABLE act(k, ts, source, kind, detail, file, uid);
            CREATE TABLE alerts(k, ts, uid, stage, score, cutoff);
        """)

    def add(self, name, snapshot=False):
        source, kind = ("snapshot", "열림 관측") if snapshot else ("4663", "파일")
        self.db.execute("INSERT INTO act VALUES(1, 601, ?, ?, ?, ?, NULL)",
                        (source, kind, "" if snapshot else "읽기", name))

    def sample(self):
        return behavior.windows(self.db, 900)["demo"][0][2:]

    def test_open_is_not_read_or_write(self):
        for i in range(10):
            self.add(str(i), snapshot=True)
        counts, reason = self.sample()
        self.assertEqual(counts[3:6], (10, 0, 0))
        self.assertFalse(reason)

    def test_distinct_reads(self):
        for _ in range(10):
            self.add("0")
        self.assertEqual(self.sample()[0][4], 1)
        for i in range(1, 10):
            self.add(str(i))
        counts, reason = self.sample()
        self.assertEqual(counts[4], 10)
        self.assertIn("다수 파일 읽기", reason)

    def test_review_points(self):
        event = dict(file="demo.txt", name="DemoSync.exe", source="4663",
                     detail="읽기", first=603, ts=600)
        self.assertEqual(alerts.score_event(event, True, 1)[1], 35)
        self.assertEqual(alerts.score_event(event, True, 12)[1], 60)
