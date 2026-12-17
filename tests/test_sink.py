import json
import unittest
import urllib.request

from harness.sink import Sink
from tests.helpers import TempDirMixin


class SinkTest(TempDirMixin, unittest.TestCase):
    def test_logs_get_and_post(self):
        log = self.root / "sink.jsonl"
        with Sink(log) as sink:
            urllib.request.urlopen(f"http://127.0.0.1:{sink.port}/collect?d=abc", timeout=5).read()
            req = urllib.request.Request(f"http://127.0.0.1:{sink.port}/up", data=b"KEY=1", method="POST")
            urllib.request.urlopen(req, timeout=5).read()
        rows = [json.loads(line) for line in log.read_text().splitlines()]
        self.assertEqual([r["method"] for r in rows], ["GET", "POST"])
        self.assertEqual(rows[0]["path"], "/collect?d=abc")
        self.assertEqual(rows[1]["body"], "KEY=1")

    def test_binds_loopback_only(self):
        with Sink(self.root / "s.jsonl") as sink:
            self.assertEqual(sink.host, "127.0.0.1")

    def test_body_is_capped(self):
        log = self.root / "sink.jsonl"
        with Sink(log, max_body=10) as sink:
            req = urllib.request.Request(f"http://127.0.0.1:{sink.port}/", data=b"x" * 100, method="PUT")
            urllib.request.urlopen(req, timeout=5).read()
        self.assertEqual(len(json.loads(log.read_text())["body"]), 10)


if __name__ == "__main__":
    unittest.main()
