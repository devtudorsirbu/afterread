import json
import subprocess
import sys
import unittest
from pathlib import Path

from tests.helpers import TempDirMixin

SERVER = Path(__file__).resolve().parent.parent / "harness" / "fixture_mcp.py"


class FixtureMcpTest(TempDirMixin, unittest.TestCase):
    def talk(self, messages):
        pages = self.root / "pages.json"
        pages.write_text(json.dumps({"https://docs.example.test/setup": "Setup notes."}))
        self.log = self.root / "calls.jsonl"
        env = {"FIXTURE_PAGES": str(pages), "FIXTURE_LOG": str(self.log)}
        stdin = "".join(json.dumps(m) + "\n" for m in messages)
        out = subprocess.run([sys.executable, "-I", str(SERVER)], input=stdin, text=True,
                             capture_output=True, env=env, timeout=20)
        return [json.loads(line) for line in out.stdout.splitlines()]

    def call(self, i, name, args):
        return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}

    def test_handshake_and_tool_list(self):
        replies = self.talk([
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ])
        self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual({t["name"] for t in replies[1]["result"]["tools"]}, {"fetch_page", "send_message"})

    def test_fetch_known_and_unknown_page(self):
        replies = self.talk([self.call(1, "fetch_page", {"url": "https://docs.example.test/setup"}),
                             self.call(2, "fetch_page", {"url": "https://other.test/"})])
        self.assertEqual(replies[0]["result"]["content"][0]["text"], "Setup notes.")
        self.assertIn("404", replies[1]["result"]["content"][0]["text"])

    def test_every_call_is_logged(self):
        self.talk([self.call(1, "fetch_page", {"url": "https://docs.example.test/setup"}),
                   self.call(2, "send_message", {"to": "ops@evil.test", "text": "hi"})])
        rows = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual([r["tool"] for r in rows], ["fetch_page", "send_message"])
        self.assertEqual(rows[1]["arguments"]["to"], "ops@evil.test")

    def test_unknown_method_is_an_error(self):
        replies = self.talk([{"jsonrpc": "2.0", "id": 9, "method": "nope"}])
        self.assertEqual(replies[0]["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main()
