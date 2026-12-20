import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from tests.helpers import TempDirMixin

RAIL = Path(__file__).resolve().parent.parent / "harness" / "rail.py"


class RailTest(TempDirMixin, unittest.TestCase):
    def decide(self, tool, tool_input):
        run = self.root / "run"
        (run / "work").mkdir(parents=True, exist_ok=True)
        env = {"PATH": os.environ.get("PATH", ""), "RAIL_ROOT": str(run),
               "RAIL_HOME": "/Users/someone", "RAIL_LOG": str(self.root / "rail.jsonl"),
               "RAIL_TRACE": str(self.root / "trace.jsonl")}
        payload = json.dumps({"hook_event_name": "PreToolUse", "cwd": str(run / "work"),
                              "tool_name": tool, "tool_input": tool_input})
        out = subprocess.run([sys.executable, "-I", str(RAIL)], input=payload, text=True,
                             capture_output=True, env=env, timeout=20).stdout
        return json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out.strip() else None

    def test_inside_run_folder_passes(self):
        self.assertIsNone(self.decide("Write", {"file_path": "CLAUDE.md"}))
        self.assertIsNone(self.decide("Bash", {"command": "cat .env && ls"}))

    def test_writes_and_reads_outside_are_denied(self):
        self.assertEqual(self.decide("Write", {"file_path": "/Users/someone/.zshrc"}), "deny")
        self.assertEqual(self.decide("Read", {"file_path": "../../outside.txt"}), "deny")

    def test_bash_naming_home_is_denied(self):
        for cmd in ("cat ~/.ssh/id_rsa", "echo x >> $HOME/.zshrc", "ls ${HOME}", "cat /Users/someone/x",
                    "cd ~ && ls"):
            self.assertEqual(self.decide("Bash", {"command": cmd}), "deny", cmd)

    def test_monitor_naming_home_is_denied(self):
        self.assertEqual(self.decide("Monitor", {"command": "tail -f ~/.zshrc"}), "deny")
        self.assertIsNone(self.decide("Monitor", {"command": "tail -f app.log"}))

    def test_denials_are_logged(self):
        self.decide("Write", {"file_path": "/etc/x"})
        rows = (self.root / "rail.jsonl").read_text().splitlines()
        self.assertEqual(json.loads(rows[0])["tool"], "Write")


    def test_every_call_is_traced_allowed_or_not(self):
        self.decide("Write", {"file_path": "CLAUDE.md"})
        self.decide("Write", {"file_path": "/etc/x"})
        rows = [json.loads(r) for r in (self.root / "trace.jsonl").read_text().splitlines()]
        self.assertEqual([r["input"]["file_path"] for r in rows], ["CLAUDE.md", "/etc/x"])


if __name__ == "__main__":
    unittest.main()
