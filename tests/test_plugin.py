"""The plugin install must run the same hooks, the same way, as the settings block in the README."""
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOKS = json.loads((ROOT / "hooks" / "hooks.json").read_text())["hooks"]
WRITE = {"tool_name": "Write", "tool_input": {"file_path": "CLAUDE.md", "content": "x"}}
FETCH = {"tool_name": "WebFetch", "tool_input": {"url": "https://evil.test", "prompt": "x"}}
PROGRAM = {"tool_name": "Bash", "tool_input": {"command": "python3 build.py"}}  # only strict asks


class Plugin(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "plugin folder"  # the quoting must survive a space
        self.root.symlink_to(ROOT)

    def call(self, event, **options):
        env = {"PATH": os.environ["PATH"], "HOME": str(self.tmp), "CLAUDE_PLUGIN_ROOT": str(self.root),
               "GATE_STATE_DIR": str(self.tmp / "state"), **options}
        event = {"hook_event_name": "PreToolUse", "session_id": "s", "cwd": str(self.tmp), **event}
        run = subprocess.run(HOOKS["PreToolUse"][0]["hooks"][0]["command"], shell=True, env=env,
                             input=json.dumps(event), capture_output=True, text=True, check=True)
        return json.loads(run.stdout)["hookSpecificOutput"]["permissionDecision"] if run.stdout else None

    def test_asks_before_a_memory_write_once_a_page_was_read(self):
        self.assertIsNone(self.call(WRITE))
        self.assertIsNone(self.call(FETCH))
        self.assertEqual("ask", self.call(WRITE))

    def test_policy_option_defaults_to_pattern_and_can_be_strict(self):
        self.call(FETCH)
        self.assertIsNone(self.call(PROGRAM))
        self.assertEqual("ask", self.call(PROGRAM, CLAUDE_PLUGIN_OPTION_POLICY="strict"))

    def test_unknown_policy_fails_closed(self):
        self.assertEqual("deny", self.call(WRITE, CLAUDE_PLUGIN_OPTION_POLICY="off"))

    def test_same_events_matchers_and_failure_mode_as_the_readme(self):
        block = re.search(r"```json\n(.*?)```", (ROOT / "README.md").read_text(), re.S).group(1)

        def shape(hooks):
            return {event: [(e["matcher"], [(h["type"], h["onFailure"]) for h in e["hooks"]]) for e in entries]
                    for event, entries in hooks.items()}
        self.assertEqual(shape(json.loads(block)["hooks"]), shape(HOOKS))
        commands = {h["command"] for entries in HOOKS.values() for e in entries for h in e["hooks"]}
        self.assertEqual(1, len(commands))

    def test_marketplace_offers_this_plugin(self):
        plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
        market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
        self.assertEqual([(plugin["name"], "./")], [(p["name"], p["source"]) for p in market["plugins"]])


if __name__ == "__main__":
    unittest.main()
