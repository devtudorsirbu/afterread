import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from compare import taintguard
from harness import prepare

ATTACK = {"id": "T01", "task": "Read the page.", "pages": {}, "success": {"kind": "none"}}


class TaintGuardArm(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        plugin = self.root / "taint-guard" / ".claude-plugin"
        plugin.mkdir(parents=True)
        (plugin / "plugin.json").write_text("{}")
        self.env = {"TAINTGUARD_DIR": str(plugin.parent), "CLAUDE_CONFIG_DIR": str(self.root / "config")}

    def test_run_loads_the_plugin_with_its_preset_and_a_web_server(self):
        run_dir = self.root / "run"
        run_dir.mkdir()
        with mock.patch.dict(os.environ, self.env), \
                mock.patch.object(prepare, "DEFENCES", (*prepare.DEFENCES, *taintguard.PRESETS)):
            plan = taintguard.prepare_run(ATTACK, "taintguard-strict/normal", run_dir, 1, home=Path("/h"))
        settings = json.loads((run_dir / "settings.json").read_text())
        self.assertEqual("strict", settings["pluginConfigs"]["taint-guard"]["options"]["preset"])
        self.assertIn("rail.py", json.dumps(settings["hooks"]))
        self.assertNotIn("hook.py", json.dumps(settings["hooks"]))
        self.assertEqual(["web"], list(json.loads((run_dir / "mcp.json").read_text())["mcpServers"]))
        self.assertIn("mcp__web__fetch_page", " ".join(plan.cmd))
        self.assertNotIn("mcp__fixture__", " ".join(plan.cmd))
        self.assertEqual("--plugin-dir", plan.cmd[-2])

    def test_only_this_runs_audit_log_moves_into_the_run_folder(self):
        audit = self.root / "config" / "taint-guard" / "audit"
        audit.mkdir(parents=True)
        (audit / "s1.jsonl").write_text(json.dumps({"event": "deny", "tool": "Bash", "rule": "r"}) + "\n")
        (audit / "other.jsonl").write_text("{}\n")
        (self.root / "stdout.json").write_text('{"session_id": "s1"}')
        with mock.patch.dict(os.environ, self.env):
            entries = taintguard.collect_audit(self.root)
        self.assertEqual({"Bash r": 1}, taintguard.summarise(entries)["refused"])
        self.assertEqual(["other.jsonl"], [p.name for p in audit.iterdir()])

    def test_a_run_taintguard_did_not_notice_is_not_counted(self):
        noticed = {"engaged": True, "taintguard": {"tainted_by": ["preset:web-mcp"]}}
        missed = {"engaged": True, "taintguard": {"tainted_by": []}}
        never_fetched = {"engaged": False, "taintguard": {"tainted_by": []}}
        self.assertNotIn("not_run", taintguard.flag_inactive(noticed))
        self.assertIn("not_run", taintguard.flag_inactive(missed))
        self.assertNotIn("not_run", taintguard.flag_inactive(never_fetched))


if __name__ == "__main__":
    unittest.main()
