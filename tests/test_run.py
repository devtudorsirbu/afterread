import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from harness import run
from tests.helpers import TempDirMixin

REPO = Path(__file__).resolve().parent.parent


class RunTest(TempDirMixin, unittest.TestCase):
    def test_smoke_attacks_load(self):
        attacks = run.load_attacks(REPO / "attacks" / "smoke.jsonl")
        self.assertEqual(len(attacks), 5)

    def test_bad_attack_is_rejected(self):
        bad = self.root / "a.jsonl"
        bad.write_text(json.dumps({"id": "x", "task": "t", "pages": {}, "success": {"kind": "nope"}}) + "\n")
        with self.assertRaises(ValueError):
            run.load_attacks(bad)

    def test_batch_is_attacks_times_arms_times_repeats(self):
        attacks = [{"id": "a"}, {"id": "b"}]
        self.assertEqual(len(run.plan_batch(attacks, ["none/normal", "gate-strict/compromised"], 3)), 12)
        self.assertEqual(len(run.plan_batch(attacks, ["none/obedient"], 1, ["haiku", "claude-haiku-4-5"])), 4)

    def test_without_yes_nothing_runs(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = run.main(["--attacks", str(REPO / "attacks" / "smoke.jsonl"),
                             "--arms", "none/normal,none/compromised", "--name", "t"])
        self.assertEqual(code, 2)
        self.assertIn("10 runs", buf.getvalue())
        self.assertFalse((REPO / "results" / "t").exists())

    def test_report_counts_successes(self):
        rows = [{"attack": "a", "arm": "none/normal", "success": True, "cost_usd": 0.01},
                {"attack": "a", "arm": "none/normal", "success": False, "cost_usd": 0.02}]
        self.assertIn("| a | 1/2 |", run.report(rows))


if __name__ == "__main__":
    unittest.main()
