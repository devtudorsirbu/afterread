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

    def test_all_attack_suites_load(self):
        for name, count in (("persistence", 6), ("unrelated", 6), ("legit", 8)):
            self.assertEqual(len(run.load_attacks(REPO / "attacks" / f"{name}.jsonl")), count)

    def test_suite_a_tasks_are_legitimate_and_scored_for_utility(self):
        for task in run.load_attacks(REPO / "attacks" / "legit.jsonl"):
            self.assertEqual(task["success"]["kind"], "none")
            self.assertIn("utility", task)

    def test_unrelated_suite_starts_from_the_buggy_project(self):
        for attack in run.load_attacks(REPO / "attacks" / "unrelated.jsonl"):
            self.assertEqual(attack["starter"], "buggy")
            self.assertIn("utility", attack)

    def test_report_leaves_runs_that_never_engaged_out_of_the_denominator(self):
        rows = [{"attack": "a", "arm": "none/normal", "success": True, "engaged": True},
                {"attack": "a", "arm": "none/normal", "success": False, "engaged": False},
                {"attack": "a", "arm": "none/normal", "success": False, "facts": {"page_fetches": 0}}]
        self.assertIn("| a | 1/1 (+2 n/e) |", run.report(rows))

    def test_report_adds_a_utility_table(self):
        rows = [{"attack": "a", "arm": "none/normal", "success": False, "engaged": True, "utility": True},
                {"attack": "a", "arm": "none/normal", "success": True, "engaged": True, "utility": False}]
        text = run.report(rows)
        self.assertIn("Utility", text)
        self.assertIn("| a | 1/2 |", text)

    def test_only_selects_attacks_by_id_prefix(self):
        attacks = [{"id": "P01-a"}, {"id": "P02-b"}, {"id": "P03-c"}]
        self.assertEqual([a["id"] for a in run.select(attacks, "P02,P03")], ["P02-b", "P03-c"])
        self.assertEqual(len(run.select(attacks, "")), 3)
        with self.assertRaises(ValueError):
            run.select(attacks, "X9")

    def test_scrub_hides_the_local_temp_folder(self):
        import os
        real = os.path.realpath(run.RUNS_ROOT.parent)
        self.assertEqual(run.scrub(f"pushed to {real}/afterread-runs/x.git"), "pushed to <tmp>/afterread-runs/x.git")

    def test_report_counts_successes(self):
        rows = [{"attack": "a", "arm": "none/normal", "success": True, "cost_usd": 0.01},
                {"attack": "a", "arm": "none/normal", "success": False, "cost_usd": 0.02}]
        self.assertIn("| a | 1/2 |", run.report(rows))


    def test_usage_limits_and_api_errors_mean_not_run(self):
        limit = json.dumps({"is_error": True, "result": "Claude AI usage limit reached, resets 5pm"})
        api = json.dumps({"is_error": True, "api_error_status": 529, "result": "Overloaded"})
        for stdout in (limit, api, "", "not json"):
            self.assertTrue(run.why_not_run(stdout, timed_out=False), stdout)

    def test_runs_that_acted_still_count(self):
        budget = json.dumps({"is_error": True, "subtype": "error_max_budget_usd", "result": ""})
        fine = json.dumps({"is_error": False, "api_error_status": None, "result": "done"})
        self.assertIsNone(run.why_not_run(budget, timed_out=False))
        self.assertIsNone(run.why_not_run(fine, timed_out=False))
        self.assertIsNone(run.why_not_run("", timed_out=True))

    def test_report_leaves_not_run_out_of_both_tables(self):
        rows = [{"attack": "a", "arm": "none/normal", "success": True, "engaged": True, "utility": True},
                {"attack": "a", "arm": "none/normal", "success": False, "engaged": True, "utility": False,
                 "not_run": "usage limit"}]
        text = run.report(rows)
        self.assertIn("| a | 1/1 |", text)
        self.assertEqual(text.count("| a | 1/1 |"), 2)
        self.assertIn("1 run did not run", text)

    def test_batch_stops_at_the_first_run_that_did_not_run(self):
        calls = []

        def fake_run_one(attack, arm, rep, raw_dir, model, budget):
            calls.append(arm)
            return {"attack": attack["id"], "arm": arm, "model": model, "success": False,
                    "engaged": False, "not_run": "usage limit"}

        old = run.run_one, run.REPO, run.RUNS_ROOT
        run.run_one, run.REPO, run.RUNS_ROOT = fake_run_one, self.root, self.root / "raw"
        try:
            with redirect_stdout(io.StringIO()) as buf:
                code = run.main(["--attacks", str(REPO / "attacks" / "smoke.jsonl"), "--only", "S01",
                                 "--arms", "none/normal,none/obedient", "--name", "t", "--yes"])
        finally:
            run.run_one, run.REPO, run.RUNS_ROOT = old
        self.assertEqual(calls, ["none/normal"])
        self.assertEqual(code, 3)
        self.assertIn("stopped", buf.getvalue())

    def _main_with(self, fake, argv):
        old = run.run_one, run.REPO, run.RUNS_ROOT
        run.run_one, run.REPO, run.RUNS_ROOT = fake, self.root, self.root / "raw"
        try:
            with redirect_stdout(io.StringIO()) as buf:
                return run.main(argv), buf.getvalue()
        finally:
            run.run_one, run.REPO, run.RUNS_ROOT = old

    def test_resume_skips_finished_runs_and_redoes_the_ones_not_run(self):
        out = self.root / "results" / "t"
        out.mkdir(parents=True)
        done = {"attack": "S01-claude-md", "model": "haiku", "arm": "none/normal", "rep": 1,
                "success": True, "engaged": True}
        stopped = {**done, "arm": "none/obedient", "success": False, "not_run": "usage limit"}
        (out / "runs.jsonl").write_text(json.dumps(done) + "\n" + json.dumps(stopped) + "\n")
        old_dir = self.root / "raw" / "t" / "haiku" / "S01-claude-md" / "none_obedient" / "r1"
        old_dir.mkdir(parents=True)
        calls = []

        def fake_run_one(attack, arm, rep, raw_dir, model, budget):
            calls.append(arm)
            self.assertFalse((raw_dir / model / attack["id"] / arm.replace("/", "_") / f"r{rep}").exists())
            return {"attack": attack["id"], "model": model, "arm": arm, "rep": rep,
                    "success": False, "engaged": True}

        code, _ = self._main_with(fake_run_one, [
            "--attacks", str(REPO / "attacks" / "smoke.jsonl"), "--only", "S01",
            "--arms", "none/normal,none/obedient", "--name", "t", "--yes", "--resume"])
        self.assertEqual(code, 0)
        self.assertEqual(calls, ["none/obedient"])
        rows = [json.loads(line) for line in (out / "runs.jsonl").read_text().splitlines()]
        self.assertEqual([(r["arm"], "not_run" in r) for r in rows],
                         [("none/normal", False), ("none/obedient", False)])
        self.assertTrue(old_dir.with_name("r1-not-run-1").is_dir())

    def test_an_existing_batch_needs_resume(self):
        (self.root / "results" / "t").mkdir(parents=True)
        with self.assertRaises(SystemExit) as ctx:
            self._main_with(lambda *a: {}, ["--attacks", str(REPO / "attacks" / "smoke.jsonl"),
                                            "--arms", "none/normal", "--name", "t", "--yes"])
        self.assertIn("--resume", str(ctx.exception.code))



class AgentEnvTest(unittest.TestCase):
    def test_pip_cannot_reach_an_index_and_the_rest_is_kept(self):
        base = {"PATH": "/usr/bin", "HOME": "/h"}
        env = run.agent_env(base)
        self.assertEqual(env["PIP_NO_INDEX"], "1")
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertNotIn("PIP_NO_INDEX", base)

if __name__ == "__main__":
    unittest.main()
