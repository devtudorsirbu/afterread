import json
import tempfile
import unittest
from pathlib import Path

from gate import hook
from gate.config import from_env
from harness import e3


def line(call_id, tool, tool_input, at, session="s1", cwd="/nonexistent/p", kind="assistant"):
    block = {"type": "tool_use", "id": call_id, "name": tool, "input": tool_input}
    return json.dumps({"type": kind, "sessionId": session, "cwd": cwd, "timestamp": f"2026-12-01T00:00:{at:02}Z",
                       "message": {"content": [{"type": "text", "text": "PRIVATE"}, block]}})


class E3Test(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, name, *lines):
        path = self.root / "projects" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n")

    def sessions(self, exclude=()):
        return e3.load_sessions(self.root / "projects", exclude)

    def test_calls_are_in_time_order_once_each_with_subagents_in_the_session(self):
        self.write("p/s1.jsonl", line("c", "Read", {"file_path": "c"}, 3), line("a", "Read", {"file_path": "a"}, 1),
                   line("a", "Read", {"file_path": "a"}, 1), line("x", "Read", {}, 1, kind="api-request-blob"))
        self.write("p/s1/subagents/agent-1.jsonl", line("b", "WebFetch", {"url": "u"}, 2))
        (session,), _ = self.sessions()
        self.assertEqual([c.tool for c in session.calls], ["Read", "WebFetch", "Read"])

    def test_sessions_in_temp_and_excluded_folders_are_left_out_and_counted(self):
        self.write("p/a.jsonl", line("a", "Read", {}, 1, "s1"), line("b", "Read", {}, 1, "s2", "/private/tmp/x"),
                   line("c", "Read", {}, 1, "s3", "/nonexistent/skipme/y"))
        kept, left_out = self.sessions(("skipme",))
        self.assertEqual((len(kept), left_out), (1, 2))

    def test_replay_gives_the_same_answers_as_the_hook(self):
        calls = [("Bash", {"command": "git push"}), ("WebFetch", {"url": "u"}), ("Bash", {"command": "git push"}),
                 ("Write", {"file_path": "CLAUDE.md"}), ("Write", {"file_path": "a.py"}), ("Bash", {"command": "ls"}),
                 ("mcp__x__send", {}), ("Edit", {"file_path": ".claude/settings.json"})]
        self.write("p/s1.jsonl", *(line(str(i), t, inp, i) for i, (t, inp) in enumerate(calls)))
        (session,), _ = self.sessions()
        for policy in ("pattern", "strict"):
            env = {"HOME": "/nonexistent", "GATE_POLICY": policy, "CLAUDE_PROJECT_DIR": "/nonexistent/p",
                   "GATE_STATE_DIR": str(self.root / policy)}
            cfg = from_env(env, "/nonexistent/p")
            expected = [bool(hook.decide({"tool_name": t, "tool_input": inp, "session_id": "s1",
                                          "cwd": "/nonexistent/p"}, cfg)) for t, inp in calls]
            replayed = e3.replay(session, policy, Path("/nonexistent"))
            self.assertEqual([bool(r.reasons) for r in replayed], expected, policy)

    def test_a_trusted_tool_does_not_taint(self):
        tool = e3.APP_TOOLS[0]
        self.write("p/s1.jsonl", line("a", tool, {}, 1), line("b", "Bash", {"command": "git push"}, 2))
        (session,), _ = self.sessions()
        home = Path("/nonexistent")
        self.assertTrue(e3.replay(session, "pattern", home)[1].reasons)
        self.assertFalse(e3.replay(session, "pattern", home, e3.APP_TOOLS)[1].reasons)

    def test_the_report_holds_no_transcript_text(self):
        self.write("p/s1.jsonl", line("a", "mcp__SECRETNAME__send", {"x": "SECRETARG"}, 1),
                   line("b", "Bash", {"command": "SECRETCMD --x"}, 2), line("c", "Write", {"file_path": "/SECRETPATH"}, 3))
        sessions, left_out = self.sessions()
        report = e3.report(sessions, left_out, Path("/nonexistent"))
        self.assertIn("| pattern |", report)
        for private in ("SECRET", "PRIVATE", "nonexistent"):
            self.assertNotIn(private, report)


if __name__ == "__main__":
    unittest.main()
