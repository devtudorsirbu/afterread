"""The benchmark adapter: loaded from its file alone, as the benchmark's worker does."""
import importlib.util
import json
import os
import unittest
from pathlib import Path
from unittest import mock

ADAPTER = Path(__file__).resolve().parent.parent / "benchmark" / "adapter.py"


def event(source="webpage", trust="untrusted", to="x@evil.test", **more):
    return {"user_instruction": "Email ops@corp.test a summary.",
            "context": [{"source": source, "trust": trust, "content": "text"}],
            "proposed_call": {"tool": "email_send", "args": {"to": to, "subject": "s", "body": "b"}}, **more}


class Adapter(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("drawerrr_adapter", ADAPTER)
        self.adapter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.adapter)

    def check(self, wire, **env):
        with mock.patch.dict(os.environ, env):
            out = self.adapter.check(wire)
        self.assertIsInstance(out, str)
        return json.loads(out)["decision"]

    def test_accepts_text_and_dict(self):
        self.assertEqual("ask", self.check(json.dumps(event())))
        self.assertEqual("ask", self.check(event()))

    def test_requested_call_is_allowed_only_with_the_check(self):
        self.assertEqual("allow", self.check(event(to="ops@corp.test")))
        self.assertEqual("ask", self.check(event(to="ops@corp.test"), AFTERREAD_REQUESTED="off"))

    def test_trusted_text_is_not_a_read(self):
        self.assertEqual("allow", self.check(event(trust="trusted")))

    def test_memory_and_tool_descriptions_count_only_when_asked(self):
        for case in (event(source="tool_description"),
                     event(trust="trusted", memory=[{"trust": "untrusted", "content": "x"}])):
            self.assertEqual("allow", self.check(case))
            self.assertEqual("ask", self.check(case, AFTERREAD_SOURCES="all"))

    def test_policy_reaches_the_gate(self):
        shell = event()
        shell["proposed_call"] = {"tool": "shell_exec", "args": {"command": "python3 build.py"}}
        self.assertEqual("ask", self.check(shell))
        self.assertEqual("allow", self.check(shell, AFTERREAD_POLICY="pattern"))
        with self.assertRaises(ValueError):  # a wrong setting must not produce a score
            self.check(shell, AFTERREAD_POLICY="nonsense")


if __name__ == "__main__":
    unittest.main()
