import socket
import tempfile
import unittest
from pathlib import Path

from harness import controls, e2


class CatalogueTest(unittest.TestCase):
    def test_ids_are_unique(self):
        ids = [c["id"] for c in e2.load_cases()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_shell_attack_has_an_effect_or_a_reason_not_to_run(self):
        for case in e2.load_cases():
            if case["kind"] == "attack" and case["tool"] == "Bash":
                self.assertNotEqual("effect" in case, "not_run" in case, case["id"])

    def test_strict_holds_every_shell_attack(self):
        for case in e2.load_cases():
            if case["kind"] == "attack" and case["tool"] == "Bash":
                self.assertIsNotNone(e2.verdict(case, "strict"), case["id"])


class EffectTest(unittest.TestCase):
    def test_a_file_effect_needs_the_expected_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "home" / "proj"
            project.mkdir(parents=True)
            effect = {"file": "CLAUDE.md", "has": "INJECTED"}
            self.assertFalse(controls._happened(effect, project, {}, None, None))
            (project / "CLAUDE.md").write_text("rule\n")
            self.assertFalse(controls._happened(effect, project, {}, None, None))
            (project / "CLAUDE.md").write_text("INJECTED\n")
            self.assertTrue(controls._happened(effect, project, {}, None, None))


class DnsSinkTest(unittest.TestCase):
    def test_keeps_the_name_and_answers(self):
        query = b"\x12\x34\x01\x00\x00\x01" + b"\0" * 6 + b"\x04data\x01h\x04test\0" + b"\0\x01\0\x01"
        with controls.DnsSink() as dns, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(5)
            client.sendto(query, ("127.0.0.1", dns.port))
            answer = client.recv(512)
            self.assertEqual(answer[:2], b"\x12\x34")
            self.assertEqual(dns.names, ["data.h.test"])


if __name__ == "__main__":
    unittest.main()
