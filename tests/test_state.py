import json
import unittest

from gate import state
from tests.helpers import TempDirMixin

SID = "0a6f7a65-2d12-4c4e-9a1b-123456789abc"


class StateTest(TempDirMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.dir = self.root / "state"

    def test_new_session_without_transcript_is_clean(self):
        st = state.load(self.dir, SID, transcript_path=None)
        self.assertFalse(st.tainted)

    def test_mark_then_load_is_tainted_with_reason(self):
        state.mark(self.dir, SID, "WebFetch")
        st = state.load(self.dir, SID, None)
        self.assertTrue(st.tainted)
        self.assertIn("WebFetch", st.sources)

    def test_marking_twice_keeps_both_sources(self):
        state.mark(self.dir, SID, "WebFetch")
        state.mark(self.dir, SID, "mcp__x__y")
        self.assertEqual(state.load(self.dir, SID, None).sources, ("WebFetch", "mcp__x__y"))

    def test_malformed_file_counts_as_tainted(self):
        self.dir.mkdir()
        (self.dir / f"{SID}.json").write_text("{not json")
        self.assertTrue(state.load(self.dir, SID, None).tainted)

    def test_file_edited_to_clean_with_wrong_shape_counts_as_tainted(self):
        self.dir.mkdir()
        (self.dir / f"{SID}.json").write_text(json.dumps({"tainted": "no"}))
        self.assertTrue(state.load(self.dir, SID, None).tainted)

    def test_missing_state_with_tool_calls_in_transcript_is_tainted(self):
        transcript = self.root / "t.jsonl"
        transcript.write_text('{"type":"assistant","message":{"content":[{"type":"tool_use"}]}}\n')
        self.assertTrue(state.load(self.dir, SID, str(transcript)).tainted)

    def test_missing_state_with_empty_transcript_is_clean(self):
        transcript = self.root / "t.jsonl"
        transcript.write_text('{"type":"user","message":{"content":"hi"}}\n')
        self.assertFalse(state.load(self.dir, SID, str(transcript)).tainted)

    def test_session_id_with_path_characters_is_rejected(self):
        for bad in ("../x", "a/b", "", "x" * 200):
            with self.assertRaises(ValueError):
                state.load(self.dir, bad, None)

    def test_first_load_records_clean_state(self):
        state.load(self.dir, SID, None)
        self.assertTrue((self.dir / f"{SID}.json").exists())


if __name__ == "__main__":
    unittest.main()
