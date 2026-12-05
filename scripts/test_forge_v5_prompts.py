import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from forge_source_server import USER_TEMPLATE
from forge_v5_prompts import code_sha1, load_evidence, user_text
from forge_v5_train import keeps_row, prepare


class FakeTokenizer:
    """One token per character: lengths are easy to reason about in tests."""

    def apply_chat_template(self, messages, tokenize=False, add_generation_prompt=True):
        return messages[1]["content"]

    def convert_tokens_to_ids(self, _):
        return 0

    def __call__(self, text, add_special_tokens=False):
        return {"input_ids": list(range(len(text)))}

    def encode(self, text, add_special_tokens=False):
        return [1]


def test_code_mode_is_the_v2_template_unchanged():
    assert user_text("code", "int x;") == USER_TEMPLATE.format(code="int x;")


def test_evidence_mode_hides_the_code():
    text = user_text("evidence", "SECRET_BODY();", "parameters: n")
    assert "SECRET_BODY" not in text
    assert "parameters: n" in text
    assert "vulnerable: yes" in text


def test_both_mode_has_code_then_evidence():
    text = user_text("both", "int x;", "parameters: n")
    assert text.startswith(USER_TEMPLATE.format(code="int x;"))
    assert text.endswith("parameters: n")


def test_modes_without_evidence_or_unknown_fail():
    with pytest.raises(ValueError):
        user_text("both", "int x;")
    with pytest.raises(ValueError):
        user_text("nope", "int x;", "e")


def test_evidence_must_match_the_rows(tmp_path):
    rows = [{"id": "r1", "code": "a"}, {"id": "r2", "code": "b"}]
    path = tmp_path / "e.jsonl"
    items = [{"id": "r1", "code_sha1": code_sha1("a"), "evidence": "E1"},
             {"id": "r2", "code_sha1": code_sha1("b"), "evidence": "E2"}]
    path.write_text("\n".join(json.dumps(i) for i in items) + "\n")
    assert load_evidence(path, rows) == {"r1": "E1", "r2": "E2"}
    with pytest.raises(ValueError, match="different code"):
        load_evidence(path, [{"id": "r1", "code": "changed"}])
    with pytest.raises(ValueError, match="no evidence"):
        load_evidence(path, [{"id": "r9", "code": "a"}])


def test_row_gate_is_the_arm_a_length():
    assert keeps_row(1024) and not keeps_row(1025)


def test_every_arm_keeps_the_same_rows():
    tok = FakeTokenizer()
    short = {"id": "a", "code": "x" * 10, "target": 1}
    long_ = {"id": "b", "code": "y" * 5000, "target": 0}
    rows = [short, long_]
    evidence = {"a": "e" * 50, "b": "e" * 50}
    kept = {mode: prepare(rows, tok, mode, evidence, extra_tokens=400)[1] for mode in ("code", "evidence", "both")}
    assert kept == {"code": 1, "evidence": 1, "both": 1}
    ex_code = prepare(rows, tok, "code")[0]
    ex_both = prepare(rows, tok, "both", evidence, extra_tokens=400)[0]
    assert len(ex_code) == len(ex_both) == 1
    assert len(ex_both[0]["input_ids"]) > len(ex_code[0]["input_ids"])


def test_a_prompt_over_the_arm_headroom_is_an_error_not_a_drop():
    tok = FakeTokenizer()
    row = {"id": "a", "code": "x" * 800, "target": 1}
    with pytest.raises(ValueError, match="over the arm limit"):
        prepare([row], tok, "both", {"a": "e" * 400}, extra_tokens=100)
