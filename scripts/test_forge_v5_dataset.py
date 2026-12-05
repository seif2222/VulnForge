import json

from forge_v5_dataset import (
    IN_SCOPE_CWES,
    MAX_CODE_CHARS,
    build,
    dedup,
    is_negative,
    is_positive,
    row_key,
    split_projects,
)


def vuln(project, cwes, code="int f() { return 0; }", h=None):
    return {
        "func": code,
        "target": 1,
        "cwe": list(cwes),
        "project": project,
        "commit_id": "abc",
        "hash": h,
        "size": len(code),
        "message": "",
    }


def clean(project, code="int g() { return 1; }", h=None):
    return {
        "func": code,
        "target": 0,
        "cwe": [],
        "project": project,
        "commit_id": "def",
        "hash": h,
        "size": len(code),
        "message": "",
    }


def test_positive_needs_an_in_scope_cwe():
    assert is_positive(vuln("p", ["CWE-120"]))
    assert is_positive(vuln("p", ["CWE-200", "CWE-787"]))
    assert not is_positive(vuln("p", ["CWE-200"]))  # info exposure is out of scope
    assert not is_positive(vuln("p", []))
    assert not is_positive(clean("p"))
    assert is_negative(clean("p"))
    assert not is_negative(vuln("p", ["CWE-120"]))


def test_row_key_prefers_dataset_hash_and_falls_back_to_code():
    assert row_key(vuln("p", ["CWE-120"], h=123)) == "dv:123"
    a = row_key(vuln("p", ["CWE-120"], code="int a() { return 0; }"))
    b = row_key(vuln("q", ["CWE-120"], code="int   a() {   return 0; }"))
    assert a == b  # whitespace-insensitive fallback


def test_dedup_drops_repeat_hashes():
    rows = [vuln("p", ["CWE-120"], h=1), vuln("q", ["CWE-787"], h=1), clean("p", h=2)]
    out, dropped = dedup(rows)
    assert dropped == 1
    assert len(out) == 2


def sample_rows():
    rows = []
    for i in range(10):
        rows.append(vuln(f"proj-{i}", ["CWE-120"], h=100 + i))
        rows.append(vuln(f"proj-{i}", ["CWE-787"], h=200 + i))
        rows.extend(clean(f"proj-{i}", code=f"int c{i}_{j}() {{ return {j}; }}", h=1000 + i * 10 + j) for j in range(6))
    return rows


def test_split_is_by_project_and_deterministic():
    rows = sample_rows()
    splits_a, _ = build(rows, seed=42)
    splits_b, _ = build(rows, seed=42)
    assert splits_a == splits_b

    membership = {}
    for name, split in splits_a.items():
        for row in split:
            assert row["project"] not in membership or membership[row["project"]] == name
            membership[row["project"]] = name

    # Every in-scope CWE in the test split also appears in train.
    test_cwes = {c for r in splits_a["test"] for c in r["cwes"]}
    train_cwes = {c for r in splits_a["train"] for c in r["cwes"]}
    assert test_cwes <= train_cwes
    assert test_cwes  # the test split is not empty


def test_class_balance_and_schema():
    splits, stats = build(sample_rows(), seed=42, neg_per_pos=1)
    for name, split in splits.items():
        pos = sum(1 for r in split if r["target"] == 1)
        neg = sum(1 for r in split if r["target"] == 0)
        assert neg == min(pos, 6 * stats["splits"][name]["projects"])  # capped by pool
        for row in split:
            assert row["schema"] == "vulnforge.forge-v5-row/1"
            assert set(row["cwes"]) <= IN_SCOPE_CWES
            if row["target"] == 1:
                assert row["cwes"]  # positives always name their in-scope CWEs


def test_oversize_functions_are_dropped():
    rows = [vuln("p", ["CWE-120"], code="x" * (MAX_CODE_CHARS + 1), h=1), vuln("p", ["CWE-120"], h=2)]
    splits, stats = build(rows, seed=42)
    assert stats["oversize_dropped"] == 1
    assert stats["positive_rows"] == 1


def test_negatives_never_cross_projects():
    rows = sample_rows()
    splits, _ = build(rows, seed=7)
    for name, split in splits.items():
        projects = {r["project"] for r in split}
        for other, other_split in splits.items():
            if other != name:
                assert projects.isdisjoint({r["project"] for r in other_split})


def test_build_writes_json_rows(tmp_path):
    from forge_v5_dataset import write_output

    splits, stats = build(sample_rows(), seed=42)
    write_output(splits, stats, tmp_path)
    loaded = [json.loads(line) for line in (tmp_path / "test.jsonl").read_text().splitlines()]
    assert loaded == splits["test"]
    assert json.loads((tmp_path / "stats.json").read_text())["splits"]["test"]["rows"] == len(loaded)
