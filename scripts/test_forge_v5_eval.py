import json

import pytest

from forge_v5_eval import (
    best_f1,
    bootstrap_auc_ci,
    evaluate,
    load_rows,
    load_scores,
    precision_at_k,
    roc_auc,
)


def test_auc_perfect_reversed_and_tied():
    assert roc_auc([1, 1, 0, 0], [0.9, 0.8, 0.2, 0.1]) == 1.0
    assert roc_auc([1, 1, 0, 0], [0.1, 0.2, 0.8, 0.9]) == 0.0
    assert roc_auc([1, 0], [0.5, 0.5]) == 0.5  # ties are chance
    assert roc_auc([1, 1, 0, 0], [0.6, 0.4, 0.5, 0.3]) == 0.75


def test_auc_needs_both_classes():
    with pytest.raises(ValueError):
        roc_auc([1, 1], [0.9, 0.8])


def test_best_f1_finds_the_separating_threshold():
    labels = [1, 1, 0, 0]
    scores = [0.9, 0.8, 0.2, 0.1]
    result = best_f1(labels, scores)
    assert result["f1"] == 1.0
    assert 0.2 < result["threshold"] <= 0.8
    assert result["precision"] == 1.0 and result["recall"] == 1.0


def test_precision_at_k_ranks_first():
    labels = [1, 0, 1, 0, 0]
    scores = [0.9, 0.85, 0.1, 0.05, 0.01]
    assert precision_at_k(labels, scores, 2) == 0.5
    assert precision_at_k(labels, scores, 1) == 1.0
    assert precision_at_k(labels, scores, 0) == 0.0


def test_bootstrap_ci_brackets_a_clear_signal():
    labels = [1] * 50 + [0] * 50
    scores = [1.0 + i * 0.001 for i in range(50)] + [0.0 + i * 0.001 for i in range(50)]
    low, high = bootstrap_auc_ci(labels, scores, draws=200, seed=1)
    assert low > 0.9 and high <= 1.0


def test_evaluate_shape(tmp_path):
    labels = [1, 1, 0, 0]
    scores = [0.9, 0.7, 0.4, 0.2]
    result = evaluate(labels, scores, k=2, draws=100)
    assert result["rows"] == 4 and result["positives"] == 2
    assert result["auc"] == 1.0
    assert result["precision_at_2"] == 1.0
    assert result["best_f1"]["f1"] == 1.0
    assert len(result["auc_ci95"]) == 2


def test_load_rows_validates_schema(tmp_path):
    good = tmp_path / "good.jsonl"
    good.write_text(
        json.dumps({"schema": "vulnforge.forge-v5-row/1", "id": "x", "project": "p",
                    "code": "int f();", "target": 1, "cwes": ["CWE-120"]}) + "\n"
    )
    assert len(load_rows(good)) == 1

    bad = tmp_path / "bad.jsonl"
    bad.write_text(json.dumps({"schema": "other"}) + "\n")
    with pytest.raises(ValueError):
        load_rows(bad)

    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    with pytest.raises(ValueError):
        load_rows(empty)


def test_load_scores_matches_rows_and_rejects_gaps(tmp_path):
    rows = [{"id": "a"}, {"id": "b"}]
    path = tmp_path / "s.jsonl"
    path.write_text(json.dumps({"id": "b", "score": 2}) + "\n" + json.dumps({"id": "a", "score": 1.5}) + "\n")
    assert load_scores(path, rows) == [1.5, 2.0]
    path.write_text(json.dumps({"id": "a", "score": 1}) + "\n")
    with pytest.raises(ValueError):
        load_scores(path, rows)
