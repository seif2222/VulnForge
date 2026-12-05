import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from forge_v5_train import (IGNORE, build_example, epoch_order, label_text, lr_at, pad_batch,
                            steps_per_epoch)


def test_prompt_is_masked_and_answer_learned():
    ex = build_example([1, 2, 3], [9], 7)
    assert ex["input_ids"] == [1, 2, 3, 9, 7]
    assert ex["labels"] == [IGNORE, IGNORE, IGNORE, 9, 7]


def test_label_text_matches_scoring_tokens():
    assert label_text({"target": 1}) == " yes"
    assert label_text({"target": 0}) == " no"


def test_pad_batch_pads_everything_to_the_longest():
    ids, labels, mask = pad_batch([build_example([1], [2], 3), build_example([1, 1, 1], [2], 3)], 0)
    assert [len(r) for r in ids] == [5, 5]
    assert mask[0] == [1, 1, 1, 0, 0]
    assert labels[0][3:] == [IGNORE, IGNORE]


def test_order_is_seeded_and_complete():
    assert epoch_order(10, 42) == epoch_order(10, 42)
    assert sorted(epoch_order(10, 42)) == list(range(10))
    assert epoch_order(10, 42) != epoch_order(10, 43)


def test_schedule():
    assert steps_per_epoch(7500, 32) == 234
    assert lr_at(0, 200) < lr_at(9, 200) == 2e-4
    assert lr_at(199, 200) < 2e-5
