# Forge v5 experiment: narrow target + structured evidence

Status: Phase 0 done (dataset built, baselines tooling ready). v2 stays the
final model unless a v5 arm beats it by the margin below. Free Colab only.

## Why

v3/v4 trained on "is this function vulnerable, yes/no" and landed at chance
(v4 test AUC 0.528). The v2 eval (AUC 0.703) used a random row split, so
functions from the same project appeared on both sides; the number is
optimistic. This experiment changes two things:

1. **Narrower target.** Only the CWE classes the scanner flags:
   CWE-119, 120, 121, 122, 125, 126, 127, 134, 190, 416, 787. Positives are
   DiverseVul rows with `target=1` and one of those CWEs; negatives are
   `target=0` rows from the same projects. No hand-labelling.
2. **Structured evidence.** Instead of raw C only, arms B/C feed the facts the
   scanner already extracts (sink kind, size-source class, bounds check,
   buffer origin, format literal) from `packages/scanner/src/sink-evidence.ts`.

## The bar

Cross-project split: a project lands entirely in train, val or test. v2 is
re-measured on this test split with `scripts/forge_v5_eval.py` (same prompt
contract as the source service). A v5 arm wins only if its AUC beats the best
baseline by at least 0.05 AND the bootstrap 95% CI lower bound clears that
baseline's point estimate. Anything smaller is reported as noise.

Baselines: arm D (the ranker's own weights as a scorer, no model), arm A
(raw code, v2 recipe on the new target), then arms B (evidence only) and
C (code + evidence).

## Dataset (built Dec 5, 2026, seed 42)

Source: `claudios/DiverseVul` parquet, 165,246 rows. 13,449 functions over the
service's 3,500-char contract dropped; 8,929 vulnerable rows fall outside the
in-scope CWEs and are excluded. Result: 5,411 positives, balanced 1:1 with
negatives from the same projects.

| split | rows  | pos / neg     | projects |
| ----- | ----- | ------------- | -------- |
| train | 7,576 | 3,788 / 3,788 | 244      |
| val   | 1,082 | 541 / 541     | 30       |
| test  | 2,164 | 1,082 / 1,082 | 108      |

Every in-scope CWE present in test also appears in train. Known skews to
report honestly: CWE-134 has 16 train rows (64 in test); CWE-121/126 have
single-digit counts. Negatives come only from projects that also have
positives (382 of 796 projects), which keeps the split strict but narrows the
negative pool.

Rebuild:

    python scripts/forge_v5_dataset.py --input diversevul.jsonl --out datasets/forge-v5

## Run order

1. `scripts/forge_v5_colab.ipynb` on a free Colab T4: re-measure v2 on
   test/val. That number is the bar.
2. Arm D (no GPU): score test rows with the ranker's weights.
3. Arm A, then B and C, with Drive checkpoints every 200 steps.

Metrics per run: AUC with bootstrap 95% CI, best F1 with its threshold,
precision@50. If no arm clears the bar, that is the result and v2 stays final.

## Arm D result (heuristics alone, no model)

Scores: `node scripts/forge_v5_armd.mjs <split>.jsonl <scores>.jsonl`, then
`python scripts/forge_v5_eval.py --input <split>.jsonl --scores <scores>.jsonl --out result.json`.

| split | AUC (95% CI)           | precision@50 |
| ----- | ---------------------- | ------------ |
| test  | 0.529 (0.514 to 0.545) | 0.60         |
| val   | 0.516 (0.499 to 0.532) | 0.58         |

Best F1 is the flag-everything value (0.667). 85% of test rows score 0, so the ranker
weights carry little signal at function level on this dataset. Bar for the model: AUC at
least 0.579 on test with CI lower bound above the best baseline point estimate.

## Arm A (raw code) training

`scripts/forge_v5_armA_colab.ipynb` runs `scripts/forge_v5_train.py`: QLoRA r=16 (alpha 32), one epoch over the
train split, effective batch 32, lr 2e-4 linear decay, v2 prompt contract, loss on the answer tokens only.
Rows over 1024 tokens leave training and eval the same way. No Drive: checkpoints and results stay in /content; results JSON prints at the end.
