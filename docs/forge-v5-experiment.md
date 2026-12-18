# Forge v5 experiment: narrow target + structured evidence

Status: Phase 0 done (dataset built, baselines tooling ready). v2 stays the
final model unless a v5 arm beats it by the margin below. Free Colab only.

> Dec 18 2026: this page is the experiment's own log, written before the arms
> were chosen. What the scanner ships is arm C, and the paper's headline is arm
> A at 0.7995. Read "final model" and "reported model" below as the state on the
> day they were written; [forge-source-detector.md](forge-source-detector.md)
> has the shipped detector.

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
3. Arm A, then B and C.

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

## Arm A result (raw code, project-disjoint split, seed 42)

Run on Dec 5, 2026 on a free Colab T4 with the code at tag `forge-v5-armA` (e7f0892).
Full recipe and what is not pinned: `docs/forge-v5-armA-reproduction.md`.

**The results JSON files were lost with the Colab runtime.** The figures below were read off
the notebook's printed output (the last cell cats both files) and typed in by hand.
No `results-armA-*.json` file exists anywhere. Do not cite one.

| split | rows scored | positives | skipped (>1024 tokens) | AUC (95% CI)              | precision@50 | best F1 (precision / recall) |
| ----- | ----------- | --------- | ---------------------- | ------------------------- | ------------ | ---------------------------- |
| test  | 2,125       | 1,057     | 39                     | 0.7995 (0.7794 to 0.8177) | 0.72         | 0.743 (0.693 / 0.801)        |
| val   | 1,059       | 522       | 23                     | 0.7777 (0.7486 to 0.8049) | 0.70         | 0.763 (0.686 / 0.858)        |

Training: 7,576 train rows, 7,405 usable, 171 skipped over 1024 tokens, 231 steps, 4,639 s
(about 77 min), seed 42. Loss started near 0.39 (3-step smoke test) and sat between about 0.18 and
0.45 per step late in the run (steps 164 to 193 printed); the last logged step read about 0.21.
Per-step loss is noisy, so no smoothed curve is claimed. No quota stop, no runtime restart.

Same split, same eval script, for comparison (v2 numbers were re-measured the same way):

| model                    | test AUC (95% CI)         | val AUC (95% CI)          | test p@50 | test best F1 |
| ------------------------ | ------------------------- | ------------------------- | --------- | ------------ |
| arm D (heuristics only)  | 0.529 (0.514 to 0.545)    | 0.516 (0.499 to 0.532)    | 0.60      | 0.667        |
| v2 (final model to date) | 0.669 (0.647 to 0.693)    | 0.653 (0.617 to 0.686)    | 0.60      | 0.686        |
| arm A (raw code)         | 0.7995 (0.7794 to 0.8177) | 0.7777 (0.7486 to 0.8049) | 0.72      | 0.743        |

Against the bar (best baseline + 0.05, CI lower bound above the baseline point estimate),
arm A clears it versus v2 on test and on val. One seed, one split. v2 is still the recorded
final model; whether arm A replaces it is the owner's decision. The two sets of numbers
stay separate.

## Arms B and C (evidence only, code plus evidence)

Evidence text comes from `snippetEvidence` (`packages/scanner/src/snippet-evidence.ts`): parameter
names, each sink call with its size-source class, whether the format is a literal, and the call's
source line, plus index and loop-exit reads. The function name is masked and the body is not
shown. Built once with `node scripts/forge_v5_evidence.mjs` into `datasets/forge-v5-evidence/`
(each row carries a SHA-1 of its code; training and eval refuse a split that does not match).
Bounds-check and buffer-origin facts are not extracted by the scanner at function level, so they
are not in the text. 82% of train rows have no risky call or read, so for them the evidence is only
the parameter names. That limits arm B by design.

Same rows as arm A: a row is kept or dropped by its code-only prompt length (1024 tokens), whatever
the arm's own prompt length. Same QLoRA recipe, seed 42. Arm C uses micro-batch 2 x accumulation 16
(effective batch still 32) because its prompts are longer. Notebook:
`scripts/forge_v5_armBC_colab.ipynb`, run from tag `forge-v5-armBC`.

### Arm B result (evidence only), Dec 5, 2026, free T4

Files: `docs/forge-v5-results/results-armB-{test,val}.json` (rebuilt from printed notebook output,
see the README there). Training: 7,576 train rows, 7,405 usable, 171 skipped, 231 steps, 1,370 s,
seed 42, loss about 0.33 to 0.35 throughout (0.47 at step 1, 0.33 at step 231). Adapter fingerprint
`1c2cbbedb4d61b280d85a968f367839f1d90f13363401f61e079e52fd3d31e70`; weights stayed in /content.

| split | rows scored | skipped | AUC (95% CI)              | precision@50 | best F1 (precision / recall) |
| ----- | ----------- | ------- | ------------------------- | ------------ | ---------------------------- |
| test  | 2,125       | 39      | 0.5531 (0.5284 to 0.5774) | 0.64         | 0.677 (0.521 / 0.968)        |
| val   | 1,059       | 23      | 0.6083 (0.5732 to 0.6417) | 0.62         | 0.663 (0.518 / 0.922)        |

> Superseded for the shipped numbers: arm A was retrained cleanly on Dec 10 2026
> with its adapter kept (`MyDrive/forge-v5/armA-clean`, fingerprint 6295346f...),
> giving test AUC 0.8018 (0.7815-0.8201), best F1 0.7501 at 0.125 and
> precision@50 0.76. The 0.7995 / 0.72 row above is the earlier run whose adapter
> was not saved; it is history, not the current arm A number.

Arm B is barely above arm D (0.529 on test) and well under v2 (0.669) and arm A (0.7995). Its best F1
is the flag-almost-everything value. The evidence text has little to say for most rows (82% have no
risky call), so this is the limit the plan predicted for an evidence-only model.

Note on the B and C notebook: the first version of the eval cells mixed shell variables into a
Python cell and failed. They were fixed in the live session, and the fix is in the repo notebook
after tag `forge-v5-armBC`. The `files.download` step hung in the cloud browser, so the zip was
never saved. Arm C's download step was removed.

### Arm C: first attempt lost, no result (Dec 5, 2026)

Arm C training reached step 153 of 231 (loss about 0.26 to 0.36, about 19 s/step, 2,977 s elapsed)
when Colab disconnected the runtime ("inactivity or reaching its maximum duration", about 95 minutes
after the session started, at 11:38 PM Cairo time, after arm B had already used the first 35
minutes of it). Everything in /content went with it: the arm C adapter, arm B's adapter and arm B's
original result files. No arm C number exists. Arm B's repo files stay marked as rebuilt from printed
output (the SHA-256 byte check was not possible after the disconnect). No quota message was shown.
