# Forge v5 arm A: reproduction

Start from the git tag `forge-v5-armA` (commit e7f0892, the exact commit the notebook was
run from). The tag holds the code, not this document or the data files.

## Dataset

- Source: `claudios/DiverseVul` on Hugging Face, the auto-converted parquet
  `refs/convert/parquet/default/test/0000.parquet`. 165,246 rows. That ref is a moving
  branch, not a pinned revision.
- Built by `scripts/forge_v5_dataset.py --input dv.jsonl --out data` (seed 42 default;
  test fraction 0.2, val fraction 0.1, 1 negative per positive). The notebook does the
  parquet to JSONL conversion in its dataset cell (fields func, target, cwe, project,
  commit_id, hash, size, message).
- Split is by project and deterministic for the seed. Result: train 7,576 rows (244
  projects), val 1,082 (30), test 2,164 (108). Row ids look like `test-00000`.
- The split files are not committed. A local build of the same script gave these SHA-256
  values:
  - train.jsonl 682e32fba166484fc97859d82993712728ed59f508c2fd4ce6320e0ad9c71a99
  - val.jsonl 25a8a55aee5a719ad4b8383544a03e20bebe4b8319ae2ea9db2b00b02be1dddc
  - test.jsonl 87878ea15ee8e0da04f3cab746f6019b084cd4c3540490b3953af678deadc0ef
    These hashes are from the laptop-side build. The Colab-built files were not hashed;
    they matched on row counts (7,576 / 2,164 test and 1,059 + 23 scored/skipped on val).

## Prompt contract (v2)

`scripts/forge_source_server.py`: `SYSTEM_PROMPT`, `USER_TEMPLATE`, chat template of the
base model, suffix `vulnerable:`, score = logit of ` yes` at the last position. Same
code path in training (`forge_v5_train.py`) and eval (`forge_v5_eval.py`). Rows whose
prompt is over 1024 tokens are dropped from training and from the metric, never truncated.

## Hyperparameters

Base model `Qwen/Qwen2.5-Coder-1.5B-Instruct`, 4-bit nf4 with double quantization, fp16
compute. LoRA r=16, alpha 32, dropout 0, on q,k,v,o,gate,up,down projections. One epoch,
micro-batch 4 x accumulation 8 = effective batch 32, AdamW lr 2e-4, weight decay 0, 10
warmup steps then linear decay, gradient clip 1.0, loss on the answer tokens only (` yes` or
` no` plus the end token). Shuffle order from `random.Random(42)`. 231 steps. Bootstrap CI:
1,000 draws, seed 42, percentile.

## Exact run

Notebook `scripts/forge_v5_armA_colab.ipynb`, opened at
`https://colab.research.google.com/github/seif2222/VulnForge/blob/e7f089265086e463e9277b0b0e71e2236c5ded84/scripts/forge_v5_armA_colab.ipynb`.
Free T4 runtime, Python 3. Cells in order: clone and pip install, build data, 3-step smoke
test, full training, eval on test then val. Commands inside:

    pip install -q "peft>=0.21.2" "transformers>=5" accelerate bitsandbytes pyarrow
    python scripts/forge_v5_dataset.py --input /content/dv.jsonl --out /content/data
    python scripts/forge_v5_train.py --train /content/data/train.jsonl --out /content/armA
    python scripts/forge_v5_eval.py --input /content/data/test.jsonl --adapter /content/armA/adapter --device cuda --out /content/results-armA-test.json
    python scripts/forge_v5_eval.py --input /content/data/val.jsonl --adapter /content/armA/adapter --device cuda --out /content/results-armA-val.json

Timings: smoke test about 16 s/step; training 4,639 s for 231 steps; test and val evals
about 15 min together. Adapter fingerprint printed by the val eval:
`d8056d3e88a8df1cb16f52033586596448ff83846e2d64ca582b0b11b3d311a6` (the adapter itself was
not kept).

## Results

See "Arm A result" in `docs/forge-v5-experiment.md` (test AUC 0.7995, CI 0.7794 to 0.8177;
val AUC 0.7777, CI 0.7486 to 0.8049). The results JSON files were lost with the runtime.

## NOT pinned (a rerun can differ)

- Python package versions: `transformers>=5`, `peft>=0.21.2`, `accelerate`,
  `bitsandbytes`, `pyarrow` are unpinned; torch comes from the Colab base image. The
  versions in the original run were not recorded.
- Colab base image, CUDA and driver versions, and the GPU (a free T4 is assigned, not
  chosen).
- The Hugging Face parquet ref is a moving branch; the dataset could change upstream.
- GPU nondeterminism: fp16 autocast, 4-bit kernels and `sdpa` attention are not bitwise
  deterministic. Only the shuffle order is seeded; torch and CUDA seeds are not set. LoRA
  weight init is therefore not fixed. Expect AUC to move by some amount between reruns;
  one seed was run and the run-to-run spread is unmeasured.
- Training has no resume across a runtime loss in the Drive-free notebook (restarts at
  step 0).
- No weights were saved.

## Known quirk of the arm A run (small)

The 3-step smoke test and the full run used the same output folder (`/content/armA`), and the
smoke test saves a checkpoint at its last step. The full run's resume logic reads that state,
so it may have started from step 3 instead of step 0. Size of the effect: 3 of 231 steps (1.3%)
may have been the smoke test's steps instead of fresh ones, with the same learning-rate
schedule and data order. It is unlikely to matter next to the unpinned items above. Whether it
happened was not checked (the "resuming from step 3" line was not looked for). The B and C
notebook keeps its smoke tests in separate folders, so it does not have this quirk.
