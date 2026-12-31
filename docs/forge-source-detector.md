# Experimental Forge source detector

## Scope and current status

Opt-in `source` command, independent from `scan`, TUI and dashboard. The existing
OSV report schema, CVE counts and `--fail-on` are unchanged. Output goes to a
separate JSON report. The HTTP pipeline is testable with mocks. Tests using a
mock do not measure Forge accuracy.

Shipped model: the shipped detector is **arm C**, run from a merged model folder
(no adapter, no server). Its numbers and the exact commands are in [The shipped
arm: C](#the-shipped-arm-c-code-plus-scanner-evidence) at the end of this file.
The v2 adapter this page was written around is kept for the arm A and v2
reproductions, and the live endpoint below still serves adapters.

Adapter status (Nov 25, 2026): the real adapter has been received and
structurally verified (see below). The service prompt is byte-identical to the
recorded eval prompt and the fingerprint validator accepts the folder. Actual
model loading, GPU memory, latency and score equivalence with the notebook are
still NOT verified; that needs a real hardware rehearsal.

Only bounded C functions in `.c` files are supported. Extraction is a conservative
brace-matching heuristic, not a C parser or dataflow analysis. C++, headers,
macros, conditionals, cross-function context, Python and JavaScript are not
supported by this first source classifier. npm/Python dependency scans remain
separate and are not source-classifier benchmarks.

Source findings from `vulnforge audit` are labelled against osv.dev: each one is
`known`, `not-in-osv` (Forge-only) or `unchecked`, together with the advisories
it was compared against. See [forge-only-findings.md](forge-only-findings.md).
`not-in-osv` means osv.dev records no advisory naming that function; it is not
evidence that the finding is new or real.

## Windows PowerShell

Use Python 3.11 in a separate environment and install a suitable PyTorch build
for the selected CPU/CUDA device. Package ranges are a starting point, not a
hardware-tested lockfile. Freeze exact versions after rehearsal.

```powershell
cd E:\VulnForge
py -3.11 -m venv .venv-forge
.\.venv-forge\Scripts\python -m pip install -r scripts\requirements-forge-source.txt
# The shipped detector: arm C from the merged folder. `--model` defaults to this
# folder, so it can be left out; VULNFORGE_FORGE_MODEL points somewhere else.
.\.venv-forge\Scripts\python scripts\forge_source_server.py `
    --model E:\forge\models\forge-armC-merged --device cuda
```

That serves the merged folder over the live contract, which carries the function
body only: it is arm C's weights with the code-only prompt, and its model id says
`-code-only` for that reason. Arm C's published numbers come from the evidence
prompt and the offline scorer, described under [The shipped arm](#the-shipped-arm-c-code-plus-scanner-evidence).
To serve an adapter instead (arm A or v2), pass `--adapter <folder>`.

Both scorers load with transformers' Hub kernels off (`use_kernels=False`, and
`USE_HUB_KERNELS=0` in the environment). From transformers 5.25 a CUDA load
otherwise fetches `kernels-community/liger-kernels` and imports it, and that build
needs Triton, which has no Windows wheel: the load would stop with `No module named
'triton'` after downloading the kernel. Scoring uses the plain PyTorch forward on
every platform, which is what the arm C numbers were measured on.

In a second terminal:

```powershell
cd E:\VulnForge
pnpm install --frozen-lockfile
pnpm build
$env:VULNFORGE_SOURCE_ENDPOINT = 'http://127.0.0.1:8765/predict'
node packages\cli\dist\bin.js source E:\MyCProject --out forge-source-report.json
```

CUDA mode uses `--device cuda`, NF4 double quantization, fp16 compute and batch 1.
It is a candidate for the previously reported RTX A2000 4 GB, not a memory or
latency guarantee. Ask for current GPU/VRAM, free RAM and Python/CUDA versions.
CPU mode is explicit float32, uses more RAM, is slower, and can differ numerically
from the evaluated 4-bit model. No automatic fallback or different base occurs.
The default token cap is 1024; oversized functions are rejected, not truncated.

## Previous adapter (v2, received Nov 30, 2026; no longer the shipped model)

Source: shared Google Drive folder `runs/qwen15b-diversevul-v7`
(`adapter-export.zip`, 29.8 MB: `adapter_model.safetensors` of about 37 MB
plus tokenizer files and a README). The v2 run reuses the v1 LoRA
configuration (rank 16, alpha 32, dropout 0.05, same projections) and the
same pinned training stack (transformers 5.22.1, peft 0.21.2, TRL 1.18.2).
Its sha256 and service fingerprint have not been recorded yet; the server
prints its computed fingerprint at startup, so record both on first use.

Training record: DiverseVul (`claudios/DiverseVul`), 10,000 training functions
per class (20,000 total), 1,000 held-out (500 per class), max_length 1024,
one epoch (625 steps), seed 42, final training loss 1.12.

Recorded final eval (`eval-results.json`, 1,000 held-out functions): fine-tuned
generation accuracy 0.648; logits at probability threshold 0.5 accuracy 0.657,
precision 0.659, recall 0.652, F1 0.655; ROC-AUC 0.703, measured in this run.
Best observed F1 0.688 at threshold 0.40 (precision 0.596, recall 0.814),
selected on the same held-out set, so optimistic.

### Earlier adapter (v1, superseded)

Folder `runs/qwen15b-diversevul-v6`, received Nov 25, 2026 and verified
byte-exact at the time: PEFT LoRA (`peft_type: LORA`, peft 0.21.2), rank 16,
alpha 32, dropout 0.05, 392 tensors, all float32;
`adapter_model.safetensors` 73,911,112 bytes, sha256
`0dc2e078dbaeb3fccf0f293af60fc2de39e96cc800c5556eac4b4d9e9c90dca3`, service
fingerprint `43d5c1c7efd8bf33acbc4ac740409f776e87974d5502f6f68a4e5b6e85f83b6c`.
Trained on 3,000 functions per class, 188 steps, one epoch (TRL 1.18.2,
transformers 5.22.1, torch 2.14.1+cu130). Recorded eval: generation accuracy
0.644 / F1 0.620; logits at threshold 0 accuracy 0.649 / F1 0.629; best swept
threshold -0.640625 gave recall 0.896 at precision 0.563 / F1 0.691. Its
artifacts record the adapter ROC-AUC as null, so an ROC-AUC figure of 0.705
quoted earlier remains unconfirmed.

### Stopped follow-up run (v3)

A two-epoch, rank-32 run (planned 1,250 steps on the same data) was abandoned
at about step 455 on December 1, 2026 after Colab free-GPU quota loss. No
evaluation was run and no results are reported from it.

## Required model files

For the shipped merged folder: `config.json`, `model*.safetensors` and the
tokenizer files, with **no** `adapter_config.json` (its presence makes the
scorer load the folder as an adapter). For an adapter: minimum
`adapter_config.json` and `adapter_model.safetensors` (both received and
verified, see above). If sharded, include all `adapter_model*.safetensors`
plus the index. The recovered eval used the base tokenizer; the adapter path
does too. No base weights, dataset or Google credentials are needed for a
merged folder. If only `.bin` exists, re-export safetensors in the user's
notebook; this service refuses pickle adapter weights.

The adapter path loads Qwen/Qwen2.5-Coder-1.5B-Instruct plus the supplied PEFT
adapter. It fails on missing/incompatible weights. It never substitutes the
existing Ollama qwen2.5:1.5b and calls that the trained Forge. GGUF/Ollama
conversion needs a separate equivalence check and is not implemented here.

## Inference contract and interpretation

POST `/predict`: contract `forge-source-v1`, deterministic functionId, language
`c`, code. Server returns the same contract/id, modelId, adapterSha256, finite
score and `truncated: false`. The client bounds response size, refuses redirects,
validates every field, rejects changed model identity and stops on inference
failure. Missing predictions are not classified as negative.

The service uses the recovered training system/user prompt, model chat template
and forced `vulnerable:` prefix. Score is logit(` yes`) minus logit(` no`), using
last-position logits only. It refuses non-single-token yes/no labels. It does not
generate a free-form explanation or execute model output.

Threshold: the live `source` endpoint defaults to **0**, inclusive
(`--threshold <finite margin>` overrides it), because it scores raw code. The
shipped arm C does not use 0: its cut is **-0.4062**, carried in the scores file
and applied by `applyForgeScores`. A score is the logit margin between the `yes`
and `no` labels, NOT calibrated confidence. The recorded v2 eval shows F1 0.655 at
threshold 0 (probability 0.5) and a high-recall tradeoff at probability 0.40;
neither establishes a reliable production cutoff. Select thresholds on a separate
validation set, not the held-out test set. Preserve false alarms and misses.

Every prediction is labelled `unconfirmed-model-prediction`, severity `unknown`,
with raw score and candidate flag. No CVE, CWE, exploitability or remediation is
invented. Negative predictions are not proof of safety. Metadata includes file,
function, line bounds and the adapter fingerprint. Code is not saved in reports.

Status completed/partial/unavailable describes this bounded classification pass,
not project security. Exit 5 signals gaps/unavailability, never a clean project.
Limits: 100 C files, 200 functions, 3500 characters/function, 256 KiB/file, 10,000
entries and depth 20. Hidden/dependency/build directories and symlinks are
excluded. Files with preprocessing macros/conditionals are skipped. Some unusual
C syntax may remain unsupported. Review extracted function bounds.

Run on a trusted, quiescent checkout. Filesystem races are not an isolation
boundary. This local-only service is not hardened for multiple untrusted users.

## Colab and privacy

The client only accepts numeric loopback HTTP IP endpoints without credentials,
queries or redirects. The service binds 127.0.0.1, rejects browser Origin traffic
and unexpected Host headers, and logs no source. This branch sends no source to
Colab or hosted providers and opens no tunnels.

If local rehearsal fails, run inference in the user's own Colab runtime and scan
sample functions there. A future remote connection requires explicit approval to
send project source, authentication, private transport and bounded requests.
Free Colab availability/persistence is not guaranteed. Do not expose this service
publicly or create an unauthenticated tunnel.

## Before a defense

1. DONE (Nov 25, 2026): adapter received, base/config/hash verified, training
   package versions recorded. Still open: rehearsal device and package freeze.
2. Compare service scores with the eval notebook on identical C functions,
   tokenization and precision. Record differences.
3. Rehearse vulnerable and bounded examples, keep false negatives visible,
   including the earlier strcpy miss if it recurs. Never prewrite results.
4. Re-run OSV demos separately and explain the different evidence sources.
5. Only then consider dashboard integration or merging. No PR is created here.

## References

- https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct
- https://huggingface.co/docs/peft/main/en/developer_guides/checkpoint
- https://huggingface.co/docs/transformers/main/en/quantization/bitsandbytes

## The shipped arm: C (code plus scanner evidence)

The detector the scanner ships is arm C of the v5 experiment, chosen by Saif on
Dec 13 2026 for the top of the ranked list rather than for the headline AUC.
Measured on the project-disjoint split (`docs/forge-v5-experiment.md`), same
split and threshold basis as every other arm:

| arm                                     | test AUC (95% CI)          | best F1    | precision@50 |
| --------------------------------------- | -------------------------- | ---------- | ------------ |
| v2 (previous)                           | 0.669                      | 0.686      | 0.60         |
| A (paper headline, adapter not saved)   | 0.7995 (0.7794-0.8177)     | 0.743      | 0.72         |
| A (clean re-run, adapter and file kept) | 0.8018 (0.7815-0.8201)     | 0.7501     | 0.76         |
| **C (shipped)**                         | **0.7621 (0.7414-0.7810)** | **0.7422** | **0.80**     |

Arm A is the paper's research result and its headline number is 0.7995. That run
used the same recipe as the clean re-run whose adapter and results file were kept
(`MyDrive/forge-v5/armA-clean`, fingerprint 6295346f...), but its own adapter was
not saved; the clean re-run measures 0.8018. Both rows stay: mixing the two is
what put 0.7995 next to 0.76 in earlier drafts, and neither number is the shipped
model's.

Arm C runs from the merged model folder the arm C merge run wrote, with no
adapter and no server. On the audit laptop that folder is
`E:\forge\models\forge-armC-merged`; `VULNFORGE_FORGE_MODEL` points somewhere
else. The merged-folder laptop run on libexif scored 236 functions, ranked the
project's known-vulnerable function first, and measured ROC-AUC 0.775.

Arm C's best-F1 threshold is -0.4062, not 0: the score is a yes/no logit margin,
and a function counts as a candidate at or above that cut. The scores file now
carries `threshold`, and `applyForgeScores` uses it when the caller does not pass
one, so a C file does not mark almost everything as a candidate.

Arm C's prompt is the function body plus the scanner's own facts about it, so
scoring a real project takes two steps instead of one:

    node scripts/forge_project_evidence.mjs project-map.json <project> evidence.jsonl
    python scripts/forge_score_offline.py --project <project> --map project-map.json \
        --evidence evidence.jsonl --model E:\forge\models\forge-armC-merged \
        --mode both --threshold -0.4062 --out forge-scores.json
    node packages\cli\dist\bin.js audit <project> --forge-scores forge-scores.json

`--mode code` reproduces the older raw-code arms (A and v2) through the same
script; `--mode both` is the default because it is the shipped detector.
`forge_score_functions.py` is the adapter scorer: same prompts, same score, but it
loads the base model from Hugging Face and the adapter on top, for a Colab run or
an A/B against the merged folder.
