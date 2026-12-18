# Research status and reproducibility

The Forge research experiment and the dependency-scanning runtime are distinct.
The runtime uses an optional OpenAI-compatible client to explain OSV-backed
findings. The main scan path does not run the trained adapter; an opt-in
experimental `source` command can call it through a local service (see
[forge-source-detector.md](forge-source-detector.md)).

## Completed experiment

| Setting                                             | Recorded value                                           |
| --------------------------------------------------- | -------------------------------------------------------- |
| Base model                                          | `Qwen/Qwen2.5-Coder-1.5B-Instruct`                       |
| Method                                              | QLoRA adapter fine-tuning                                |
| Dataset mirror                                      | `claudios/DiverseVul`, split named `test`                |
| Task                                                | Function-level C/C++ binary vulnerability classification |
| Training subset                                     | 10,000 functions per class, 20,000 total                 |
| LoRA configuration                                  | Rank 16, alpha 32, dropout 0.05                          |
| Training steps                                      | 625 (one epoch, batch 32)                                |
| Training time                                       | About 3 hours 35 minutes on one Colab T4                 |
| Final training loss                                 | 1.12                                                     |
| Held-out subset                                     | 500 functions per class, 1,000 total                     |
| Seed                                                | 42                                                       |
| Maximum code characters in evaluation configuration | 3,500                                                    |
| Hardware                                            | One Colab Tesla T4                                       |

The mirror's split name is not the experiment's train/test assignment. The
experiment builds its own held-out subset from that source. A held-out function
split is not evidence of a project-disjoint split.

## Recorded evaluation (v2 run)

The README metrics were transcribed from the completed v2 evaluation notebook
export (`eval-results.json`), rather than estimated from a chart.

Generation: accuracy 0.648 (only accuracy was recorded for this mode).
Logits at probability threshold 0.5: accuracy 0.657, precision 0.659,
recall 0.652, F1 0.655, ROC-AUC 0.703. The confusion matrix at threshold 0.5,
derived from the recorded metrics over 500 functions per class: true negative
331, false positive 169, false negative 174, true positive 326. The base
model's all-positive predictions make its apparent F1 of 0.667 an unsuitable
single-number claim of useful detection.

The exploratory threshold sweep reaches F1 0.688 at probability threshold 0.40
(precision 0.596, recall 0.814). Because the threshold was selected on this
same evaluation subset, an independent validation/test procedure is needed
before treating it as a final operating point.

Earlier run (v1): 3,000 training functions per class (6,000 total), 188 steps,
one epoch. Generation accuracy 0.644 / F1 0.620; logits at threshold 0
accuracy 0.649 / F1 0.629; best swept threshold -0.641 gave F1 0.691. Its
artifacts record the adapter ROC-AUC as null, so an ROC-AUC figure of 0.705
quoted earlier remains unconfirmed.

Stopped follow-up run (v3): a two-epoch, rank-32 run (planned 1,250 steps on
the same data) was abandoned at about step 455 on December 1, 2026 after
Colab free-GPU quota loss. No evaluation was run and no results are reported
from it. The v2 run above is the recorded random-split evaluation; it is not
the shipped detector. The scanner ships arm C, scored from its merged model
folder with the scanner's evidence in the prompt (see
[forge-source-detector.md](forge-source-detector.md), "The shipped arm").

## What is not included here

The trained adapter, final evaluation notebook, raw per-function predictions,
training configuration export, and training/evaluation PDFs are not committed
in this repository. Readers cannot fully reproduce the reported run from this
checkout alone. The project team should decide which artifacts it has rights to
publish and supply stable versioned links before claiming a reproducible model
release. No private Drive locations or access links are required to run the
current dependency scanner.

## Before a model release

- Publish the exact training and evaluation scripts with pinned dependencies.
- Record the dataset revision, filters, deduplication, split identifiers, and
  provenance without redistributing material beyond its license.
- Publish adapter metadata and a model card after model/dataset license review.
- Keep threshold selection separate from the final test set.
- Evaluate project-disjoint data and external real-code examples.
- Compare against relevant baselines on the same task and inputs.
- Keep any experimental source findings distinct from OSV advisory matches.
  `vulnforge audit` does this by asking osv.dev whether each finding is already
  recorded and labelling it `known`, `not-in-osv` or `unchecked`; see
  [forge-only-findings.md](forge-only-findings.md). A `not-in-osv` label means
  osv.dev has no matching advisory, not that the finding is new or real.
