"""Score a Forge v5 split with a LoRA adapter and report honest metrics.

Uses the exact v2 scoring contract from forge_source_server.py (same system
prompt, same user template, same "vulnerable:" suffix, score = logit(" yes")
minus logit(" no")). Point it at the v2 adapter and test.jsonl to get the
cross-project bar v2 has to be beaten against, or at a v5 arm's adapter for
its own measurement.

Metrics are pure Python so they are unit-tested without a GPU; the model is
loaded lazily inside score_split only.

    python scripts/forge_v5_eval.py \
        --input datasets/forge-v5/test.jsonl \
        --adapter /content/adapter --device cuda \
        --out results-v2-test.json
"""
import argparse
import json
import math
import random
from pathlib import Path

from forge_v5_prompts import MODES, load_evidence, user_text

SCHEMA = "vulnforge.forge-v5-row/1"


def load_rows(path):
    rows = []
    with Path(path).open(encoding="utf8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if row.get("schema") != SCHEMA:
                raise ValueError(f"Not a forge-v5 row: {row.get('schema')!r}")
            rows.append(row)
    if not rows:
        raise ValueError("The split holds no rows")
    return rows


def roc_auc(labels, scores):
    """Mann-Whitney AUC with tie correction. 0.5 is chance."""
    pos = [(s,) for l, s in zip(labels, scores) if l == 1]
    neg = [(s,) for l, s in zip(labels, scores) if l == 0]
    if not pos or not neg:
        raise ValueError("AUC needs both classes present")
    wins = 0.0
    for (p,) in pos:
        for (n,) in neg:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    return wins / (len(pos) * len(neg))


def best_f1(labels, scores):
    """Best F1 over every candidate threshold, with its precision and recall."""
    best = {"f1": 0.0, "threshold": None, "precision": 0.0, "recall": 0.0}
    for threshold in sorted(set(scores)):
        tp = fp = fn = 0
        for label, score in zip(labels, scores):
            if score >= threshold:
                if label == 1:
                    tp += 1
                else:
                    fp += 1
            elif label == 1:
                fn += 1
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        if f1 > best["f1"]:
            best = {"f1": f1, "threshold": threshold, "precision": precision, "recall": recall}
    return best


def precision_at_k(labels, scores, k):
    """Precision among the k highest-scored rows: the product operating point."""
    order = sorted(zip(scores, labels), key=lambda pair: -pair[0])[:k]
    if not order:
        return 0.0
    return sum(label for _, label in order) / len(order)


def bootstrap_auc_ci(labels, scores, draws=1000, seed=42):
    """Percentile bootstrap 95% CI for the AUC, resampling rows with replacement."""
    rng = random.Random(seed)
    n = len(labels)
    values = []
    attempts = 0
    while len(values) < draws and attempts < draws * 3:
        attempts += 1
        idx = [rng.randrange(n) for _ in range(n)]
        sample_labels = [labels[i] for i in idx]
        if 0 not in sample_labels or 1 not in sample_labels:
            continue
        values.append(roc_auc(sample_labels, [scores[i] for i in idx]))
    values.sort()
    low = values[int(0.025 * len(values))]
    high = values[min(int(0.975 * len(values)), len(values) - 1)]
    return low, high


def load_scores(path, rows):
    """Scores for each row id from a JSONL file. A missing id is an error, not a zero."""
    by_id = {}
    with Path(path).open(encoding="utf8") as fh:
        for line in fh:
            if line.strip():
                item = json.loads(line)
                by_id[item["id"]] = float(item["score"])
    missing = [row["id"] for row in rows if row["id"] not in by_id]
    if missing:
        raise ValueError(f"{len(missing)} rows have no score, first: {missing[0]}")
    return [by_id[row["id"]] for row in rows]


def score_split(rows, adapter, device, max_tokens=1024, mode="code", evidence=None, extra_tokens=0):
    """Score every row with the adapter. Imports torch lazily: metrics stay testable."""
    from forge_source_server import build_predictor

    predict, fingerprint = build_predictor(adapter, device, max_tokens)
    print(f"adapter fingerprint {fingerprint}", flush=True)
    scores, skipped = [], 0
    for i, row in enumerate(rows):
        try:
            if mode == "code":
                scores.append(predict(row["code"]))
            else:
                text = user_text(mode, row["code"], evidence[row["id"]])
                scores.append(predict(row["code"], user_text=text, extra_tokens=extra_tokens))
        except ValueError as exc:
            if "token limit" not in str(exc):
                raise
            # Same contract as the service: oversized functions are rejected,
            # not truncated. They leave the metric instead of distorting it.
            row["_skip"] = True
            scores.append(None)
            skipped += 1
        if (i + 1) % 100 == 0:
            print(f"scored {i + 1}/{len(rows)}", flush=True)
    if skipped:
        print(f"skipped {skipped} rows over the {max_tokens} token limit", flush=True)
    return scores


def evaluate(labels, scores, k=50, draws=1000, seed=42):
    auc = roc_auc(labels, scores)
    low, high = bootstrap_auc_ci(labels, scores, draws=draws, seed=seed)
    return {
        "rows": len(labels),
        "positives": sum(labels),
        "auc": round(auc, 4),
        "auc_ci95": [round(low, 4), round(high, 4)],
        "best_f1": {key: (round(v, 4) if isinstance(v, float) else v) for key, v in best_f1(labels, scores).items()},
        f"precision_at_{k}": round(precision_at_k(labels, scores, k), 4),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="forge-v5 split JSONL (test.jsonl or val.jsonl)")
    parser.add_argument("--adapter", help="Adapter folder (adapter_config.json + weights)")
    parser.add_argument("--scores", help="Scores JSONL ({id, score}) from a non-model arm; skips the model")
    parser.add_argument("--out", required=True, help="Where to write the metrics JSON")
    parser.add_argument("--device", choices=["cuda", "cpu"], default="cuda")
    parser.add_argument("--max-tokens", type=int, default=1024)
    parser.add_argument("--k", type=int, default=50)
    parser.add_argument("--mode", choices=MODES, default="code", help="arm prompt: code (A), evidence (B), both (C)")
    parser.add_argument("--evidence", help="Evidence JSONL for the split; needed for --mode evidence or both")
    parser.add_argument("--extra-tokens", type=int, default=0, help="prompt headroom over --max-tokens for B and C")
    parser.add_argument("--limit", type=int, default=0, help="Score only the first N rows (smoke test)")
    args = parser.parse_args()

    rows = load_rows(args.input)
    if args.limit:
        rows = rows[: args.limit]
    labels = [row["target"] for row in rows]
    if args.scores:
        scores = load_scores(args.scores, rows)
    elif args.adapter:
        evidence = None
        if args.mode != "code":
            if not args.evidence:
                parser.error("--mode evidence or both needs --evidence")
            evidence = load_evidence(args.evidence, rows)
        scores = score_split(rows, args.adapter, args.device, args.max_tokens, args.mode, evidence, args.extra_tokens)
    else:
        parser.error("give --adapter or --scores")
    kept = [(label, score) for label, score in zip(labels, scores) if score is not None]
    result = evaluate([label for label, _ in kept], [score for _, score in kept], k=args.k)
    result["skipped_over_token_limit"] = len(labels) - len(kept)
    result["mode"] = args.mode
    result["input"] = str(args.input)
    result["adapter"] = str(args.adapter) if args.adapter else None
    result["scores"] = str(args.scores) if args.scores else None
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
