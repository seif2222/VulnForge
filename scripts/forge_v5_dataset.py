"""Build the Forge v5 dataset: a CWE-scoped binary task with a cross-project split.

The v2 eval used a random row split, so functions from the same project (and
near-duplicate functions) appeared on both sides and the measured AUC 0.703 is
optimistic. This builder narrows the target to the CWE classes the scanner
actually flags and splits by project, so the held-out number is honest.

Input: a DiverseVul export (`claudios/DiverseVul`) as JSONL, one row per line
with the fields func, target, cwe, project, commit_id, hash, size, message.

Output: train/val/test JSONL plus a stats file. Rows keep only what training
and scoring need: id, project, code, target, cwes.

Splits are by project: a project (and every function in it) lands in exactly
one of train/val/test. Assignment is deterministic for a given seed. The test
pool is filled until it holds about `test_frac` of the in-scope positive rows,
without leaving any in-scope CWE absent from train when the data allows both.
"""
import argparse
import hashlib
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

# The memory-safety classes `vulnforge audit` ranks: buffer copies and overflows,
# format strings, integer overflow on allocation sizes, use-after-free.
IN_SCOPE_CWES = frozenset({
    "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-126",
    "CWE-127", "CWE-134", "CWE-190", "CWE-416", "CWE-787",
})

# Same contract as the Forge source service: functions longer than this are
# rejected there, so they are dropped here instead of distorting the metrics.
MAX_CODE_CHARS = 3500

SCHEMA = "vulnforge.forge-v5-row/1"


def normalize_code(code):
    return " ".join(code.split())


def row_key(row):
    """Dedup key: the dataset's own hash when it looks usable, else a code hash."""
    h = row.get("hash")
    if isinstance(h, (int, float)) and h:
        return f"dv:{h}"
    return "sha1:" + hashlib.sha1(normalize_code(row["func"]).encode("utf8")).hexdigest()


def is_positive(row):
    return row.get("target") == 1 and bool(IN_SCOPE_CWES & set(row.get("cwe") or []))


def is_negative(row):
    return row.get("target") == 0


def load_rows(path):
    rows = []
    with Path(path).open(encoding="utf8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def dedup(rows):
    seen = set()
    out = []
    dropped = 0
    for row in rows:
        key = row_key(row)
        if key in seen:
            dropped += 1
            continue
        seen.add(key)
        out.append(row)
    return out, dropped


def split_projects(positives, seed, test_frac, val_frac):
    """Assign projects to train/val/test. Deterministic for a given seed.

    Test gets whole projects until it holds about test_frac of the positive
    rows; a project is skipped when it would strand a CWE out of the training
    pool. Val is then carved from the remaining projects the same way.
    """
    by_project = defaultdict(list)
    for row in positives:
        by_project[row["project"]].append(row)
    cwe_projects = defaultdict(set)
    for project, rows in by_project.items():
        for row in rows:
            for cwe in IN_SCOPE_CWES & set(row.get("cwe") or []):
                cwe_projects[cwe].add(project)

    total = len(positives)
    names = sorted(by_project)
    rng = random.Random(seed)
    rng.shuffle(names)

    test, rest = set(), set()
    test_count = 0
    for name in names:
        rows = by_project[name]
        if test_count + len(rows) > max(test_frac * total, len(rows)) and test_count > 0:
            rest.add(name)
            continue
        # Keep at least one project with each of this project's CWEs in the pool.
        strands = any(
            cwe_projects[cwe] <= {name} | test for row in rows for cwe in IN_SCOPE_CWES & set(row.get("cwe") or [])
        )
        if strands:
            rest.add(name)
            continue
        test.add(name)
        test_count += len(rows)

    val = set()
    val_count = 0
    train_names = [n for n in names if n in rest]
    for name in train_names:
        rows = by_project[name]
        if val_count + len(rows) > max(val_frac * total, len(rows)) and val_count > 0:
            continue
        strands = any(
            (cwe_projects[cwe] - test) <= {name} | val
            for row in rows
            for cwe in IN_SCOPE_CWES & set(row.get("cwe") or [])
        )
        if strands:
            continue
        val.add(name)
        val_count += len(rows)

    train = rest - val
    return train, val, test


def to_row(row, row_id):
    return {
        "schema": SCHEMA,
        "id": row_id,
        "project": row["project"],
        "code": row["func"],
        "target": 1 if is_positive(row) else 0,
        "cwes": sorted(IN_SCOPE_CWES & set(row.get("cwe") or [])),
    }


def build(rows, seed=42, test_frac=0.2, val_frac=0.1, neg_per_pos=1):
    rows, dup_dropped = dedup(rows)
    usable = [r for r in rows if isinstance(r.get("func"), str) and 0 < len(r["func"]) <= MAX_CODE_CHARS]
    oversize = len(rows) - len(usable)

    positives = [r for r in usable if is_positive(r)]
    negatives = [r for r in usable if is_negative(r)]
    vuln_out_of_scope = sum(1 for r in usable if r.get("target") == 1 and not is_positive(r))

    train_p, val_p, test_p = split_projects(positives, seed, test_frac, val_frac)
    pools = {"train": train_p, "val": val_p, "test": test_p}

    rng = random.Random(seed + 1)
    by_project_neg = defaultdict(list)
    for r in negatives:
        by_project_neg[r["project"]].append(r)

    splits = {}
    stats_projects = {}
    for name, projects in pools.items():
        pos_rows = [r for r in positives if r["project"] in projects]
        # Negatives come from the same project's membership: a negative is
        # eligible for a split only if its project is in that split, so the
        # cross-project rule holds for the negative class too. Projects with
        # no positive rows join the split their first negative lands in,
        # assigned deterministically here.
        neg_rows = [r for r in negatives if r["project"] in projects]
        rng.shuffle(neg_rows)
        want = min(len(pos_rows) * neg_per_pos, len(neg_rows))
        neg_rows = neg_rows[:want]
        combined = pos_rows + neg_rows
        rng.shuffle(combined)
        splits[name] = [
            to_row(r, f"{name}-{i:05d}") for i, r in enumerate(combined)
        ]
        stats_projects[name] = len(projects)

    stats = {
        "seed": seed,
        "in_scope_cwes": sorted(IN_SCOPE_CWES),
        "input_rows": len(rows) + dup_dropped,
        "duplicates_dropped": dup_dropped,
        "oversize_dropped": oversize,
        "vulnerable_out_of_scope": vuln_out_of_scope,
        "positive_rows": len(positives),
        "negative_pool": len(negatives),
        "splits": {
            name: {
                "rows": len(splits[name]),
                "positives": sum(1 for r in splits[name] if r["target"] == 1),
                "negatives": sum(1 for r in splits[name] if r["target"] == 0),
                "projects": stats_projects[name],
                "cwe_counts": dict(Counter(
                    cwe for r in splits[name] for cwe in r["cwes"]
                )),
            }
            for name in ("train", "val", "test")
        },
    }
    return splits, stats


def write_output(splits, stats, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, rows in splits.items():
        with (out / f"{name}.jsonl").open("w", encoding="utf8") as fh:
            for row in rows:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="DiverseVul export as JSONL")
    parser.add_argument("--out", required=True, help="Output directory for the splits")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--test-frac", type=float, default=0.2)
    parser.add_argument("--val-frac", type=float, default=0.1)
    parser.add_argument("--neg-per-pos", type=int, default=1)
    args = parser.parse_args()

    splits, stats = build(
        load_rows(args.input),
        seed=args.seed,
        test_frac=args.test_frac,
        val_frac=args.val_frac,
        neg_per_pos=args.neg_per_pos,
    )
    write_output(splits, stats, args.out)
    for name, split in stats["splits"].items():
        print(
            f"{name}: {split['rows']} rows "
            f"({split['positives']} pos / {split['negatives']} neg, "
            f"{split['projects']} projects)"
        )
    print(f"stats written to {Path(args.out) / 'stats.json'}")


if __name__ == "__main__":
    main()
