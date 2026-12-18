"""Score a project's C functions with the Forge adapter and write a scores file.

Use this where a GPU is available (a Colab T4) so nothing heavy runs on the
machine doing the audit. The output is the file `vulnforge audit --forge-scores`
reads; no server and no network are involved.

Typical Colab session:

    !git clone https://github.com/seif2222/VulnForge /content/VulnForge
    %cd /content/VulnForge
    !pip install -q "peft>=0.21.2" "transformers>=5" accelerate
    !python scripts/forge_score_functions.py \
        --project /content/tomlc99 \
        --map /content/project-map.json \
        --adapter /content/adapter \
        --out /content/forge-scores.json --mode code --limit 40

`--mode code` is the raw-code prompt, which is what the v2 and arm A adapters
were trained on. The default, `--mode both`, is arm C and needs `--evidence`
from scripts/forge_project_evidence.mjs; without it the script stops with
"--mode both needs --evidence".

The map file comes from `vulnforge map <project> --out project-map.json` on the
audit machine. Functions are taken from the map's own line ranges, so the ids
match what the audit reports. The prompt, the yes/no token check and the score
are the same code the local service uses.
"""
import argparse
import datetime
import hashlib
import json
import math
import sys
from pathlib import Path

from forge_source_server import BASE_MODEL, build_predictor
from forge_v5_prompts import MODES, user_text

MAX_CODE_CHARS = 3500
MAX_FUNCTIONS = 500


def load_map(path):
    data = json.loads(Path(path).read_text(encoding="utf8"))
    if data.get("schema") != "vulnforge.project-map/1":
        raise ValueError("Not a vulnforge project map")
    functions = data.get("functions")
    if not isinstance(functions, list) or not functions:
        raise ValueError("The map holds no functions")
    return functions


def select(functions, limit, only):
    chosen = functions
    if only:
        wanted = {item.strip() for item in only.split(",") if item.strip()}
        chosen = [f for f in chosen if f["id"] in wanted or f["name"] in wanted]
        missing = wanted - {f["id"] for f in chosen} - {f["name"] for f in chosen}
        if missing:
            raise ValueError(f"No such function in the map: {', '.join(sorted(missing))}")
    else:
        # Riskiest first, so a small --limit still covers what the audit ranks highly.
        chosen = sorted(chosen, key=lambda f: (-len(f.get("sinks") or []), f["id"]))
    return chosen[: min(limit, MAX_FUNCTIONS)]


def read_code(project_root, function):
    path = (project_root / function["file"]).resolve()
    if project_root.resolve() not in path.parents and path != project_root.resolve():
        raise ValueError(f"Map entry escapes the project: {function['file']}")
    lines = path.read_text(encoding="utf8", errors="replace").splitlines()
    start = max(1, int(function["startLine"]))
    end = min(len(lines), int(function["endLine"]))
    return "\n".join(lines[start - 1 : end])


def load_evidence(path):
    """Evidence per function id, with the sha1 of the code it was built from.

    The sha1 is checked per function before scoring, so a map or a checkout that
    differs from the one the evidence was built on is refused instead of scored
    with someone else's facts.
    """
    by_id = {}
    with Path(path).open(encoding="utf8") as fh:
        for line in fh:
            if line.strip():
                item = json.loads(line)
                by_id[item["functionId"]] = item
    if not by_id:
        raise SystemExit(f"No evidence rows in {path}")
    return by_id


def evidence_for(evidence, function, code):
    if not evidence:
        return None
    item = evidence.get(function["id"])
    if item is None:
        raise ValueError("no evidence for this function")
    digest = hashlib.sha1(code.encode("utf8")).hexdigest()
    if item.get("code_sha1") != digest:
        raise ValueError("evidence was built from different code")
    return item["evidence"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, help="Project directory the map was built from")
    parser.add_argument("--map", required=True, help="project-map.json from `vulnforge map --out`")
    parser.add_argument("--adapter", required=True, help="Adapter folder (adapter_config.json + weights)")
    parser.add_argument("--out", required=True, help="Scores file to write")
    parser.add_argument("--device", choices=["cuda", "cpu"], default="cuda")
    parser.add_argument("--limit", type=int, default=40, help="Score at most this many functions")
    parser.add_argument("--only", default="", help="Comma-separated function ids or names")
    parser.add_argument("--max-tokens", type=int, default=1024)
    parser.add_argument(
        "--mode",
        choices=MODES,
        default="both",
        help="arm prompt: both (arm C, the shipped detector), code (arm A / v2 raw code), evidence (arm B)",
    )
    parser.add_argument(
        "--evidence",
        default="",
        help="Evidence JSONL for --mode both or evidence (scripts/forge_project_evidence.mjs)",
    )
    parser.add_argument(
        "--extra-tokens",
        type=int,
        default=512,
        help="Prompt headroom over --max-tokens for the arm's own text (evidence modes)",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=-0.4062,
        help="Score at or above which a function counts as a candidate for this arm (arm C: -0.4062)",
    )
    parser.add_argument(
        "--model-id",
        default="Qwen/Qwen2.5-Coder-1.5B-Instruct+forge-arm-c",
        help="Model id written into the scores file, naming the arm that produced it",
    )
    args = parser.parse_args()
    if args.mode != "code" and not args.evidence:
        parser.error(f"--mode {args.mode} needs --evidence")
    if args.mode == "code":
        args.extra_tokens = 0

    project_root = Path(args.project)
    if not project_root.is_dir():
        raise SystemExit(f"Not a directory: {project_root}")

    functions = select(load_map(args.map), args.limit, args.only)
    predict, fingerprint = build_predictor(args.adapter, args.device, args.max_tokens)
    evidence = load_evidence(args.evidence) if args.evidence else {}

    scores, skipped = [], []
    for index, function in enumerate(functions, start=1):
        try:
            code = read_code(project_root, function)
        except (OSError, ValueError) as error:
            skipped.append({"functionId": function["id"], "reason": str(error)})
            continue
        if not code.strip():
            skipped.append({"functionId": function["id"], "reason": "empty function body"})
            continue
        if len(code) > MAX_CODE_CHARS:
            # The trained configuration never saw more than this, and the service
            # refuses rather than silently truncating.
            skipped.append({"functionId": function["id"], "reason": "longer than 3500 characters"})
            continue
        try:
            arm_text = (
                None if args.mode == "code"
                else user_text(args.mode, code, evidence_for(evidence, function, code))
            )
            score = predict(code, user_text=arm_text, extra_tokens=args.extra_tokens)
        except ValueError as error:
            skipped.append({"functionId": function["id"], "reason": str(error)})
            continue
        if not math.isfinite(score):
            skipped.append({"functionId": function["id"], "reason": "nonfinite score"})
            continue
        scores.append(
            {
                "functionId": function["id"],
                "file": function["file"],
                "function": function["name"],
                "score": score,
            }
        )
        print(f"[{index}/{len(functions)}] {function['id']} score {score:+.3f}", flush=True)

    payload = {
        "contract": "forge-scores/1",
        "modelId": args.model_id,
        "arm": args.mode,
        "threshold": args.threshold,
        "adapterSha256": fingerprint,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "projectMap": str(Path(args.map).name),
        "scored": len(scores),
        "skipped": skipped,
        "scores": scores,
    }
    Path(args.out).write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf8")
    print(f"Wrote {args.out}: {len(scores)} scored, {len(skipped)} skipped")
    if not scores:
        sys.exit(1)


if __name__ == "__main__":
    main()
