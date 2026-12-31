"""Score a project's C functions with a merged Forge model folder, with no network.

`forge_score_functions.py` is the adapter scorer: it loads the base model by its
Hugging Face id, then the LoRA adapter on top, so it needs a populated HF cache
(or the network) plus the adapter folder. This script takes a *merged* model
folder instead - the arm's weights folded into the base model by
`scripts/forge_merge_armc.ipynb` - and loads the model *and* the tokenizer from
that folder. Nothing is fetched, no HF cache is read, and peft is not needed.

Everything that decides a number is shared with the adapter scorer on purpose:
the same project map, the same 3,500-character cut, the same arm prompt
(`forge_v5_prompts.user_text`), the same chat template, the same ` yes` / ` no`
logit-margin score, and the same `forge-scores/1` output contract. A score from
the merged arm C folder is meant to be interchangeable with a score from the arm
C adapter, and `--verify` style A/B runs exist to prove that on real functions.

This is the shipped detector's scorer: arm C, from the merged folder. `--model`
defaults to that folder, so the shipped path needs no model argument; set
VULNFORGE_FORGE_MODEL (or pass --model/--adapter) to point somewhere else.

Typical offline use on the audit machine:

    python scripts/forge_score_offline.py ^
        --project E:\\forge\\forge-run\\libexif ^
        --map E:\\forge\\forge-run\\libexif-d0ebd6e-map.json ^
        --evidence E:\\forge\\forge-run\\evidence.jsonl ^
        --model E:\\forge\\models\\forge-armC-merged ^
        --mode both --threshold -0.4062 --device cuda ^
        --out forge-scores-libexif.json --limit 255
"""
import argparse
import datetime
import hashlib
import json
import math
import os
import sys
from pathlib import Path

# The shipped Forge detector is arm C, the merged folder the arm C merge run wrote.
# Windows default, where the merge zip is expanded; override with VULNFORGE_FORGE_MODEL.
SHIPPED_MODEL_DIR = os.environ.get(
    "VULNFORGE_FORGE_MODEL", r"E:\forge\models\forge-armC-merged"
)

from forge_score_functions import (
    MAX_CODE_CHARS,
    evidence_for,
    load_evidence,
    load_map,
    read_code,
    select,
)
from forge_source_server import (
    SYSTEM_PROMPT,
    USER_TEMPLATE,
    HubKernelUnavailable,
    adapter_fingerprint,
    disable_hub_kernels,
    kernel_free_load_kwargs,
    load_model,
)
from forge_v5_prompts import MODES, user_text


def merged_fingerprint(folder):
    """sha256 over config.json and the weight shards, the merged model's identity.

    The adapter path fingerprints `adapter_config.json` plus the adapter weights;
    a merged folder has no adapter, so its own config and weights stand in. Same
    contract, same 64-hex shape in the scores file.
    """
    folder = Path(folder).resolve(strict=True)
    config_path = folder / "config.json"
    if not config_path.is_file():
        raise ValueError("Not a merged model folder: no config.json")
    config = json.loads(config_path.read_text(encoding="utf8"))
    if not config.get("architectures"):
        raise ValueError("config.json has no architectures; not a model folder")
    weights = sorted(folder.glob("model*.safetensors"))
    if not weights or any(path.is_symlink() for path in weights):
        raise ValueError("Provide non-symlink model*.safetensors weights in the merged folder")
    digest = hashlib.sha256()
    for path in [config_path, *weights]:
        digest.update(path.name.encode("utf8"))
        with path.open("rb") as file:
            for block in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(block)
    return digest.hexdigest()


def is_merged_folder(path):
    path = Path(path)
    return (path / "config.json").is_file() and not (path / "adapter_config.json").is_file()


def build_predictor(source, device, max_tokens, precision="auto"):
    """The same predictor the scanner uses, built from either a merged folder or an adapter.

    Keep the render/predict bodies in step with forge_source_server.build_predictor:
    they are the calibrated scoring path, not a convenience wrapper.
    """
    disable_hub_kernels()  # before the first transformers import, so the switch applies
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    source = Path(source).resolve(strict=True)
    merged = is_merged_folder(source)
    if merged:
        fingerprint = merged_fingerprint(source)
        weights_source = str(source)  # tokenizer comes from the same folder: no hub lookup
        use_4bit = precision == "4bit"
    else:
        if precision == "4bit" and device != "cuda":
            raise ValueError("4-bit needs --device cuda; use fp16/fp32 on CPU")
        fingerprint = adapter_fingerprint(source)
        weights_source = "Qwen/Qwen2.5-Coder-1.5B-Instruct"
        use_4bit = device == "cuda" and precision != "fp16"

    tokenizer = AutoTokenizer.from_pretrained(weights_source, trust_remote_code=False)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    yes_ids = tokenizer.encode(" yes", add_special_tokens=False)
    no_ids = tokenizer.encode(" no", add_special_tokens=False)
    if len(yes_ids) != 1 or len(no_ids) != 1:
        raise ValueError("yes/no tokenization differs from the expected single-token contract")

    load = dict(
        trust_remote_code=False,
        attn_implementation="sdpa",
        use_safetensors=True,
        **kernel_free_load_kwargs(AutoModelForCausalLM),
    )
    if device == "cuda":
        if not torch.cuda.is_available():
            raise ValueError("CUDA requested but unavailable; use --device cpu explicitly")
        load.update(torch_dtype=torch.float16, device_map={"": 0})
        if use_4bit:
            load.update(
                quantization_config=BitsAndBytesConfig(
                    load_in_4bit=True, bnb_4bit_quant_type="nf4",
                    bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=torch.float16,
                )
            )
    else:
        load.update(torch_dtype=torch.float32, device_map={"": "cpu"})

    model = load_model(AutoModelForCausalLM, weights_source, load)
    if not merged:
        from peft import PeftModel

        model = PeftModel.from_pretrained(model, str(source), is_trainable=False)
    model.eval()

    def render(user_content):
        return tokenizer.apply_chat_template(
            [{"role": "system", "content": SYSTEM_PROMPT},
             {"role": "user", "content": user_content}],
            tokenize=False, add_generation_prompt=True,
        ) + "vulnerable:"

    def predict(code, user_text=None, extra_tokens=0):
        gate = tokenizer(render(USER_TEMPLATE.format(code=code)), return_tensors="pt",
                         truncation=False, add_special_tokens=False)
        if gate["input_ids"].shape[1] > max_tokens:
            raise ValueError("Function exceeds token limit; not truncated")
        inputs = gate if user_text is None else tokenizer(
            render(user_text), return_tensors="pt", truncation=False, add_special_tokens=False)
        if inputs["input_ids"].shape[1] > max_tokens + extra_tokens:
            raise ValueError("Function exceeds token limit; not truncated")
        inputs = {key: value.to(model.device) for key, value in inputs.items()}
        with torch.inference_mode():
            logits = model(**inputs, logits_to_keep=1, use_cache=False).logits[0, -1].float()
        score = float((logits[yes_ids[0]] - logits[no_ids[0]]).item())
        if not math.isfinite(score):
            raise ValueError("Nonfinite score")
        return score

    return predict, fingerprint


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, help="Project directory the map was built from")
    parser.add_argument("--map", required=True, help="project-map.json from `vulnforge map --out`")
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--model",
        default="",
        help=(
            "Merged model folder (config.json + model*.safetensors). "
            f"Default: {SHIPPED_MODEL_DIR} (the shipped arm C folder; "
            "set VULNFORGE_FORGE_MODEL to change it)"
        ),
    )
    source.add_argument("--adapter", default="", help="Adapter folder, for an A/B run against the adapter path")
    parser.add_argument("--out", required=True, help="Scores file to write")
    parser.add_argument("--device", choices=["cuda", "cpu"], default="cuda")
    parser.add_argument(
        "--precision",
        choices=["auto", "fp16", "4bit"],
        default="auto",
        help="auto: fp16 for a merged folder, 4-bit nf4 for an adapter on CUDA, fp32 on CPU",
    )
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
        raise SystemExit(f"Not a directory: {args.project}")

    if not args.model and not args.adapter:
        args.model = SHIPPED_MODEL_DIR
    built = args.model or args.adapter
    if not Path(built).is_dir():
        hint = (
            " (the shipped arm C merged folder; pass --model or set VULNFORGE_FORGE_MODEL)"
            if args.model
            else ""
        )
        raise SystemExit(f"Not a model folder: {built}{hint}")

    functions = select(load_map(args.map), args.limit, args.only)
    try:
        predict, fingerprint = build_predictor(built, args.device, args.max_tokens, args.precision)
    except HubKernelUnavailable as error:
        raise SystemExit(f"forge: {error}") from None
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
        "modelSource": "merged" if args.model else "adapter",
        "precision": args.precision,
        "adapterSha256": fingerprint,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "projectMap": str(Path(args.map).name),
        "scored": len(scores),
        "skipped": skipped,
        "scores": scores,
    }
    Path(args.out).write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf8")
    print(f"Wrote {args.out}: {len(scores)} scored, {len(skipped)} skipped, "
          f"model {payload['modelSource']} {fingerprint[:8]}")
    if not scores:
        sys.exit(1)


if __name__ == "__main__":
    main()
