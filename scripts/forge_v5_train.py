"""Arm A of the Forge v5 experiment: train raw code -> yes/no on the project-disjoint
train split, with the exact v2 prompt contract, then score it with forge_v5_eval.

QLoRA (4-bit nf4, LoRA r=16 on all attention and MLP projections), one epoch, effective
batch 32, learning rate 2e-4 with linear decay. The loss is on the answer tokens only
(" yes" or " no", then the end-of-turn token), after the same prompt the scorer uses.
Checkpoints go to --out every --save-every steps and the run resumes from the newest one.

    python scripts/forge_v5_train.py --train data/train.jsonl --out /content/drive/MyDrive/forge-v5/armA
"""
import argparse
import json
import random
import time
from pathlib import Path

from forge_source_server import BASE_MODEL, SYSTEM_PROMPT, USER_TEMPLATE
from forge_v5_eval import load_rows
from forge_v5_prompts import MODES, load_evidence, user_text

MAX_TOKENS = 1024
IGNORE = -100


def label_text(row):
    return " yes" if row["target"] == 1 else " no"


def build_example(prompt_ids, answer_ids, end_id):
    """One training example: prompt tokens are masked, answer tokens and the end token are learned."""
    target = list(answer_ids) + [end_id]
    return {
        "input_ids": list(prompt_ids) + target,
        "labels": [IGNORE] * len(prompt_ids) + target,
    }


def pad_batch(examples, pad_id):
    width = max(len(e["input_ids"]) for e in examples)
    ids, labels, mask = [], [], []
    for e in examples:
        gap = width - len(e["input_ids"])
        ids.append(e["input_ids"] + [pad_id] * gap)
        labels.append(e["labels"] + [IGNORE] * gap)
        mask.append([1] * len(e["input_ids"]) + [0] * gap)
    return ids, labels, mask


def epoch_order(n, seed):
    order = list(range(n))
    random.Random(seed).shuffle(order)
    return order


def steps_per_epoch(n, batch):
    return n // batch


def lr_at(step, total, base=2e-4, warmup=10):
    if step < warmup:
        return base * (step + 1) / warmup
    return base * max(0.0, (total - step) / max(1, total - warmup))


def chat_prompt(tokenizer, user_content):
    return tokenizer.apply_chat_template(
        [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user_content}],
        tokenize=False, add_generation_prompt=True,
    ) + "vulnerable:"


def keeps_row(code_prompt_len, max_tokens=MAX_TOKENS):
    """The row rule shared by every arm: judged on the arm A prompt (code only)."""
    return code_prompt_len <= max_tokens


def prepare(rows, tokenizer, mode="code", evidence=None, extra_tokens=0):
    """Tokenize every row with the arm's prompt. A row is kept or dropped by its arm A
    (code only) length, so every arm trains on the same rows as arm A. Arms B and C may
    use up to `extra_tokens` more than the limit; a row beyond that is an error, not a drop."""
    end_id = tokenizer.convert_tokens_to_ids("<|im_end|>")
    examples, skipped = [], 0
    for row in rows:
        gate_ids = tokenizer(chat_prompt(tokenizer, USER_TEMPLATE.format(code=row["code"])),
                             add_special_tokens=False)["input_ids"]
        if not keeps_row(len(gate_ids)):
            skipped += 1
            continue
        if mode == "code":
            prompt_ids = gate_ids
        else:
            text = user_text(mode, row["code"], evidence[row["id"]])
            prompt_ids = tokenizer(chat_prompt(tokenizer, text), add_special_tokens=False)["input_ids"]
            if len(prompt_ids) > MAX_TOKENS + extra_tokens:
                raise ValueError(f"row {row['id']} prompt is {len(prompt_ids)} tokens, over the arm limit")
        answer_ids = tokenizer.encode(label_text(row), add_special_tokens=False)
        if len(answer_ids) != 1:
            raise ValueError("answer is not a single token")
        examples.append(build_example(prompt_ids, answer_ids, end_id))
    return examples, skipped


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--train", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--micro-batch", type=int, default=4)
    parser.add_argument("--accum", type=int, default=8)
    parser.add_argument("--save-every", type=int, default=50)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--mode", choices=MODES, default="code", help="arm prompt: code (A), evidence (B), both (C)")
    parser.add_argument("--evidence", help="Evidence JSONL for the train split; needed for --mode evidence or both")
    parser.add_argument("--extra-tokens", type=int, default=0, help="prompt headroom over 1024 for B and C")
    parser.add_argument("--max-steps", type=int, default=0, help="stop early (smoke test)")
    args = parser.parse_args()

    import torch
    from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    if not torch.cuda.is_available():
        raise SystemExit("No GPU. The arms are not trained on CPU.")
    rows = load_rows(args.train)
    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    evidence = None
    if args.mode != "code":
        if not args.evidence:
            raise SystemExit("--mode evidence or both needs --evidence")
        evidence = load_evidence(args.evidence, rows)
    examples, skipped = prepare(rows, tokenizer, args.mode, evidence, args.extra_tokens)
    batch = args.micro_batch * args.accum
    total = steps_per_epoch(len(examples), batch)
    print(f"mode {args.mode}, train rows {len(rows)}, usable {len(examples)}, skipped over {MAX_TOKENS} tokens {skipped}, "
          f"effective batch {batch}, steps {total}", flush=True)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    model = AutoModelForCausalLM.from_pretrained(
        BASE_MODEL, attn_implementation="sdpa", use_safetensors=True, device_map={"": 0},
        torch_dtype=torch.float16,
        quantization_config=BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=torch.float16),
    )
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    state_file = out / "state.json"
    start = 0
    if state_file.exists():
        start = json.loads(state_file.read_text())["step"]
        model = PeftModel.from_pretrained(model, out / "ckpt", is_trainable=True)
        print(f"resuming from step {start}", flush=True)
    else:
        model = get_peft_model(model, LoraConfig(
            r=16, lora_alpha=32, lora_dropout=0.0, task_type="CAUSAL_LM",
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]))
    for p in model.parameters():
        if p.requires_grad:
            p.data = p.data.float()
    params = [p for p in model.parameters() if p.requires_grad]
    opt = torch.optim.AdamW(params, lr=2e-4, weight_decay=0.0)
    if start and (out / "opt.pt").exists():
        opt.load_state_dict(torch.load(out / "opt.pt"))
    scaler = torch.amp.GradScaler("cuda")
    order = epoch_order(len(examples), args.seed)
    model.train()
    t0 = time.time()
    last = total if not args.max_steps else min(total, args.max_steps)
    for step in range(start, last):
        for g in opt.param_groups:
            g["lr"] = lr_at(step, total)
        picks = order[step * batch:(step + 1) * batch]
        loss_sum = 0.0
        for m in range(args.accum):
            chunk = [examples[i] for i in picks[m * args.micro_batch:(m + 1) * args.micro_batch]]
            ids, labels, mask = pad_batch(chunk, tokenizer.pad_token_id)
            ids, labels, mask = (torch.tensor(x, device="cuda") for x in (ids, labels, mask))
            with torch.autocast("cuda", dtype=torch.float16):
                loss = model(input_ids=ids, attention_mask=mask, labels=labels).loss / args.accum
            scaler.scale(loss).backward()
            loss_sum += float(loss)
        scaler.unscale_(opt)
        torch.nn.utils.clip_grad_norm_(params, 1.0)
        scaler.step(opt)
        scaler.update()
        opt.zero_grad(set_to_none=True)
        print(f"step {step + 1}/{total} loss {loss_sum:.4f} elapsed {int(time.time() - t0)}s", flush=True)
        if (step + 1) % args.save_every == 0 or step + 1 == last:
            model.save_pretrained(out / "ckpt")
            torch.save(opt.state_dict(), out / "opt.pt")
            state_file.write_text(json.dumps({"step": step + 1, "total": total}))
    model.save_pretrained(out / "adapter")
    print("saved", out / "adapter", flush=True)


if __name__ == "__main__":
    main()
