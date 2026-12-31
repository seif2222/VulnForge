r"""Local-only experimental Forge adapter service. No demo/stub inference path.
Run from the repository root after installing requirements-forge-source.txt.

Two model sources, one contract:

- `--adapter <folder>` serves a PEFT adapter on the base model (the arm A and v2 path).
- `--model <folder>` serves a merged model folder (the shipped arm C weights). The
  default is the shipped arm C folder, `E:\forge\models\forge-armC-merged` or
  whatever VULNFORGE_FORGE_MODEL names.

This service sends the function body only, so a merged arm C folder served here is
scored with the code-only prompt (arm A's), NOT with arm C's evidence prompt. That
is why its model id says `-code-only`: arm C's published numbers come from
scripts/forge_score_offline.py, which sends the evidence prompt and writes a scores
file `vulnforge audit --forge-scores` imports. Use this server for a live endpoint,
and the offline scorer for arm C's measured configuration.
"""
import argparse
import hashlib
import inspect
import json
import math
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

CONTRACT = "forge-source-v1"
BASE_MODEL = "Qwen/Qwen2.5-Coder-1.5B-Instruct"
SYSTEM_PROMPT = "You are Forge, a security expert that detects vulnerabilities in code."
USER_TEMPLATE = (
    "Analyze this function and answer exactly one line: "
    "'vulnerable: yes' or 'vulnerable: no'.\n\n```c\n{code}\n```"
)

KERNELS_ENV = "USE_HUB_KERNELS"

# transformers 5.25 made Hub kernels the default in from_pretrained: loading a Qwen2 model
# fetches kernels-community/liger-kernels for its RMSNorm and imports it. That build is
# Triton, and Triton has no Windows wheel, so a CUDA load on Windows dies with "No module
# named 'triton'" after downloading the kernel. Forge is measured on the plain PyTorch
# forward, and a merged folder is meant to load with no network at all, so both loaders
# ask for kernels off: the environment switch below and the from_pretrained kwarg.
KERNEL_CRASH_MESSAGE = (
    "transformers tried to load a Hub kernel (liger-kernels) and its Triton build is not "
    "installed; Triton has no Windows wheel. Forge scores on the plain PyTorch forward: "
    f"set {KERNELS_ENV}=0 and run again (scripts/forge_score_offline.py does it for you)."
)


def disable_hub_kernels():
    """Ask transformers for the plain PyTorch forward, before transformers is imported.

    `USE_HUB_KERNELS` is read once, when transformers.integrations.hub_kernels is
    imported, so this has to run first. A value already in the environment is left
    alone: asking for kernels stays possible, and a machine without Triton says why it
    cannot load one.
    """
    os.environ.setdefault(KERNELS_ENV, "0")


def kernel_free_load_kwargs(loader):
    """`use_kernels=False` for a loader that takes it, `{}` for one that does not.

    The kwarg exists from transformers 5.25, where kernels became the default. Older
    releases never kernelize on their own, so they need neither this nor the switch.
    """
    if "use_kernels" in inspect.signature(loader.from_pretrained).parameters:
        return {"use_kernels": False}
    return {}


class HubKernelUnavailable(RuntimeError):
    """A Hub kernel was attempted and its build cannot load on this machine."""


def load_model(loader, source, load):
    """from_pretrained, with a failed kernel import reported as one sentence."""
    try:
        return loader.from_pretrained(source, **load)
    except ImportError as error:
        message = str(error).lower()
        if "triton" in message or "kernel" in message:
            raise HubKernelUnavailable(KERNEL_CRASH_MESSAGE) from error
        raise


def adapter_fingerprint(folder):
    folder = Path(folder).resolve(strict=True)
    config = json.loads((folder / "adapter_config.json").read_text(encoding="utf8"))
    if config.get("base_model_name_or_path") != BASE_MODEL:
        raise ValueError("Adapter base model does not match the trained Qwen Coder model")
    weights = sorted(folder.glob("adapter_model*.safetensors"))
    # Pickle .bin weights are deliberately not loaded by this service.
    if not weights or any(p.is_symlink() for p in weights):
        raise ValueError("Provide non-symlink adapter_model*.safetensors weights")
    digest = hashlib.sha256()
    for path in [folder / "adapter_config.json", *weights]:
        digest.update(path.name.encode("utf8"))
        with path.open("rb") as file:
            for block in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(block)
    return digest.hexdigest()


def validate_request(data):
    if not isinstance(data, dict) or data.get("contract") != CONTRACT or data.get("language") != "c":
        raise ValueError("Unsupported request contract/language")
    if not isinstance(data.get("functionId"), str) or not 1 <= len(data["functionId"]) <= 128:
        raise ValueError("Missing function ID")
    code = data.get("code")
    if not isinstance(code, str) or not 1 <= len(code) <= 3500:
        raise ValueError("Empty/oversized function; input is never silently truncated")
    return code


def build_predictor(adapter_dir, device, max_tokens):
    disable_hub_kernels()  # before the first transformers import, so the switch applies
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    fingerprint = adapter_fingerprint(adapter_dir)
    # The evaluated notebook used the base tokenizer, not an arbitrary adapter tokenizer.
    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL, trust_remote_code=False)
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
        load.update(
            quantization_config=BitsAndBytesConfig(
                load_in_4bit=True, bnb_4bit_quant_type="nf4",
                bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=torch.float16,
            ),
            torch_dtype=torch.float16, device_map={"": 0},
        )
    else:
        load.update(torch_dtype=torch.float32, device_map={"": "cpu"})
    model = load_model(AutoModelForCausalLM, BASE_MODEL, load)
    model = PeftModel.from_pretrained(model, adapter_dir, is_trainable=False)
    model.eval()

    def render(user_content):
        return tokenizer.apply_chat_template(
            [{"role": "system", "content": SYSTEM_PROMPT},
             {"role": "user", "content": user_content}],
            tokenize=False, add_generation_prompt=True,
        ) + "vulnerable:"

    def predict(code, user_text=None, extra_tokens=0):
        # user_text lets an experiment arm swap the user message. The token limit still
        # applies to the code-only prompt, so every arm keeps and drops the same rows;
        # extra_tokens is the headroom the arm's own prompt may use on top of it.
        gate = tokenizer(render(USER_TEMPLATE.format(code=code)), return_tensors="pt",
                         truncation=False, add_special_tokens=False)
        if gate["input_ids"].shape[1] > max_tokens:
            raise ValueError("Function exceeds token limit; not truncated")
        inputs = gate if user_text is None else tokenizer(
            render(user_text), return_tensors="pt", truncation=False, add_special_tokens=False)
        if inputs["input_ids"].shape[1] > max_tokens + extra_tokens:
            raise ValueError("Function exceeds token limit; not truncated")
        inputs = {key: value.to(model.device) for key, value in inputs.items()}
        # Only last-position vocabulary logits. Never materialize [tokens, vocabulary].
        with torch.inference_mode():
            logits = model(**inputs, logits_to_keep=1, use_cache=False).logits[0, -1].float()
        score = float((logits[yes_ids[0]] - logits[no_ids[0]]).item())
        if not math.isfinite(score):
            raise ValueError("Nonfinite score")
        return score

    return predict, fingerprint


def make_handler(predict, fingerprint, model_id):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(60)

        def log_message(self, *_args):
            pass  # No source code, prompts or raw model output in request logs.

        def do_POST(self):
            try:
                if self.path != "/predict":
                    self.send_error(404)
                    return
                # Require the numeric loopback Host. No browser CORS or Origin traffic.
                if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}" or self.headers.get("Origin") is not None:
                    self.send_error(403)
                    return
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 20000:
                    self.send_error(413)
                    return
                data = json.loads(self.rfile.read(length))
                code = validate_request(data)
                score = predict(code)
                body = json.dumps({
                    "contract": CONTRACT, "functionId": data["functionId"],
                    "modelId": model_id, "adapterSha256": fingerprint,
                    "score": score, "truncated": False,
                }, allow_nan=False).encode("utf8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (ValueError, KeyError, TypeError):
                self.send_error(422, "Invalid or oversized inference request")
            except Exception:
                self.send_error(503, "Inference unavailable; no safety conclusion")

    return Handler


def build_merged_predictor(model_dir, device, max_tokens, precision="auto"):
    """A merged folder, through the offline scorer's own builder, so both agree.

    Imported here, not at module level: forge_score_offline imports this module for
    the prompt and the adapter fingerprint, and a top-level import would be circular.
    """
    from forge_score_offline import build_predictor as build_offline_predictor

    return build_offline_predictor(model_dir, device, max_tokens, precision)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--adapter", default="", help="PEFT adapter folder")
    source.add_argument(
        "--model",
        default="",
        help=(
            "Merged model folder (config.json + model*.safetensors). "
            "Default: the shipped arm C folder, $VULNFORGE_FORGE_MODEL or "
            r"E:\forge\models\forge-armC-merged"
        ),
    )
    parser.add_argument("--device", choices=["cpu", "cuda"], default="cpu")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--max-tokens", type=int, default=1024)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not 64 <= args.max_tokens <= 4096:
        parser.error("port/token limit out of range")
    if not args.adapter and not args.model:
        from forge_score_offline import SHIPPED_MODEL_DIR

        args.model = SHIPPED_MODEL_DIR
    if args.adapter:
        try:
            predict, fingerprint = build_predictor(args.adapter, args.device, args.max_tokens)
        except HubKernelUnavailable as error:
            raise SystemExit(f"forge: {error}") from None
        model_id = BASE_MODEL + "+forge-adapter"
        prompt = "code only (arm A / v2 prompt)"
    else:
        try:
            predict, fingerprint = build_merged_predictor(args.model, args.device, args.max_tokens)
        except HubKernelUnavailable as error:
            raise SystemExit(f"forge: {error}") from None
        except (OSError, ValueError) as error:
            parser.error(f"not a usable merged model folder: {args.model} ({error})")
        # Not arm C's measured configuration: the contract carries the function body
        # only, and arm C was measured with the scanner's evidence in the prompt.
        model_id = BASE_MODEL + "+forge-arm-c-merged-code-only"
        prompt = "code only (arm C weights, arm A prompt; not arm C's measured numbers)"
    server = HTTPServer(("127.0.0.1", args.port), make_handler(predict, fingerprint, model_id))
    server.timeout = 30
    print(f"Forge source {model_id} {fingerprint}: http://127.0.0.1:{args.port}/predict (loopback only)")
    print(f"prompt: {prompt}")
    if not args.adapter:
        print("For arm C's measured numbers, score offline: python scripts/forge_score_offline.py "
              "--mode both --evidence <evidence.jsonl> --out forge-scores.json, then "
              "vulnforge audit <project> --forge-scores forge-scores.json")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
