"""Contract-only tests, no model weights or torch imported.

The kernel-loading tests at the end stand in a fake torch/transformers/peft for the
import, so the load kwargs can be checked without downloading anything.
"""
import contextlib
import http.client
import json
import os
import sys
import tempfile
import threading
import types
import unittest
from http.server import HTTPServer
from pathlib import Path

from forge_source_server import (
    BASE_MODEL,
    KERNELS_ENV,
    HubKernelUnavailable,
    adapter_fingerprint,
    build_predictor,
    disable_hub_kernels,
    kernel_free_load_kwargs,
    load_model,
    make_handler,
    validate_request,
)


class SourceContractTests(unittest.TestCase):
    def request(self, data, headers=None, path="/predict", model_id=BASE_MODEL + "+forge-adapter"):
        server = HTTPServer(
            ("127.0.0.1", 0), make_handler(lambda code: 0.75, "a" * 64, model_id)
        )
        thread = threading.Thread(target=server.handle_request)
        thread.start()
        client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        try:
            client.request("POST", path, json.dumps(data), headers or {})
            response = client.getresponse()
            return response.status, response.read()
        finally:
            client.close()
            thread.join(timeout=5)
            server.server_close()

    def payload(self):
        return {"contract": "forge-source-v1", "language": "c", "functionId": "abc", "code": "int f(){return 0;}"}

    def test_prediction_contract(self):
        status, body = self.request(self.payload())
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["functionId"], "abc")
        self.assertEqual(result["score"], 0.75)
        self.assertFalse(result["truncated"])
        self.assertNotIn("code", result)

    def test_model_id_is_what_the_server_serves(self):
        # A merged folder is labelled -code-only: the contract carries no evidence,
        # so its scores are not arm C's measured configuration.
        merged = BASE_MODEL + "+forge-arm-c-merged-code-only"
        status, body = self.request(self.payload(), model_id=merged)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["modelId"], merged)

    def test_browser_origin_rejected(self):
        status, _ = self.request(self.payload(), {"Origin": "https://example.com"})
        self.assertEqual(status, 403)

    def test_bad_host_rejected(self):
        status, _ = self.request(self.payload(), {"Host": "evil.test"})
        self.assertEqual(status, 403)

    def test_invalid_language_rejected(self):
        data = self.payload()
        data["language"] = "python"
        self.assertEqual(self.request(data)[0], 422)

    def test_path_rejected(self):
        self.assertEqual(self.request(self.payload(), path="/other")[0], 404)

    def test_oversized_function_rejected(self):
        data = self.payload()
        data["code"] = "x" * 3501
        with self.assertRaises(ValueError):
            validate_request(data)

    def test_no_weights_is_not_base_model_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "adapter_config.json").write_text(json.dumps({"base_model_name_or_path": BASE_MODEL}))
            with self.assertRaises(ValueError):
                adapter_fingerprint(directory)

    def test_fingerprint_changes_with_weights(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "adapter_config.json").write_text(json.dumps({"base_model_name_or_path": BASE_MODEL}))
            weights = path / "adapter_model.safetensors"
            weights.write_bytes(b"mock-test-weights-not-real")
            first = adapter_fingerprint(directory)
            weights.write_bytes(b"different-mock-weights")
            self.assertNotEqual(first, adapter_fingerprint(directory))
            self.assertEqual(len(first), 64)


class _FakeTokenizer:
    pad_token = None
    eos_token = "<eos>"

    def encode(self, text, add_special_tokens=False):
        return [1] if text == " yes" else [0]

    def apply_chat_template(self, messages, tokenize=False, add_generation_prompt=True):
        return "prompt"


class _FakeModel:
    device = "cpu"

    def eval(self):
        return self


def fake_transformers(captured, error=None):
    """A transformers module whose model loader records the kwargs it was given."""
    module = types.ModuleType("transformers")

    class AutoModelForCausalLM:
        @classmethod
        def from_pretrained(cls, source, use_kernels=None, **kwargs):
            captured.append({"source": source, "use_kernels": use_kernels, **kwargs})
            if error is not None:
                raise error
            return _FakeModel()

    class AutoTokenizer:
        @classmethod
        def from_pretrained(cls, source, **kwargs):
            return _FakeTokenizer()

    module.AutoModelForCausalLM = AutoModelForCausalLM
    module.AutoTokenizer = AutoTokenizer
    module.BitsAndBytesConfig = lambda **kwargs: kwargs
    return module


def fake_torch():
    module = types.ModuleType("torch")
    module.float16 = "float16"
    module.float32 = "float32"
    return module


@contextlib.contextmanager
def fake_modules(**modules):
    saved = {name: sys.modules.get(name) for name in modules}
    sys.modules.update(modules)
    try:
        yield
    finally:
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module


class KernelLoadingTests(unittest.TestCase):
    """No load path may fetch or import a Hub kernel (transformers 5.25+ default)."""

    def setUp(self):
        self.saved_switch = os.environ.pop(KERNELS_ENV, None)

    def tearDown(self):
        os.environ.pop(KERNELS_ENV, None)
        if self.saved_switch is not None:
            os.environ[KERNELS_ENV] = self.saved_switch

    def merged_folder(self, directory):
        path = Path(directory)
        (path / "config.json").write_text(json.dumps({"architectures": ["Qwen2ForCausalLM"]}))
        (path / "model-00001-of-00001.safetensors").write_bytes(b"mock-merged-weights")
        return directory

    def test_merged_folder_load_asks_for_no_hub_kernels(self):
        from forge_score_offline import build_predictor as build_offline_predictor

        captured = []
        with tempfile.TemporaryDirectory() as directory:
            self.merged_folder(directory)
            with fake_modules(torch=fake_torch(), transformers=fake_transformers(captured)):
                build_offline_predictor(directory, "cpu", 1024)
        self.assertEqual(len(captured), 1)
        self.assertIs(captured[0]["use_kernels"], False)
        self.assertEqual(captured[0]["device_map"], {"": "cpu"})
        self.assertEqual(os.environ[KERNELS_ENV], "0")

    def test_adapter_load_asks_for_no_hub_kernels(self):
        # forge_score_functions.py, the adapter scorer, builds through this function too.
        captured = []
        peft = types.ModuleType("peft")

        class PeftModel:
            @classmethod
            def from_pretrained(cls, model, source, is_trainable=False):
                return model

        peft.PeftModel = PeftModel
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "adapter_config.json").write_text(
                json.dumps({"base_model_name_or_path": BASE_MODEL})
            )
            (path / "adapter_model.safetensors").write_bytes(b"mock-adapter-weights")
            with fake_modules(torch=fake_torch(), transformers=fake_transformers(captured), peft=peft):
                build_predictor(directory, "cpu", 1024)
        self.assertEqual(captured[0]["source"], BASE_MODEL)
        self.assertIs(captured[0]["use_kernels"], False)
        self.assertEqual(os.environ[KERNELS_ENV], "0")

    def test_kernel_import_failure_is_one_clear_sentence(self):
        class KernelLoader:
            @staticmethod
            def from_pretrained(source, **kwargs):
                raise ModuleNotFoundError("No module named 'triton'")

        with self.assertRaises(HubKernelUnavailable) as caught:
            load_model(KernelLoader, "Qwen/Qwen2.5-Coder-1.5B-Instruct", {"use_kernels": False})
        message = str(caught.exception)
        self.assertIn("triton", message.lower())
        self.assertIn(f"{KERNELS_ENV}=0", message)
        self.assertIn("Windows", message)
        self.assertNotIn("Traceback", message)
        self.assertIsInstance(caught.exception.__cause__, ModuleNotFoundError)

    def test_other_import_errors_are_not_rewritten(self):
        class OtherLoader:
            @staticmethod
            def from_pretrained(source, **kwargs):
                raise ModuleNotFoundError("No module named 'sentencepiece'")

        with self.assertRaises(ModuleNotFoundError):
            load_model(OtherLoader, "Qwen/Qwen2.5-Coder-1.5B-Instruct", {})

    def test_kwarg_is_only_passed_where_the_loader_takes_it(self):
        class Newer:
            @staticmethod
            def from_pretrained(source, use_kernels=None, **kwargs):
                return None

        class Older:
            @staticmethod
            def from_pretrained(source, **kwargs):
                return None

        self.assertEqual(kernel_free_load_kwargs(Newer), {"use_kernels": False})
        self.assertEqual(kernel_free_load_kwargs(Older), {})

    def test_explicit_switch_value_is_left_alone(self):
        os.environ[KERNELS_ENV] = "1"
        disable_hub_kernels()
        self.assertEqual(os.environ[KERNELS_ENV], "1")


if __name__ == "__main__":
    unittest.main()