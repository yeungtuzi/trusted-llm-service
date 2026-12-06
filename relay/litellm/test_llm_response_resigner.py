"""Unit tests for relay/litellm/llm_response_resigner.py (LiteLLM 1.112.2 CustomLogger)."""

from __future__ import annotations

import json
import os
import sys
import time
import unittest
from datetime import datetime, timezone

from fastapi import HTTPException
import litellm
from litellm.litellm_core_utils.litellm_logging import Logging
from litellm.litellm_core_utils.llm_response_utils.convert_dict_to_response import (
    convert_to_model_response_object,
)
from litellm.llms.openai.openai import model_dump_provider_response
from litellm.proxy.common_request_processing import (
    RETURN_RAW_MODEL_NAME_METADATA_KEY,
    _override_openai_response_model,
)
from litellm.types.utils import ModelResponse
from openai._models import construct_type
from openai.types.chat import ChatCompletion

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from llm_response_resigner import (  # noqa: E402
    LLMResponseResigner,
    load_response_signing_package,
    normalize_litellm_artifacts,
)

RS = load_response_signing_package()

SGLANG_SHAPE_BODY = {
    "id": "020268118ea04001b4465c3a542685e7",
    "object": "chat.completion",
    "created": 1796528286,
    "model": "Qwen3-0.6B",
    "choices": [
        {
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "<think>\nOkay, the user wants me",
                "reasoning_content": None,
                "tool_calls": None,
            },
            "logprobs": None,
            "finish_reason": "length",
            "matched_stop": None,
        }
    ],
    "usage": {
        "prompt_tokens": 14,
        "total_tokens": 22,
        "completion_tokens": 8,
        "prompt_tokens_details": None,
        "reasoning_tokens": 0,
    },
    "metadata": {
        "weight_version": "default",
        "weight_versions": [{"version": "default", "start": 0, "end": 8}],
    },
}

STANDARD_BODY = {
    "id": "chatcmpl-std-1",
    "object": "chat.completion",
    "created": 1796528286,
    "model": "Qwen3-0.6B",
    "choices": [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "Hello!"},
            "logprobs": None,
            "finish_reason": "stop",
        }
    ],
    "usage": {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12},
}


def _seed_key(seed_byte: int):
    return RS.signing.Ed25519PrivateKey.from_private_bytes(bytes([seed_byte]) * 32)


class TestLLMResponseResigner(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.origin_priv = _seed_key(21)
        self.origin_pub = RS.signing.public_key_of(self.origin_priv)
        self.origin_pem = RS.signing.private_key_to_pem(self.origin_priv)
        self.origin_pub_pem = RS.signing.public_key_to_pem(self.origin_pub).decode("ascii")
        self.origin_kid = RS.origin.derive_key_id(self.origin_pem)
        self.origin_pin = RS.signing.spki_sha256_hex(self.origin_pub)

        self.relay_priv = _seed_key(22)
        self.relay_pub = RS.signing.public_key_of(self.relay_priv)
        self.relay_pem = RS.signing.private_key_to_pem(self.relay_priv)
        self.relay_pub_pem = RS.signing.public_key_to_pem(self.relay_pub).decode("ascii")
        self.relay_kid = RS.origin.derive_key_id(self.relay_pem)
        self.relay_pin = RS.signing.spki_sha256_hex(self.relay_pub)

        self.registry_doc = {
            "version": 1,
            "deployments": [
                {
                    "deployment_id": "origin-qwen3-06b",
                    "role": "origin",
                    "model": "Qwen3-0.6B",
                    "signs_every_response": True,
                    "signing_keys": [
                        {
                            "key_id": self.origin_kid,
                            "alg": "ed25519",
                            "spki_sha256": self.origin_pin,
                            "valid_until": "2030-01-01T00:00:00Z",
                            "spki_pem": self.origin_pub_pem,
                        }
                    ],
                },
                {
                    "deployment_id": "relay-test-litellm",
                    "role": "relay",
                    "model": "Qwen3-0.6B",
                    "signs_every_response": True,
                    "signing_keys": [
                        {
                            "key_id": self.relay_kid,
                            "alg": "ed25519",
                            "spki_sha256": self.relay_pin,
                            "valid_until": "2030-01-01T00:00:00Z",
                            "spki_pem": self.relay_pub_pem,
                        }
                    ],
                },
            ],
        }
        self.resigner = LLMResponseResigner.from_config_dict(
            {
                "key_pem": self.relay_pem.decode("ascii"),
                "key_id": self.relay_kid,
                "deployment_id": "relay-test-litellm",
                "hash_mode": "jcs",
                "registry": self.registry_doc,
                "require_upstream_signature_models": ["Qwen3-0.6B", "qwen3-0.6b"],
            }
        )
        self.client_reg = self.resigner.registry
        self.nonce = "0123456789abcdef0123456789abcdef"
        self.req_bytes = b'{"model":"qwen3-0.6b","messages":[{"role":"user","content":"hi"}]}'
        self._prev_callbacks = list(litellm.callbacks)
        litellm.callbacks = [self.resigner]

    def tearDown(self) -> None:
        litellm.callbacks = self._prev_callbacks

    def _sign_origin(self, body_dict: dict, *, issued_at: int | None = None, hash_mode: str = "jcs"):
        now_ts = int(time.time()) if issued_at is None else issued_at
        raw_body = json.dumps(body_dict, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        orig_cfg = RS.origin.OriginSigningConfig.from_pem(
            key_pem=self.origin_pem,
            key_id=self.origin_kid,
            deployment_id="origin-qwen3-06b",
            model="Qwen3-0.6B",
            hash_mode=hash_mode,
        )
        binding = RS.origin.resolve_request_binding(
            nonce_header=self.nonce,
            digest_header=RS.hashing.sha256_hex(self.req_bytes),
            request_body=self.req_bytes,
            config=orig_cfg,
        )
        env = RS.origin.sign_origin_response_envelope(
            binding=binding,
            response_body=raw_body,
            config=orig_cfg,
            issued_at=now_ts,
        )
        return {**body_dict, "llm_signature": env}, env

    def _simulate_litellm_roundtrip(self, upstream_dict: dict, *, retain_original: bool = True):
        cc = construct_type(value=upstream_dict, type_=ChatCompletion)
        md = model_dump_provider_response(cc)
        log_obj = Logging(
            model="Qwen3-0.6B",
            messages=[{"role": "user", "content": "hi"}],
            stream=False,
            call_type="acompletion",
            start_time=datetime.now(timezone.utc),
            litellm_call_id="call-1",
            function_id="fn-1",
        )
        if retain_original:
            log_obj.post_call(input=[], api_key="sk-x", original_response=md)
        mr = convert_to_model_response_object(
            response_object=dict(md),
            model_response_object=ModelResponse(),
            hidden_params={"api_base": "http://127.0.0.1:8800/v1"},
        )
        data = {
            "model": "Qwen3-0.6B",
            "litellm_logging_obj": log_obj,
            "metadata": {"_llm_sig_requested_model": "qwen3-0.6b"},
        }
        return mr, data

    async def test_sglang_shape_via_original_response_verifies_green(self) -> None:
        signed_dict, _ = self._sign_origin(SGLANG_SHAPE_BODY)
        mr, data = self._simulate_litellm_roundtrip(signed_dict, retain_original=True)

        out = await self.resigner.async_post_call_success_hook(data, None, mr)
        self.assertIsInstance(out, dict)
        self.assertTrue(data["metadata"][RETURN_RAW_MODEL_NAME_METADATA_KEY])

        # Simulate LiteLLM post-hook tail: pop _hidden_params + _override_openai_response_model
        out.pop("_hidden_params", None)
        out = _override_openai_response_model(
            response_obj=out,
            requested_model="qwen3-0.6b",
            log_context="test",
            return_raw_model_name=data["metadata"][RETURN_RAW_MODEL_NAME_METADATA_KEY],
        )
        self.assertEqual(out["model"], "Qwen3-0.6B")
        self.assertEqual(out["llm_signature"]["requested_model"], "qwen3-0.6b")
        self.assertEqual(out["usage"]["reasoning_tokens"], 0)
        self.assertIn("matched_stop", out["choices"][0])

        wire_bytes = json.dumps(out, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        res = RS.verify.verify_response(
            self.req_bytes,
            wire_bytes,
            out["llm_signature"],
            self.client_reg,
            client_nonce=self.nonce,
            replay_cache=set(),
            signs_every_response=True,
            expected_min_depth=2,
        )
        self.assertEqual(res.status, "valid", res.message)
        self.assertEqual(res.severity, "green")
        self.assertEqual(res.depth, 2)
        self.assertEqual(res.attribution.verdict, "origin")
        self.assertEqual(res.attribution.matches, [True, True])

    async def test_candidate2_normalized_model_response_without_original_response(self) -> None:
        signed_dict, _ = self._sign_origin(STANDARD_BODY)
        mr, data = self._simulate_litellm_roundtrip(signed_dict, retain_original=False)

        out = await self.resigner.async_post_call_success_hook(data, None, mr)
        out.pop("_hidden_params", None)
        wire_bytes = json.dumps(out, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        res = RS.verify.verify_response(
            self.req_bytes,
            wire_bytes,
            out["llm_signature"],
            self.client_reg,
            client_nonce=self.nonce,
            replay_cache=set(),
        )
        self.assertEqual(res.status, "valid", res.message)
        self.assertEqual(res.attribution.verdict, "origin")

    async def test_pre_call_hook_forwards_only_binding_headers(self) -> None:
        data = {
            "model": "qwen3-0.6b",
            "proxy_server_request": {
                "headers": {
                    "authorization": "Bearer sk-secret-master",
                    "x-llm-nonce": self.nonce,
                    "x-llm-request-digest": RS.hashing.sha256_hex(self.req_bytes),
                },
                "body": {"model": "qwen3-0.6b"},
            },
            "metadata": {},
        }
        updated = await self.resigner.async_pre_call_hook(None, None, data, "acompletion")
        self.assertEqual(updated["extra_headers"]["X-LLM-Nonce"], self.nonce)
        self.assertEqual(
            updated["extra_headers"]["X-LLM-Request-Digest"],
            RS.hashing.sha256_hex(self.req_bytes),
        )
        self.assertNotIn("authorization", {k.lower() for k in updated["extra_headers"]})
        self.assertEqual(updated["metadata"]["_llm_sig_requested_model"], "qwen3-0.6b")

    async def test_fail_closed_on_tamper_forge_replay_unknown_and_missing(self) -> None:
        # 1) Content tamper
        signed_dict, _ = self._sign_origin(STANDARD_BODY)
        mr, data = self._simulate_litellm_roundtrip(signed_dict, retain_original=True)
        tampered_orig = json.loads(data["litellm_logging_obj"].model_call_details["original_response"])
        tampered_orig["choices"][0]["message"]["content"] = "Hacked!"
        data["litellm_logging_obj"].model_call_details["original_response"] = json.dumps(tampered_orig)
        mr.choices[0].message.content = "Hacked!"
        with self.assertRaises(HTTPException) as ctx1:
            await self.resigner.async_post_call_success_hook(data, None, mr)
        self.assertEqual(ctx1.exception.status_code, 502)

        # 2) Forged signature
        forged_dict, forged_env = self._sign_origin(STANDARD_BODY)
        forged_env = {**forged_env, "sig": RS.signing.sign_envelope(
            {k: v for k, v in forged_env.items() if k != "sig"}, _seed_key(99)
        )}
        forged_dict["llm_signature"] = forged_env
        mr2, data2 = self._simulate_litellm_roundtrip(forged_dict, retain_original=True)
        with self.assertRaises(HTTPException) as ctx2:
            await self.resigner.async_post_call_success_hook(data2, None, mr2)
        self.assertEqual(ctx2.exception.status_code, 502)

        # 3) Unknown deployment_id
        unk_dict, unk_env = self._sign_origin(STANDARD_BODY)
        unk_env = {**unk_env, "deployment_id": "rogue-origin"}
        unk_env["sig"] = RS.signing.sign_envelope(
            {k: v for k, v in unk_env.items() if k != "sig"}, self.origin_priv
        )
        unk_dict["llm_signature"] = unk_env
        mr3, data3 = self._simulate_litellm_roundtrip(unk_dict, retain_original=True)
        with self.assertRaises(HTTPException) as ctx3:
            await self.resigner.async_post_call_success_hook(data3, None, mr3)
        self.assertEqual(ctx3.exception.status_code, 502)

        # 4) Replay rejected on second delivery of same (key_id, nonce)
        ok_dict, _ = self._sign_origin(STANDARD_BODY)
        mr4a, data4a = self._simulate_litellm_roundtrip(ok_dict, retain_original=True)
        await self.resigner.async_post_call_success_hook(data4a, None, mr4a)
        mr4b, data4b = self._simulate_litellm_roundtrip(ok_dict, retain_original=True)
        with self.assertRaises(HTTPException) as ctx4:
            await self.resigner.async_post_call_success_hook(data4b, None, mr4b)
        self.assertEqual(ctx4.exception.status_code, 502)
        self.assertIn("replay", ctx4.exception.detail)

        # 5) Missing signature on required model -> HTTP 502
        mr5, data5 = self._simulate_litellm_roundtrip(STANDARD_BODY, retain_original=True)
        with self.assertRaises(HTTPException) as ctx5:
            await self.resigner.async_post_call_success_hook(data5, None, mr5)
        self.assertEqual(ctx5.exception.status_code, 502)

        # 6) Non-required unsigned model passes through untouched
        other_body = {**STANDARD_BODY, "model": "unsigned-demo-model"}
        mr6, data6 = self._simulate_litellm_roundtrip(other_body, retain_original=True)
        data6["model"] = "unsigned-demo-model"
        data6["metadata"] = {"_llm_sig_requested_model": "unsigned-demo-model"}
        out6 = await self.resigner.async_post_call_success_hook(data6, None, mr6)
        self.assertIs(out6, mr6)

    def test_normalize_litellm_artifacts_helper(self) -> None:
        raw = {
            "id": "x",
            "choices": [
                {"index": 0, "provider_specific_fields": {"matched_stop": None}},
                {"index": 1, "provider_specific_fields": {}},
            ],
            "llm_signature": {"v": 1},
            "_hidden_params": {"a": 1},
        }
        norm = normalize_litellm_artifacts(raw)
        self.assertNotIn("llm_signature", norm)
        self.assertNotIn("_hidden_params", norm)
        self.assertEqual(norm["choices"][0], {"index": 0, "matched_stop": None})
        self.assertEqual(norm["choices"][1], {"index": 1})


if __name__ == "__main__":
    unittest.main()
