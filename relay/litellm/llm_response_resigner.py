"""LiteLLM CustomLogger plugin for trusted-llm-service v0.7 relay re-signing.

Algorithm (handoff §5 + protocol v0.7 §5.2bis / §13):
1. ``async_pre_call_hook`` forwards client ``X-LLM-Nonce`` and
   ``X-LLM-Request-Digest`` headers via ``data["extra_headers"]`` and records the
   client-requested model name before alias resolution.
2. ``async_post_call_success_hook`` extracts the upstream envelope ``E_up`` from
   ``response.llm_signature`` (or ``original_response`` / ``X-LLM-Signature``
   header), recovers the pre-mutation body via LiteLLM's retained
   ``original_response`` JSON (primary) or artifact-normalized ``ModelResponse``
   (fallback), verifies the full upstream chain against the out-of-band pinned
   ``Registry`` + bounded replay cache using ``relay.verify_upstream_chain``,
   and signs a new ``role=relay`` envelope with ``hash_mode="jcs"`` and
   ``child_hash=H_up``.
3. Returns a plain ``dict`` carrying the clean content plus the replacement
   ``llm_signature`` and stamps ``return_raw_model_name=True`` in request
   metadata so post-hook model rewriting does not break the seal.

Fails closed with HTTP 502 on any verification, key-pin, replay, or missing-
signature policy failure.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import sys
from collections import OrderedDict
from types import ModuleType
from typing import Any, Iterable, Mapping

from fastapi import HTTPException
from litellm.integrations.custom_logger import CustomLogger

try:
    from litellm.proxy.common_request_processing import (
        RETURN_RAW_MODEL_NAME_METADATA_KEY,
    )
except ImportError:  # pragma: no cover - verified literal in LiteLLM 1.112.2
    RETURN_RAW_MODEL_NAME_METADATA_KEY = "return_raw_model_name"

try:
    from litellm.proxy.utils import model_dump_with_preserved_fields
except ImportError:  # pragma: no cover
    model_dump_with_preserved_fields = None

_REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
_DEFAULT_SIGNING_DIR = (
    os.environ.get("TRUSTED_LLM_SIGNING_DIR", "").strip()
    or os.path.join(_REPO_ROOT, "signing")
)
_PKG_NAME = "_trusted_llm_response_signing"


class _BoundedReplaySet:
    """Bounded ``set``-compatible ``(key_id, nonce)`` cache backed by OrderedDict."""

    def __init__(self, max_entries: int = 16384) -> None:
        self._max_entries = max(1, int(max_entries))
        self._entries: OrderedDict[tuple[str, str], None] = OrderedDict()

    def __contains__(self, item: object) -> bool:
        return item in self._entries

    def __len__(self) -> int:
        return len(self._entries)

    def __bool__(self) -> bool:
        return bool(self._entries)

    def add(self, item: tuple[str, str]) -> None:
        if item in self._entries:
            self._entries.move_to_end(item)
            return
        self._entries[item] = None
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def update(self, items: Iterable[tuple[str, str]]) -> None:
        for item in items:
            self.add(item)


def load_response_signing_package(signing_dir: str | None = None) -> ModuleType:
    """Load ``response_signing`` cleanly via importlib without polluting ``sys.path``."""
    resolved = os.path.abspath(
        os.path.expanduser(signing_dir or _DEFAULT_SIGNING_DIR)
    )
    init_path = os.path.join(resolved, "__init__.py")
    if not os.path.isfile(init_path):
        raise FileNotFoundError(f"response_signing package not found at {resolved}")

    existing = sys.modules.get(_PKG_NAME)
    if existing is not None and getattr(existing, "_loaded_from", None) == resolved:
        return existing

    # Remove stale submodule entries if reloading from a different directory.
    for name in list(sys.modules):
        if name == _PKG_NAME or name.startswith(_PKG_NAME + "."):
            del sys.modules[name]

    spec = importlib.util.spec_from_file_location(
        _PKG_NAME, init_path, submodule_search_locations=[resolved]
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load response_signing spec from {init_path}")
    pkg = importlib.util.module_from_spec(spec)
    pkg._loaded_from = resolved  # type: ignore[attr-defined]
    sys.modules[_PKG_NAME] = pkg
    spec.loader.exec_module(pkg)

    for sub in (
        "canonical",
        "envelope",
        "errors",
        "hashing",
        "origin",
        "registry",
        "relay",
        "sealing",
        "signing",
        "verify",
    ):
        importlib.import_module(f"{_PKG_NAME}.{sub}")
    return pkg


def load_registry_from_spec(
    doc_or_path: dict[str, Any] | str | os.PathLike[str],
    *,
    base_dir: str | None = None,
    rs_pkg: ModuleType | None = None,
):
    """Load a §8 Registry document/path, bind out-of-band SPKI PEMs, and check pins."""
    rs = rs_pkg or load_response_signing_package()
    if isinstance(doc_or_path, (str, os.PathLike)):
        path = os.path.abspath(os.path.expanduser(os.fspath(doc_or_path)))
        if base_dir is None:
            base_dir = os.path.dirname(path)
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    else:
        doc = doc_or_path
        if base_dir is None:
            base_dir = _REPO_ROOT

    reg = rs.registry.registry_from_dict(doc)
    for dep in doc.get("deployments", []):
        dep_id = dep["deployment_id"]
        rec = reg.get_deployment(dep_id)
        for k_doc, k_obj in zip(dep.get("signing_keys", []), rec.signing_keys):
            if k_doc.get("spki_pem"):
                pem_raw = k_doc["spki_pem"]
                k_obj.spki_pem = (
                    pem_raw.encode("ascii") if isinstance(pem_raw, str) else pem_raw
                )
            elif k_doc.get("spki_pem_path"):
                pem_path = os.path.expanduser(k_doc["spki_pem_path"])
                if not os.path.isabs(pem_path):
                    pem_path = os.path.join(base_dir, pem_path)
                with open(pem_path, "rb") as pfh:
                    k_obj.spki_pem = pfh.read()
            reg.check_key_pin(k_obj)
    return reg


def normalize_litellm_artifacts(body_dict: Mapping[str, Any]) -> dict[str, Any]:
    """Return a clean copy of a response dict without LiteLLM-injected artifacts."""
    cleaned = copy.deepcopy(dict(body_dict))
    cleaned.pop("llm_signature", None)
    cleaned.pop("_hidden_params", None)
    choices = cleaned.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            psf = choice.get("provider_specific_fields")
            if isinstance(psf, dict):
                psf_copy = dict(psf)
                if "matched_stop" in psf_copy and "matched_stop" not in choice:
                    choice["matched_stop"] = psf_copy.pop("matched_stop")
                if not psf_copy:
                    choice.pop("provider_specific_fields", None)
                else:
                    choice["provider_specific_fields"] = psf_copy
    return cleaned


def _lookup_header_ci(headers: Any, target: str) -> str | None:
    if not isinstance(headers, Mapping):
        return None
    target_l = target.lower()
    for k, v in headers.items():
        if isinstance(k, str) and k.lower() == target_l and isinstance(v, str) and v:
            return v
    return None


def _extract_hidden_params(response: Any) -> dict[str, Any]:
    if isinstance(response, dict):
        hp = response.get("_hidden_params")
        return dict(hp) if isinstance(hp, dict) else {}
    hp = getattr(response, "_hidden_params", None)
    return dict(hp) if isinstance(hp, dict) else {}


def _dump_response_dict(response: Any) -> dict[str, Any]:
    if isinstance(response, dict):
        return dict(response)
    if callable(model_dump_with_preserved_fields):
        try:
            return dict(model_dump_with_preserved_fields(response, exclude_unset=True))
        except Exception:  # pragma: no cover - defensive fallback
            pass
    if hasattr(response, "model_dump"):
        return dict(response.model_dump(exclude_none=True, exclude_unset=True))
    raise TypeError(f"unsupported response type for re-signing: {type(response).__name__}")


def _resolve_path(path: str, base_dir: str | None) -> str:
    expanded = os.path.expanduser(path)
    if not os.path.isabs(expanded) and base_dir:
        return os.path.abspath(os.path.join(base_dir, expanded))
    return os.path.abspath(expanded)


class LLMResponseResigner(CustomLogger):
    """CustomLogger verifying upstream signature chains and attaching relay envelopes."""

    reads_original_response = True

    def __init__(
        self,
        *,
        signing_config=None,
        registry=None,
        rs_pkg: ModuleType | None = None,
        require_upstream_signature_models: Iterable[str] = (),
        require_all_signed: bool = False,
        enabled: bool = True,
        max_replay_entries: int = 16384,
        allow_env_reload: bool = False,
    ) -> None:
        super().__init__()
        self.rs = rs_pkg or load_response_signing_package()
        self.signing_config = signing_config
        self.registry = registry
        self.require_upstream_signature_models = frozenset(
            m for m in require_upstream_signature_models if m
        )
        self.require_all_signed = bool(require_all_signed)
        self.enabled = bool(enabled)
        self._allow_env_reload = bool(allow_env_reload)
        self._replay_cache = _BoundedReplaySet(max_entries=max_replay_entries)

    @classmethod
    def from_config_dict(
        cls,
        cfg: Mapping[str, Any],
        *,
        base_dir: str | None = None,
    ) -> "LLMResponseResigner":
        rs = load_response_signing_package(cfg.get("signing_dir"))
        if cfg.get("key_pem") is not None:
            raw_pem = cfg["key_pem"]
            key_pem = raw_pem.encode("ascii") if isinstance(raw_pem, str) else raw_pem
        elif cfg.get("key_path"):
            key_path = _resolve_path(str(cfg["key_path"]), base_dir)
            with open(key_path, "rb") as fh:
                key_pem = fh.read()
        else:
            raise ValueError("resigner config requires key_path or key_pem")

        deployment_id = cfg.get("deployment_id")
        if not deployment_id:
            raise ValueError("resigner config requires deployment_id")

        signing_config = rs.relay.RelaySigningConfig.from_pem(
            key_pem=key_pem,
            key_id=cfg.get("key_id") or None,
            deployment_id=str(deployment_id),
            model=cfg.get("model") or None,
            alg=str(cfg.get("alg") or "ed25519"),
            hash_mode=str(cfg.get("hash_mode") or "jcs"),
        )

        if "registry" in cfg and cfg["registry"] is not None:
            reg = load_registry_from_spec(cfg["registry"], base_dir=base_dir, rs_pkg=rs)
        elif cfg.get("registry_path"):
            reg = load_registry_from_spec(
                _resolve_path(str(cfg["registry_path"]), base_dir),
                base_dir=base_dir,
                rs_pkg=rs,
            )
        else:
            raise ValueError("resigner config requires registry_path or registry")

        req_models = cfg.get("require_upstream_signature_models") or ()
        if isinstance(req_models, str):
            req_models = [s.strip() for s in req_models.split(",") if s.strip()]

        return cls(
            signing_config=signing_config,
            registry=reg,
            rs_pkg=rs,
            require_upstream_signature_models=req_models,
            require_all_signed=bool(cfg.get("require_all_signed", False)),
            enabled=bool(cfg.get("enabled", True)),
            max_replay_entries=int(cfg.get("max_replay_entries", 16384)),
        )

    @classmethod
    def from_config_file(cls, path: str) -> "LLMResponseResigner":
        resolved = os.path.abspath(os.path.expanduser(path))
        with open(resolved, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        return cls.from_config_dict(cfg, base_dir=os.path.dirname(resolved))

    @classmethod
    def from_env(cls) -> "LLMResponseResigner":
        cfg_path = os.environ.get("LLM_RESIGN_CONFIG", "").strip()
        if cfg_path:
            return cls.from_config_file(cfg_path)

        key_path = os.environ.get("LLM_RESIGN_KEY_PATH", "").strip()
        if not key_path:
            return cls(enabled=False, allow_env_reload=True)

        req_raw = os.environ.get("LLM_RESIGN_REQUIRED_MODELS", "")
        cfg = {
            "signing_dir": os.environ.get("LLM_RESIGN_SIGNING_DIR", "").strip() or None,
            "key_path": key_path,
            "key_id": os.environ.get("LLM_RESIGN_KEY_ID", "").strip() or None,
            "deployment_id": os.environ.get("LLM_RESIGN_DEPLOYMENT_ID", "").strip(),
            "model": os.environ.get("LLM_RESIGN_MODEL", "").strip() or None,
            "hash_mode": os.environ.get("LLM_RESIGN_HASH_MODE", "jcs").strip() or "jcs",
            "registry_path": os.environ.get("LLM_RESIGN_REGISTRY_PATH", "").strip(),
            "require_upstream_signature_models": [
                s.strip() for s in req_raw.split(",") if s.strip()
            ],
            "require_all_signed": os.environ.get("LLM_RESIGN_REQUIRE_ALL", "") == "1",
        }
        return cls.from_config_dict(cfg, base_dir=_REPO_ROOT)

    def _maybe_reload_from_env(self) -> None:
        if not self._allow_env_reload:
            return
        self._allow_env_reload = False
        fresh = self.from_env()
        if fresh.enabled:
            self.rs = fresh.rs
            self.signing_config = fresh.signing_config
            self.registry = fresh.registry
            self.require_upstream_signature_models = fresh.require_upstream_signature_models
            self.require_all_signed = fresh.require_all_signed
            self.enabled = True

    def _model_requires_signature(self, *names: Any) -> bool:
        if self.require_all_signed:
            return True
        return any(
            isinstance(n, str) and n in self.require_upstream_signature_models
            for n in names
        )

    def _extract_upstream_envelope(
        self, response: Any, model_call_details: Mapping[str, Any]
    ) -> tuple[Any, dict[str, Any] | None]:
        """Return ``(envelope_or_None, parsed_original_response_dict_or_None)``."""
        orig_dict: dict[str, Any] | None = None
        orig_raw = model_call_details.get("original_response")
        if isinstance(orig_raw, dict):
            if "litellm_note" not in orig_raw and (
                "choices" in orig_raw or "model" in orig_raw or "id" in orig_raw
            ):
                orig_dict = dict(orig_raw)
        elif isinstance(orig_raw, str) and orig_raw.lstrip().startswith("{"):
            try:
                parsed = json.loads(orig_raw)
                if (
                    isinstance(parsed, dict)
                    and "litellm_note" not in parsed
                    and ("choices" in parsed or "model" in parsed or "id" in parsed)
                ):
                    orig_dict = parsed
            except ValueError:
                orig_dict = None

        env = None
        if isinstance(response, dict):
            env = response.get("llm_signature")
        else:
            env = getattr(response, "llm_signature", None)
            if env is None:
                extra = getattr(response, "__pydantic_extra__", None)
                if isinstance(extra, dict):
                    env = extra.get("llm_signature")

        if env is None and orig_dict is not None:
            env = orig_dict.get("llm_signature")

        if env is None:
            resp_headers = model_call_details.get("response_headers")
            if not isinstance(resp_headers, Mapping):
                resp_headers = _extract_hidden_params(response).get("headers")
            hdr_val = _lookup_header_ci(resp_headers, "x-llm-signature")
            if hdr_val is not None:
                try:
                    env = self.rs.envelope.decode_header(hdr_val)
                except self.rs.errors.SignatureError as exc:
                    raise HTTPException(
                        status_code=502,
                        detail=f"invalid upstream X-LLM-Signature header [{exc.code}]: {exc.message}",
                    ) from exc

        return env, orig_dict

    def _canonicalize_candidate(self, cand: dict[str, Any]) -> bytes:
        """JCS-canonicalize a candidate body, mapping non-protocol exceptions
        to clean 502s (P2c / audit P2-2: NaN/Infinity and deep nesting used to
        escape as raw ValueError/RecursionError → HTTP 500 without a §9 code).
        """
        try:
            return self.rs.canonical.canonicalize_bytes(cand)
        except RecursionError as exc:
            raise HTTPException(
                status_code=502,
                detail="candidate response nesting too deep [depth_exceeded]",
            ) from exc
        except (ValueError, self.rs.errors.SignatureError) as exc:
            raise HTTPException(
                status_code=502,
                detail=f"candidate response not canonicalizable [jcs_error]: {exc}",
            ) from exc

    async def async_pre_call_hook(
        self,
        user_api_key_dict: Any,
        cache: Any,
        data: dict[str, Any],
        call_type: Any,
    ) -> dict[str, Any]:
        self._maybe_reload_from_env()
        if not self.enabled or not isinstance(data, dict):
            return data

        proxy_req = data.get("proxy_server_request")
        proxy_req = proxy_req if isinstance(proxy_req, Mapping) else {}
        metadata = data.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
            data["metadata"] = metadata

        # Capture client-requested model before alias/routing rewrite.
        body_snap = proxy_req.get("body")
        client_model = (
            body_snap.get("model")
            if isinstance(body_snap, Mapping) and isinstance(body_snap.get("model"), str)
            else data.get("model")
        )
        if isinstance(client_model, str) and client_model and "_llm_sig_requested_model" not in metadata:
            metadata["_llm_sig_requested_model"] = client_model

        # Forward only X-LLM-Nonce and X-LLM-Request-Digest (never Authorization).
        hdr_sources = (proxy_req.get("headers"), metadata.get("headers"))
        forwarded: dict[str, str] = {}
        for canonical_name in ("X-LLM-Nonce", "X-LLM-Request-Digest"):
            for src in hdr_sources:
                val = _lookup_header_ci(src, canonical_name)
                if val is not None:
                    forwarded[canonical_name] = val
                    break

        if forwarded:
            existing_extra = data.get("extra_headers")
            merged = dict(existing_extra) if isinstance(existing_extra, Mapping) else {}
            for k, v in forwarded.items():
                merged.setdefault(k, v)
            data["extra_headers"] = merged

        return data

    async def async_post_call_success_hook(
        self,
        data: dict[str, Any],
        user_api_key_dict: Any,
        response: Any,
    ) -> Any:
        self._maybe_reload_from_env()
        if not self.enabled:
            return response

        if not isinstance(response, dict) and not hasattr(response, "choices"):
            return response

        logging_obj = data.get("litellm_logging_obj") if isinstance(data, Mapping) else None
        model_call_details = (
            getattr(logging_obj, "model_call_details", None)
            if logging_obj is not None
            else None
        )
        model_call_details = model_call_details if isinstance(model_call_details, Mapping) else {}

        e_up, orig_dict = self._extract_upstream_envelope(response, model_call_details)

        metadata = data.get("metadata") if isinstance(data, dict) else None
        requested_model = (
            metadata.get("_llm_sig_requested_model")
            if isinstance(metadata, Mapping)
            else None
        ) or (data.get("model") if isinstance(data, Mapping) else None)
        resp_model = (
            response.get("model")
            if isinstance(response, dict)
            else getattr(response, "model", None)
        )

        if e_up is None:
            if self._model_requires_signature(
                requested_model, resp_model, data.get("model") if isinstance(data, Mapping) else None
            ):
                raise HTTPException(
                    status_code=502,
                    detail="upstream response missing required llm_signature [policy_violation]",
                )
            return response

        if self.registry is None or self.signing_config is None:
            raise HTTPException(
                status_code=502,
                detail="relay signer misconfigured (missing registry or signing_config)",
            )

        candidates: list[tuple[dict[str, Any], bytes]] = []
        if orig_dict is not None:
            cand1 = copy.deepcopy(orig_dict)
            cand1.pop("llm_signature", None)
            cand1.pop("_hidden_params", None)
            candidates.append((cand1, self._canonicalize_candidate(cand1)))

        cand2 = normalize_litellm_artifacts(_dump_response_dict(response))
        candidates.append((cand2, self._canonicalize_candidate(cand2)))

        winning_clean: dict[str, Any] | None = None
        winning_bytes: bytes | None = None
        last_res = None

        for cand_dict, cand_bytes in candidates:
            res = self.rs.relay.verify_upstream_chain(
                cand_bytes,
                e_up,
                self.registry,
                replay_cache=None,
            )
            last_res = res
            if res.status == "valid":
                winning_clean = cand_dict
                winning_bytes = cand_bytes
                break

        if winning_clean is None or winning_bytes is None:
            code = getattr(last_res, "code", "invalid_envelope")
            msg = getattr(last_res, "message", "upstream signature verification failed")
            raise HTTPException(
                status_code=502,
                detail=f"upstream signature verification failed [{code}]: {msg}",
            )

        # Enforce and update the replay cache once on the verified candidate.
        up_res = self.rs.relay.verify_upstream_chain(
            winning_bytes,
            e_up,
            self.registry,
            replay_cache=self._replay_cache,
        )
        if up_res.status != "valid":
            raise HTTPException(
                status_code=502,
                detail=f"upstream signature verification failed [{up_res.code}]: {up_res.message}",
            )

        # Prevent post-hook _override_openai_response_model from mutating body.model.
        if isinstance(data, dict):
            md = data.get("metadata")
            if not isinstance(md, dict):
                md = {}
                data["metadata"] = md
            md[RETURN_RAW_MODEL_NAME_METADATA_KEY] = True
            lmd = data.get("litellm_metadata")
            if isinstance(lmd, dict):
                lmd[RETURN_RAW_MODEL_NAME_METADATA_KEY] = True

        req_model_label = requested_model if isinstance(requested_model, str) and requested_model else None
        try:
            relay_env = self.rs.relay.sign_relay_response_envelope(
                upstream_envelope=e_up,
                child_hash=up_res.response_hash,
                config=self.signing_config,
                # ADR-031 (wave-2/A1): winning_bytes is the candidate that
                # passed upstream signature verification — the effective
                # received content for this hop — so child_content_hash is
                # derived from it in this relay's declared hash_mode.
                received_body=winning_bytes,
                response_body=winning_bytes,
                requested_model=req_model_label,
            )
        except self.rs.errors.SignatureError as exc:
            # P2c (security P2-8): signing-stage failures (depth boundary,
            # issued_at monotonicity, …) are protocol errors → clean 502 with
            # the §9 code, not an uncaught 500.
            raise HTTPException(
                status_code=502,
                detail=f"relay re-signing failed [{exc.code}]: {exc.message}",
            ) from exc

        out = dict(winning_clean)
        hidden = _extract_hidden_params(response)
        if hidden:
            out["_hidden_params"] = hidden
        out["llm_signature"] = relay_env
        return out


llm_response_resigner = LLMResponseResigner.from_env()
