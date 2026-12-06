# relay/litellm/ — LiteLLM proxy re-signing plugin

`llm_response_resigner.py` is a LiteLLM `CustomLogger` that verifies the
upstream signature and re-signs the response as a relay hop (wire protocol
v0.7). Tested against LiteLLM **1.112.2**.

## Measured LiteLLM 1.112.2 behaviors that shape the wiring

1. Callback config must use the dotted `module.instance` form.
2. LiteLLM **drops upstream response headers**: the origin's
   `X-LLM-Signature` header does not survive the hop. In `hash_mode: jcs`
   the parent signature travels in the response body top-level
   `llm_signature` channel instead (ADR-020).
3. `drop_params: true` does **not** strip unknown top-level body members;
   the plugin owns the `llm_signature` member.
4. Nonce / request-digest headers must be copied into
   `data["extra_headers"]` by the plugin to survive the hop.

## Configuration

`LLMResponseResigner.from_config_dict({...})` accepts an inline `registry`
(dict or path), key material (`key_pem` inline or key file via your loader),
`key_id`, `deployment_id`, `hash_mode` (`bytes` default | `jcs`), and
`require_upstream_signature_models`. See
`examples/configs/relay2-resign.json.example` for a relay identity file and
`test_llm_response_resigner.py` for a fully wired inline example.

The signing library is loaded via importlib from `TRUSTED_LLM_SIGNING_DIR`
or, by default, `<repo>/signing` (resolved relative to this file).

## Tests

```sh
python -m pytest relay/litellm/test_llm_response_resigner.py -q
```

(requires an interpreter with litellm 1.112.2 + fastapi installed)