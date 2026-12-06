# patches/sglang/ — engine integration patch

`response_signing.diff` (48 lines) is a minimal reference patch integrating
origin response signing into SGLang's OpenAI-compatible serving layer
(`python/sglang/srt/`):

- `srt/arg_groups/fields/serving.py`: +22 lines — signing config fields
  (`TRUSTED_LLM_SIGNING_FIELDS`). Supports header-only direct mode
  (`X-LLM-Signature` response header; response body untouched) and optional
  body-envelope mode (`--signing-body-envelope`, top-level `llm_signature`
  for chains crossing re-serializing relays).
- `srt/entrypoints/openai/serving_chat.py`: invokes `llm_signing_hook.py`
  after response construction (origin role).

## Applying

Paths in the diff are relative to SGLang's `python/sglang/` directory.
Verify cleanly against your target checkout before applying:

```sh
cd <sglang-checkout>/python/sglang
patch --dry-run -p1 < /path/to/this/repo/patches/sglang/response_signing.diff
patch -p1 < /path/to/this/repo/patches/sglang/response_signing.diff
```

Follow the change-escalation discipline in `AGENTS.md` (configuration →
plugin → minimal patch → fork core).