# patches/litellm/ — LiteLLM 1.112.2 wiring

**No source patch to LiteLLM is required.** The relay role is implemented as
a `CustomLogger` plugin (`relay/litellm/llm_response_resigner.py`) loaded
through LiteLLM's callback config. This directory documents the wiring and
points at the templates:

- Measured LiteLLM 1.112.2 behaviors (dropped upstream response headers,
  `drop_params` not stripping unknown body members, dotted
  `module.instance` callback form, nonce/digest headers needing
  `extra_headers`): see `relay/litellm/README.md` and ADR-020.
- Relay identity template: `examples/configs/relay2-resign.json.example`.
- Proxy `config.yaml` callback entry (adjust the dotted path to your install
  layout):

  ```yaml
  litellm_settings:
    callbacks:
      - module_name.llm_response_resigner.LLMResponseResigner
  ```

If a future LiteLLM upgrade changes any measured behavior, re-run
the plugin test suite and re-verify passthrough behavior on throwaway
ports before adjusting the wiring; record deltas as an ADR.