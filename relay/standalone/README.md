# relay/standalone/ — standalone relay (reference hop server)

`relay1_server.py` is a minimal FastAPI relay that forwards to an upstream
origin, verifies the upstream signature, and re-signs the response — an
independent second implementation of the relay role (contrast: the LiteLLM
plugin in `relay/litellm/`).

Configuration is entirely via environment variables:

| Variable | Meaning | Default |
|---|---|---|
| `RELAY_SIGNING_DIR` | signing library dir | `<repo>/signing` |
| `RELAY_UPSTREAM_BASE` | upstream origin base URL | `http://127.0.0.1:8800` |
| `RELAY_KEY_PATH` | relay private key PEM | required |
| `RELAY_REGISTRY_PATH` | registry JSON | required |
| `RELAY_KEY_ID` | key id override | derived from key |
| `RELAY_DEPLOYMENT_ID` | registry deployment id | `relay-1-demo` |
| `RELAY_MODEL` | model name override | from upstream |
| `RELAY_HASH_MODE` | `bytes` or `jcs` | `jcs` |

Start the server directly (`python relay1_server.py`) with the environment
variables above; `RELAY_KEY_PATH` and `RELAY_REGISTRY_PATH` must point at
real files (the server fails fast otherwise).

## Tests

```sh
python -m pytest relay/standalone/test_relay1_server.py -q
```

(requires fastapi + httpx in the interpreter)