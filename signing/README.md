# signing/ — reference implementation

Wire-protocol v0.7 signing library: canonicalization (JCS, RFC 8785),
envelope construction, ED25519 origin signing / relay re-signing / client
verification, and registry handling.

- Pure Python: standard library + `cryptography` only. No engine, no torch,
  no network — fully exercisable offline.
- Dual import mode: usable as a package (this directory has `__init__.py`)
  or as a flat module directory on `sys.path` (the test suite and the
  tools rely on the flat mode; see `tests/conftest.py`).
- Run the suite:

  ```sh
  python -m pytest signing/tests -q
  ```

- Regenerate the protocol vectors:

  ```sh
  python signing/vectors/gen_vectors.py
  ```

Modules: `canonical`, `envelope`, `errors`, `hashing`, `origin`, `registry`,
`relay`, `sealing`, `signing`, `verify`, `wire`.

Spec: `docs/protocol.md` (v0.7). Design decisions: `docs/decisions.md`.
Hash modes and the `parent` canonicalization design are covered in both.