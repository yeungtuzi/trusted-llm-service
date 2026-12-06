#!/usr/bin/env python3
"""weights_manifest.py — §8 weights manifest generator / checker / reconciler.

The protocol anchors "the claimed model" to "the actual weights" with a
deterministic manifest hash (§8 / D8 / Q4: HF official revision is the public
anchor; the local copy is reconciled against it). The canonical computation
lives in ``signing/registry.py::manifest_sha256``:

    manifest_sha256 = SHA256( concat over files sorted by UTF-8 bytes of path:
                              path "\\0" sha256_hex "\\0" size "\\n" )

Paths are NFC-normalized, use ``/`` separators, carry no leading ``./``.

Modes (``--weights-dir`` is always required; exactly one mode flag):

  generate (default)
      Print/write the §8 weights block (plus ``files[]`` detail) for the
      safetensors files under ``--weights-dir``. Output is deterministic:
      no timestamps, files sorted — the same directory + flags reproduce
      byte-identical JSON.

      python scripts/weights_manifest.py --weights-dir ./weights \\
          --source huggingface --repo Qwen/Qwen3-0.6B \\
          --revision <commit-sha> --out weights.manifest.json

  check
      Recompute from the directory and compare against a saved manifest
      JSON (exit 0 match / 1 mismatch / 2 error). This is the client-side
      "篡改清单即报警" (tampered manifest → alarm) check.

      python scripts/weights_manifest.py --weights-dir ./weights \\
          --check weights.manifest.json

  reconcile (--hf-tree-json)
      Compare local safetensors files against a HuggingFace tree-API JSON —
      fetched ONCE with network, then fully offline (acceptance 3.1):

      curl -s "https://huggingface.co/api/models/<repo>/revision/<rev>\\
          /tree/main?recursive=true" -o hf-tree.json
      python scripts/weights_manifest.py --weights-dir ./weights \\
          --hf-tree-json hf-tree.json

      Each remote entry's ``lfs.oid`` (the LFS SHA-256) must equal the local
      file's SHA-256, and sizes must agree; missing/extra files are reported.
      Exit 0 all-match / 1 any-problem / 2 error.

Only ``*.safetensors`` files are scanned (the weight shards); tokenizer /
config files are out of scope for the anchor.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SIGNING_DIR = os.path.join(REPO, "signing")
if _SIGNING_DIR not in sys.path:
    sys.path.insert(0, _SIGNING_DIR)

from registry import manifest_sha256  # noqa: E402

_CHUNK = 1024 * 1024


def _sha256_file(path: str) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def scan_safetensors(weights_dir: str) -> list[tuple[str, str, int]]:
    """Return ``[(rel_posix_path, sha256_hex, size_bytes), …]`` for every
    ``*.safetensors`` file under ``weights_dir`` (recursive), sorted by the
    UTF-8 bytes of the path."""
    root = os.path.abspath(weights_dir)
    if not os.path.isdir(root):
        raise NotADirectoryError(f"not a directory: {weights_dir}")
    files: list[tuple[str, str, int]] = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in sorted(filenames):
            if not name.endswith(".safetensors"):
                continue
            abs_path = os.path.join(dirpath, name)
            rel = os.path.relpath(abs_path, root).replace(os.sep, "/")
            digest, size = _sha256_file(abs_path)
            files.append((rel, digest, size))
    files.sort(key=lambda entry: entry[0].encode("utf-8"))
    return files


def build_manifest(
    files: list[tuple[str, str, int]], source: str, repo: str | None, revision: str | None
) -> dict:
    """Assemble the §8 weights block (plus ``files[]`` detail for auditing)."""
    return {
        "source": source,
        "repo": repo,
        "revision": revision,
        "manifest_sha256": manifest_sha256(files),
        "file_count": len(files),
        "total_bytes": sum(size for _, _, size in files),
        "files": [{"path": p, "sha256": d, "size": s} for p, d, s in files],
    }


def _check(files: list[tuple[str, str, int]], path: str) -> int:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            saved = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"weights_manifest: error: cannot read manifest {path}: {exc}", file=sys.stderr)
        return 2
    expected = saved.get("manifest_sha256") if isinstance(saved, dict) else None
    computed = manifest_sha256(files)
    saved_files = {
        f.get("path"): (f.get("sha256"), f.get("size"))
        for f in (saved.get("files", []) if isinstance(saved, dict) else [])
        if isinstance(f, dict)
    }
    local_files = {p: (d, s) for p, d, s in files}
    diffs = [
        p
        for p in sorted(set(saved_files) | set(local_files))
        if saved_files.get(p) != local_files.get(p)
    ]
    if expected == computed and not diffs:
        print(f"weights manifest: ✅ match (manifest_sha256={computed}, {len(files)} files)")
        return 0
    print("weights manifest: ❌ mismatch", file=sys.stderr)
    print(f"  declared manifest_sha256: {expected}", file=sys.stderr)
    print(f"  computed manifest_sha256: {computed}", file=sys.stderr)
    for p in diffs[:20]:
        print(
            f"  file diff: {p} saved={saved_files.get(p)} local={local_files.get(p)}",
            file=sys.stderr,
        )
    if len(diffs) > 20:
        print(f"  … {len(diffs) - 20} more file diffs", file=sys.stderr)
    return 1


def _reconcile(files: list[tuple[str, str, int]], path: str) -> int:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            tree = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"weights_manifest: error: cannot read HF tree JSON {path}: {exc}", file=sys.stderr)
        return 2
    if not isinstance(tree, list):
        print("weights_manifest: error: HF tree JSON must be a list", file=sys.stderr)
        return 2
    remote: dict[str, tuple[str | None, int | None]] = {}
    for entry in tree:
        if not isinstance(entry, dict):
            continue
        p = entry.get("path")
        if not isinstance(p, str) or not p.endswith(".safetensors"):
            continue  # config/tokenizer/directory entries are out of scope
        if entry.get("type") == "directory":
            continue
        lfs = entry.get("lfs") if isinstance(entry.get("lfs"), dict) else {}
        oid = lfs.get("oid")
        rsize = lfs.get("size", entry.get("size"))
        remote[p] = (oid, rsize if isinstance(rsize, int) else None)
    local = {p: (d, s) for p, d, s in files}
    problems: list[str] = []
    for p in sorted(set(remote) | set(local)):
        r, l = remote.get(p), local.get(p)
        if r is None:
            problems.append(f"extra locally, not in HF tree: {p}")
        elif l is None:
            problems.append(f"missing locally, expected from HF: {p}")
        else:
            oid, rsize = r
            if oid is None:
                problems.append(f"{p}: HF entry has no lfs.oid (cannot reconcile)")
            elif oid != l[0] or (rsize is not None and rsize != l[1]):
                problems.append(
                    f"{p}: sha256/size mismatch (hf={oid}/{rsize} local={l[0]}/{l[1]})"
                )
    if problems:
        print(f"weights manifest: ❌ HF reconciliation failed ({len(problems)} problem(s))", file=sys.stderr)
        for line in problems[:20]:
            print(f"  {line}", file=sys.stderr)
        if len(problems) > 20:
            print(f"  … {len(problems) - 20} more", file=sys.stderr)
        return 1
    print(
        f"weights manifest: ✅ HF reconciliation OK "
        f"({len(local)} safetensors file(s) match the official LFS sha256)"
    )
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="weights_manifest",
        description="§8 weights manifest generator / checker / HF reconciler.",
    )
    ap.add_argument("--weights-dir", required=True, help="directory holding the safetensors shards")
    ap.add_argument(
        "--source",
        default="huggingface",
        help="anchor source label (§8): huggingface / modelscope / local",
    )
    ap.add_argument("--repo", help="official repository id (e.g. Qwen/Qwen3-0.6B)")
    ap.add_argument("--revision", help="official revision (commit sha) — the public anchor (D8/Q4)")
    ap.add_argument("--out", help="write the JSON here (default: stdout)")
    ap.add_argument(
        "--check",
        metavar="MANIFEST_JSON",
        help="recompute and compare against a saved manifest (exit 0/1)",
    )
    ap.add_argument(
        "--hf-tree-json",
        metavar="HF_JSON",
        help="reconcile against a HuggingFace tree-API JSON, fully offline (exit 0/1)",
    )
    args = ap.parse_args(argv)

    try:
        files = scan_safetensors(args.weights_dir)
    except OSError as exc:
        print(f"weights_manifest: error: {exc}", file=sys.stderr)
        return 2

    if args.check:
        return _check(files, args.check)
    if args.hf_tree_json:
        return _reconcile(files, args.hf_tree_json)

    doc = build_manifest(files, args.source, args.repo, args.revision)
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(
            f"wrote {args.out} (manifest_sha256={doc['manifest_sha256']}, "
            f"{doc['file_count']} file(s), {doc['total_bytes']} bytes)"
        )
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())