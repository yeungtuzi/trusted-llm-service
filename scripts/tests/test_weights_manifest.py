"""weights_manifest.py tests (acceptance: HF-reconcilable, deterministic).

Fixtures are synthetic byte blobs named ``*.safetensors`` — the manifest math
is content-independent, so no real weights are needed offline.
"""
import hashlib
import json
from pathlib import Path

from registry import manifest_sha256
from weights_manifest import build_manifest, main, scan_safetensors

SHARD_A = b"fake-safetensors-shard-A-payload"
SHARD_B = b"fake-safetensors-shard-B-payload-longer"


def _make_weights_dir(tmp_path):
    wdir = tmp_path / "weights"
    (wdir / "sub").mkdir(parents=True)
    (wdir / "model-00001-of-00002.safetensors").write_bytes(SHARD_A)
    (wdir / "sub" / "model-00002-of-00002.safetensors").write_bytes(SHARD_B)
    (wdir / "config.json").write_bytes(b'{"ignore": true}')  # out of scope
    return str(wdir)


def test_scan_only_safetensors_sorted_relative_posix(tmp_path):
    files = scan_safetensors(_make_weights_dir(tmp_path))
    assert [p for p, _, _ in files] == [
        "model-00001-of-00002.safetensors",
        "sub/model-00002-of-00002.safetensors",
    ]
    assert files[0][1] == hashlib.sha256(SHARD_A).hexdigest()
    assert files[0][2] == len(SHARD_A)
    assert files[1][2] == len(SHARD_B)


def test_generate_matches_canonical_manifest_math(tmp_path):
    wdir = _make_weights_dir(tmp_path)
    out = tmp_path / "manifest.json"
    assert main(["--weights-dir", wdir, "--repo", "Qwen/Test", "--revision", "abc123",
                 "--out", str(out)]) == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    expected = manifest_sha256(
        [
            ("model-00001-of-00002.safetensors", hashlib.sha256(SHARD_A).hexdigest(), len(SHARD_A)),
            ("sub/model-00002-of-00002.safetensors", hashlib.sha256(SHARD_B).hexdigest(), len(SHARD_B)),
        ]
    )
    assert doc["manifest_sha256"] == expected
    assert doc["file_count"] == 2
    assert doc["total_bytes"] == len(SHARD_A) + len(SHARD_B)
    assert doc["source"] == "huggingface"
    assert doc["repo"] == "Qwen/Test"
    assert doc["revision"] == "abc123"
    assert [f["path"] for f in doc["files"]] == [
        "model-00001-of-00002.safetensors",
        "sub/model-00002-of-00002.safetensors",
    ]


def test_generate_is_deterministic(tmp_path):
    wdir = _make_weights_dir(tmp_path)
    o1, o2 = tmp_path / "m1.json", tmp_path / "m2.json"
    main(["--weights-dir", wdir, "--repo", "R", "--revision", "V", "--out", str(o1)])
    main(["--weights-dir", wdir, "--repo", "R", "--revision", "V", "--out", str(o2)])
    assert o1.read_bytes() == o2.read_bytes()


def test_empty_dir_manifest_is_sha256_of_empty_blob(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    doc = build_manifest([], "local", None, None)
    assert doc["file_count"] == 0
    assert doc["total_bytes"] == 0
    assert doc["manifest_sha256"] == hashlib.sha256(b"").hexdigest()
    assert main(["--weights-dir", str(empty)]) == 0


def test_check_mode_match_and_tamper(tmp_path):
    wdir = _make_weights_dir(tmp_path)
    manifest = tmp_path / "manifest.json"
    main(["--weights-dir", wdir, "--out", str(manifest)])
    assert main(["--weights-dir", wdir, "--check", str(manifest)]) == 0
    # tamper: flip a byte in one shard → mismatch
    shard = Path(wdir) / "model-00001-of-00002.safetensors"
    data = bytearray(shard.read_bytes())
    data[0] ^= 0xFF
    shard.write_bytes(bytes(data))
    assert main(["--weights-dir", wdir, "--check", str(manifest)]) == 1


def test_hf_reconcile_match_mismatch_and_missing(tmp_path):
    wdir = _make_weights_dir(tmp_path)
    files = scan_safetensors(wdir)
    local_by_path = {p: (d, s) for p, d, s in files}

    def hf_entry(path, oid=None, size=None):
        d, s = local_by_path[path]
        return {
            "type": "file",
            "path": path,
            "size": s if size is None else size,
            "lfs": {"oid": d if oid is None else oid, "size": s if size is None else size},
        }

    tree = [
        hf_entry("model-00001-of-00002.safetensors"),
        hf_entry("sub/model-00002-of-00002.safetensors"),
        {"type": "file", "path": "config.json", "size": 17},  # out of scope
        {"type": "directory", "path": "sub", "size": 0},
    ]
    tree_path = tmp_path / "hf-tree.json"
    tree_path.write_text(json.dumps(tree), encoding="utf-8")
    assert main(["--weights-dir", wdir, "--hf-tree-json", str(tree_path)]) == 0

    # wrong LFS oid → mismatch
    tree[0]["lfs"]["oid"] = "0" * 64
    tree_path.write_text(json.dumps(tree), encoding="utf-8")
    assert main(["--weights-dir", wdir, "--hf-tree-json", str(tree_path)]) == 1

    # HF lists a file we don't have locally → mismatch
    tree2 = [
        hf_entry("model-00001-of-00002.safetensors"),
        hf_entry("sub/model-00002-of-00002.safetensors"),
        {"type": "file", "path": "model-00003-of-00003.safetensors", "size": 5,
         "lfs": {"oid": "1" * 64, "size": 5}},
    ]
    tree_path.write_text(json.dumps(tree2), encoding="utf-8")
    assert main(["--weights-dir", wdir, "--hf-tree-json", str(tree_path)]) == 1

    # entry without lfs.oid → cannot reconcile
    tree3 = [{"type": "file", "path": "model-00001-of-00002.safetensors", "size": len(SHARD_A)},
             hf_entry("sub/model-00002-of-00002.safetensors")]
    tree_path.write_text(json.dumps(tree3), encoding="utf-8")
    assert main(["--weights-dir", wdir, "--hf-tree-json", str(tree_path)]) == 1


def test_check_and_reconcile_error_paths(tmp_path):
    wdir = _make_weights_dir(tmp_path)
    assert main(["--weights-dir", str(tmp_path / "nonexistent")]) == 2
    assert main(["--weights-dir", wdir, "--check", str(tmp_path / "missing.json")]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["--weights-dir", wdir, "--check", str(bad)]) == 2
    notlist = tmp_path / "notlist.json"
    notlist.write_text('{"a": 1}', encoding="utf-8")
    assert main(["--weights-dir", wdir, "--hf-tree-json", str(notlist)]) == 2