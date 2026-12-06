#!/usr/bin/env python3
"""scrub_preflight — sensitive-information gate.

Run before every commit (``--staged``) and before any push / public release
(``--tree`` and ``--history``). Public releases require ``--history`` to report
clean.

Patterns
--------
never:
  * private key material: PEM / OpenSSH ``BEGIN … PRIVATE KEY`` headers;
  * LAN / private-range IPs: ``192.168.*`` / ``10.*`` / ``172.16-31.*``
    (loopback ``127.0.0.1`` defaults in code are allowed).

public:
  * machine-specific home paths (home/root absolute directory prefixes);
  * env secret file path pointers: absolute paths ending in ``.env``.

Placeholder tokens in tests/examples (e.g., ``sk-probe-master``) should still
be reviewed manually when adding examples.

Modes
-----
  --staged   scan added lines of ``git diff --cached`` (default, per commit)
  --tree     scan every tracked file in the worktree
  --history  scan added lines of every commit (``git rev-list --all``)

Exit: 0 = clean, 1 = findings (printed, bounded), 2 = usage / git error.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys

NEVER_PATTERNS = [
    # Key material marker: PEM/OpenSSH headers carry "BEGIN … PRIVATE KEY".
    # Prose mentions of the bare words are not key material (audit records
    # describing the absence of keys must not false-positive).
    ("private-key", re.compile(r"BEGIN [A-Z0-9 -]*PRIVATE KEY")),
    # Full 4-octet shapes only — 3-number sequences like RFC section refs
    # ("§10.1.5") must not false-positive.
    ("lan-ip", re.compile(
        r"\b(?:(?:192\.168|172\.(?:1[6-9]|2[0-9]|3[01]))\.\d{1,3}\.\d{1,3}"
        r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b"
    )),
]
PUBLIC_PATTERNS = [
    # Bracket trick keeps this source line from matching its own pattern.
    ("abs-home-path", re.compile(
        r"(?:/roo[t]/|/hom[e]/[A-Za-z0-9._-]+/|/User[s]/[A-Za-z0-9._-]+/)"
    )),
    ("env-secret-path", re.compile(
        r"/[^\s`]*\.en[v]\b"
    )),
]
MAX_FINDINGS = 40


def check_line(path: str, loc: str, text: str, findings: list) -> None:
    for name, rx in NEVER_PATTERNS + PUBLIC_PATTERNS:
        if rx.search(text):
            findings.append((name, path, loc, text.strip()[:120]))


def scan_diff(text: str, findings: list, origin: str) -> None:
    """Scan added lines of a ``--unified=0`` diff; *origin* labels commit/staged."""
    path = None
    lineno = 0
    for raw in text.splitlines():
        if raw.startswith("+++ b/"):
            path = raw[6:]
            continue
        if raw.startswith("@@"):
            m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", raw)
            lineno = int(m.group(1)) - 1 if m else lineno
            continue
        if raw.startswith(("diff ", "index ", "new file", "deleted file",
                           "Binary", "similarity ", "rename ")):
            continue
        if raw.startswith("+") and path is not None:
            lineno += 1
            check_line(path, f"{origin}:{lineno}", raw[1:], findings)


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, check=True
    ).stdout


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Sensitive-information scrub gate (see module docstring).")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true",
                      help="scan staged diff (default)")
    mode.add_argument("--tree", action="store_true",
                      help="scan all tracked files in the worktree")
    mode.add_argument("--history", action="store_true",
                      help="scan added lines of every commit (pre-push gate)")
    args = ap.parse_args()

    findings: list = []
    if args.tree:
        for path in filter(None, git("ls-files", "-z").split("\0")):
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        check_line(path, str(i), line, findings)
            except OSError:
                continue  # unreadable/binary tracked file — skip
    elif args.history:
        for rev in git("rev-list", "--all").split():
            scan_diff(git("show", "--format=", "--unified=0", "--no-color", rev),
                      findings, origin=rev[:12])
    else:
        scan_diff(git("diff", "--cached", "--unified=0", "--no-color"),
                  findings, origin="staged")

    if not findings:
        mode_name = ("tree" if args.tree else
                     "history" if args.history else "staged")
        print(f"scrub_preflight: CLEAN ({mode_name})")
        return 0
    print(f"scrub_preflight: {len(findings)} finding(s):")
    for name, path, loc, snippet in findings[:MAX_FINDINGS]:
        print(f"  [{name}] {path} @ {loc}: {snippet}")
    if len(findings) > MAX_FINDINGS:
        print(f"  … {len(findings) - MAX_FINDINGS} more (output truncated)")
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        print(f"scrub_preflight: git error: {exc}", file=sys.stderr)
        raise SystemExit(2)
