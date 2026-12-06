"""sys.path plumbing for cli-verifier tests (mirrors signing/tests/conftest.py).

Repo root (for ``import verifier.cli``), the signing module dir (for the
protocol modules) and signing/tests (for chain_builder helpers) go on sys.path,
so tests run offline with no package installation.
"""

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))

for _path in (
    _REPO,
    os.path.join(_REPO, "signing"),
    os.path.join(_REPO, "signing", "tests"),
):
    if _path not in sys.path:
        sys.path.insert(0, _path)