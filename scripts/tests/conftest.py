"""sys.path plumbing for weights-manifest tests (mirrors signing/tests/conftest.py).

Repo scripts dir (for ``weights_manifest``) and the signing module dir (for
``registry.manifest_sha256``) go on sys.path; tests run offline with no
package installation.
"""

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))

for _path in (_REPO, os.path.join(_REPO, "scripts"), os.path.join(_REPO, "signing")):
    if _path not in sys.path:
        sys.path.insert(0, _path)