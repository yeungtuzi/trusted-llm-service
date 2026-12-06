"""``python -m verifier`` entry point (run from the repository root)."""
import sys

from verifier.cli import main

if __name__ == "__main__":
    sys.exit(main())