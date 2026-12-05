"""Test bootstrap: make ``solution/scripts`` importable as ``lib``.

unittest discovery (-s solution/tests) imports this package before any test
module, so a single path insert here lets every test file do
``from lib import rules`` etc. without reaching outside the repo.
"""
import os
import sys

_SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts")
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

# Allow unmodified `python3 -m unittest` style runs from the repo root too.
_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
