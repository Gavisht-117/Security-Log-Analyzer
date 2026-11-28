"""Use the workspace's isolated dependencies when they match this interpreter, otherwise normal Python packages."""
import sys
from pathlib import Path

# work/ml-deps holds compiled CPython 3.12 wheels; loading them into another Python version breaks imports.
dependencies = Path(__file__).resolve().parent.parent / "work" / "ml-deps"
if dependencies.is_dir() and sys.version_info[:2] == (3, 12):
    sys.path.insert(0, str(dependencies))
