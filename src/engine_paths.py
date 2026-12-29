"""Where the engine keeps its own files: data/, reports/, pyproject.toml and tool-versions.json."""
from pathlib import Path

_HERE = Path(__file__).resolve().parent

# In a checkout the modules sit in src/, one level below data/. An installed
# wheel puts them straight into site-packages.
ENGINE_ROOT = _HERE.parent if _HERE.name == "src" else _HERE
