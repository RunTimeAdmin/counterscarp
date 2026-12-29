"""The engine reads data/ and writes reports/ relative to its root folder."""

import shutil
import subprocess
import sys
from pathlib import Path

import engine_paths

REPO = Path(__file__).resolve().parent.parent


def test_a_checkout_uses_the_repository_root():
    assert engine_paths.ENGINE_ROOT == REPO
    assert (engine_paths.ENGINE_ROOT / "data").is_dir()


def test_an_installed_copy_uses_the_folder_it_is_in(tmp_path):
    shutil.copy(REPO / "src" / "engine_paths.py", tmp_path)

    result = subprocess.run(
        [sys.executable, "-c", "import engine_paths; print(engine_paths.ENGINE_ROOT)"],
        cwd=tmp_path, capture_output=True, text=True, check=True,
    )

    assert Path(result.stdout.strip()) == tmp_path.resolve()


def test_the_seed_script_finds_the_engine_from_any_folder(tmp_path):
    result = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "seed_rag_index.py"), "--help"],
        cwd=tmp_path, capture_output=True, text=True,
    )

    assert result.returncode == 0, result.stderr
