"""--dev must not unlock paid features unless COUNTERSCARP_DEV=1 is also set."""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from orchestrator import _resolve_dev_mode  # noqa: E402


def test_dev_flag_alone_is_ignored():
    assert _resolve_dev_mode(True, environ={}) is False


def test_dev_flag_with_wrong_env_value_is_ignored():
    assert _resolve_dev_mode(True, environ={"COUNTERSCARP_DEV": "true"}) is False


def test_dev_flag_with_env_set_is_honored():
    assert _resolve_dev_mode(True, environ={"COUNTERSCARP_DEV": "1"}) is True


def test_env_alone_does_not_turn_on_dev_mode():
    assert _resolve_dev_mode(False, environ={"COUNTERSCARP_DEV": "1"}) is False


def test_dev_flag_is_not_advertised_in_help():
    out = subprocess.run(
        [sys.executable, os.path.join(ROOT, "src", "orchestrator.py"), "--help"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=120,
    )
    assert out.returncode == 0, out.stderr[-2000:]
    assert "--dev" not in out.stdout
