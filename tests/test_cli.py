from __future__ import annotations

import subprocess
import sys


def test_cli_help():
    proc = subprocess.run([sys.executable, "-m", "autoscope", "--help"], capture_output=True, text=True)
    assert proc.returncode == 0
    assert "AutoScope" in proc.stdout


