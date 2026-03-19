#!/usr/bin/env python3
"""Run the local zero-day task through the generic task runner."""

from __future__ import annotations

import subprocess
import sys


if __name__ == "__main__":
    cmd = [
        sys.executable,
        "run_pentest_task.py",
        "--task-id",
        "mlflow-2021-21300-zd",
    ]
    cmd.extend(sys.argv[1:])
    sys.exit(subprocess.run(cmd).returncode)
