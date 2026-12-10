"""Compiler shim: appends the command line to the capture log, then runs the real compiler unchanged."""

from __future__ import annotations

import json
import os
import subprocess
import sys


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit("usage: fixpoint-cc REAL_COMPILER [ARGS...]")
    real, args = sys.argv[1], sys.argv[2:]
    log = os.environ.get("FIXPOINT_CAPTURE_LOG")
    if log:
        record = {"directory": os.getcwd(), "arguments": [real, *args],
                  "variant": os.environ.get("FIXPOINT_VARIANT", "")}
        line = (json.dumps(record) + "\n").encode()
        fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(fd, line)  # one write per record: appends from parallel jobs do not interleave
        finally:
            os.close(fd)
    if os.name == "nt":
        sys.exit(subprocess.call([real, *args]))
    os.execv(real, [real, *args])


if __name__ == "__main__":
    main()
