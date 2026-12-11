"""Bounded-output subprocess runner with timeout and process-group cleanup."""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any


def run_command(
    argv: list[str],
    cwd: Path,
    timeout_seconds: int,
    output_limit: int = 12000,
) -> dict[str, Any]:
    started = time.monotonic()
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    errors: list[str] = []

    def drain(name: str, stream: Any) -> None:
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                buffer = buffers[name]
                buffer.extend(chunk)
                if len(buffer) > output_limit:
                    del buffer[: len(buffer) - output_limit]
        except OSError as error:
            errors.append(f"{name} capture failed: {error}")

    options: dict[str, Any] = {}
    if os.name == "posix":
        options["start_new_session"] = True
    elif os.name == "nt":
        options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            bufsize=0,
            **options,
        )
    except OSError as error:
        return {
            "exit_code": 127,
            "timed_out": False,
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout": "",
            "stderr": "",
            "error": f"Could not start command: {error}",
        }

    threads = [
        threading.Thread(target=drain, args=("stdout", process.stdout), daemon=True),
        threading.Thread(target=drain, args=("stderr", process.stderr), daemon=True),
    ]
    for thread in threads:
        thread.start()

    timed_out = False
    error_message = None
    try:
        process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        error_message = f"Timed out after {timeout_seconds} seconds."
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            pass
        process.wait()

    for thread in threads:
        thread.join(timeout=5)
    for stream in (process.stdout, process.stderr):
        if stream:
            stream.close()

    return {
        "exit_code": process.returncode,
        "timed_out": timed_out,
        "duration_seconds": round(time.monotonic() - started, 3),
        "stdout": buffers["stdout"].decode("utf-8", errors="replace"),
        "stderr": buffers["stderr"].decode("utf-8", errors="replace"),
        "error": "; ".join(errors) or error_message,
    }
