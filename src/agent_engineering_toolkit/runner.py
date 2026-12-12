"""Bounded-output subprocess runner with timeouts and full-stream digests."""

from __future__ import annotations

import hashlib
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
    input_data: bytes | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    if not argv or not all(isinstance(part, str) for part in argv):
        raise ValueError("Command must be a non-empty argument vector of strings.")
    if timeout_seconds < 1:
        raise ValueError("timeout_seconds must be positive.")
    if output_limit < 1:
        raise ValueError("output_limit must be positive.")

    started = time.monotonic()
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    digests = {"stdout": hashlib.sha256(), "stderr": hashlib.sha256()}
    byte_counts = {"stdout": 0, "stderr": 0}
    errors: list[str] = []

    def drain(name: str, stream: Any) -> None:
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                digests[name].update(chunk)
                byte_counts[name] += len(chunk)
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
            stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            bufsize=0,
            env=env,
            **options,
        )
    except OSError as error:
        empty_hash = hashlib.sha256(b"").hexdigest()
        return {
            "exit_code": 127,
            "timed_out": False,
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout": "",
            "stderr": "",
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_sha256": empty_hash,
            "stderr_sha256": empty_hash,
            "error": f"Could not start command: {error}",
        }

    readers = [
        threading.Thread(target=drain, args=("stdout", process.stdout), daemon=True),
        threading.Thread(target=drain, args=("stderr", process.stderr), daemon=True),
    ]
    for thread in readers:
        thread.start()

    def feed_stdin() -> None:
        if process.stdin is None or input_data is None:
            return
        try:
            for offset in range(0, len(input_data), 4096):
                process.stdin.write(input_data[offset : offset + 4096])
            process.stdin.flush()
        except (BrokenPipeError, OSError) as error:
            errors.append(f"stdin delivery failed: {error}")
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass

    feeder = None
    if input_data is not None:
        feeder = threading.Thread(target=feed_stdin, daemon=True)
        feeder.start()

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

    if feeder is not None:
        feeder.join(timeout=2)
    for thread in readers:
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
        "stdout_bytes": byte_counts["stdout"],
        "stderr_bytes": byte_counts["stderr"],
        "stdout_sha256": digests["stdout"].hexdigest(),
        "stderr_sha256": digests["stderr"].hexdigest(),
        "error": "; ".join(errors) or error_message,
    }
