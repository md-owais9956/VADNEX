"""Supervises one netscope-engine child process (architecture.md §3.1).

The engine is started with an argument vector (never a shell) and speaks
NDJSON over its stdout; control commands go to its stdin; stderr is logged.
Anonymous pipes have no listening endpoint, so no other process can talk to
the engine.

Threads read the pipes (portable across Windows and POSIX event loops) and
hand lines to the asyncio loop through a bounded queue. When the API falls
behind, the reader thread blocks and the pipe fills. During live capture the
engine's writer then drops packet batches first (counted as suppressed); when
reading a file it waits instead, so no summary is lost. Either way memory
stays bounded.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import subprocess
import threading
from collections.abc import Sequence
from pathlib import Path

log = logging.getLogger("netscope.engine")

MAX_LINE_BYTES = 8 * 1024 * 1024
_EOF = b""


class EngineProcess:
    def __init__(self, argv: Sequence[str], loop: asyncio.AbstractEventLoop, queue_size: int = 256) -> None:
        self._argv = [str(a) for a in argv]
        self._loop = loop
        self.lines: asyncio.Queue[bytes] = asyncio.Queue(maxsize=queue_size)
        self._proc: subprocess.Popen[bytes] | None = None
        self._threads: list[threading.Thread] = []
        self._stdin_lock = threading.Lock()
        self.stderr_tail: list[str] = []
        self.oversized_lines = 0

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc else None

    def start(self) -> None:
        log.info("starting engine: %s", " ".join(self._argv[1:]))
        self._proc = subprocess.Popen(  # noqa: S603 - fixed argv built by the API, no shell
            self._argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            cwd=str(Path(self._argv[0]).parent),
        )
        for target in (self._read_stdout, self._read_stderr):
            t = threading.Thread(target=target, daemon=True, name=f"engine-{target.__name__}")
            t.start()
            self._threads.append(t)

    def _deliver(self, line: bytes) -> bool:
        fut = asyncio.run_coroutine_threadsafe(self.lines.put(line), self._loop)
        try:
            fut.result()
            return True
        except (RuntimeError, asyncio.CancelledError):  # loop closed / shutting down
            return False

    def _read_stdout(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        stream = self._proc.stdout
        discarding = False
        try:
            while True:
                line = stream.readline(MAX_LINE_BYTES)
                if not line:
                    break
                if not line.endswith(b"\n"):
                    if len(line) >= MAX_LINE_BYTES:
                        # Oversized line: drop it and everything up to the next newline.
                        self.oversized_lines += 1
                        discarding = True
                        continue
                if discarding:
                    discarding = False
                    continue
                if not self._deliver(line):
                    return
        except (OSError, ValueError):
            pass
        self._deliver(_EOF)

    def _read_stderr(self) -> None:
        assert self._proc is not None and self._proc.stderr is not None
        try:
            for raw in self._proc.stderr:
                text = raw.decode("utf-8", "replace").rstrip()[:2000]
                if text:
                    log.warning("engine: %s", text)
                    self.stderr_tail = [*self.stderr_tail[-19:], text]
        except (OSError, ValueError):
            pass

    def send(self, message: dict[str, object]) -> bool:
        if self._proc is None or self._proc.stdin is None or self._proc.poll() is not None:
            return False
        data = (json.dumps(message) + "\n").encode()
        with self._stdin_lock:
            try:
                self._proc.stdin.write(data)
                self._proc.stdin.flush()
                return True
            except (OSError, ValueError):
                return False

    def request_stop(self) -> None:
        self.send({"type": "stop"})

    def wait(self, timeout: float) -> int | None:
        if self._proc is None:
            return None
        try:
            return self._proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def terminate(self, timeout: float) -> int | None:
        """Ask nicely, then terminate, then kill. Returns the exit code."""
        if self._proc is None:
            return None
        if self._proc.poll() is None:
            self.request_stop()
            code = self.wait(timeout)
            if code is not None:
                return code
            log.warning("engine did not stop within %.1fs; terminating", timeout)
            self._proc.terminate()
            code = self.wait(timeout)
            if code is None:
                self._proc.kill()
                code = self.wait(timeout)
        with contextlib.suppress(OSError, ValueError):
            if self._proc.stdin:
                self._proc.stdin.close()
        return self._proc.returncode

    @property
    def returncode(self) -> int | None:
        return self._proc.poll() if self._proc else None


def run_engine_json(argv: Sequence[str], timeout: float, max_bytes: int = 4 * 1024 * 1024) -> tuple[int, bytes]:
    """Runs a short engine command (e.g. --list-interfaces) and returns (exit code, stdout)."""
    completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [str(a) for a in argv], capture_output=True, timeout=timeout, check=False, shell=False
    )
    return completed.returncode, completed.stdout[:max_bytes]
