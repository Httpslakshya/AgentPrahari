"""OS-enforced command sandbox backends for AgentPrahari.

``DockerSandbox`` runs commands in a Linux container with no network, a
read-only container root, no Linux capabilities, a non-root UID, bounded
resources, and exactly one host bind mount: the configured workspace.

This is an execution boundary, not a detector. It assumes the Docker daemon and
the selected image are trusted, and it cannot constrain tools that an
application exposes outside the sandbox.
"""

from __future__ import annotations

import asyncio
import os
import re
import subprocess
import threading
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

from agentprahari.core.exceptions import DangerousToolCallError
from agentprahari.execution import (
    PROCESS_EXECUTE,
    WORKSPACE_DELETE,
    WORKSPACE_READ,
    WORKSPACE_WRITE,
)

if TYPE_CHECKING:
    from agentprahari.execution import PrahariRuntime


class SandboxUnavailableError(RuntimeError):
    """Raised when the configured operating-system sandbox cannot start."""


class SandboxInputError(ValueError):
    """Raised when a command or working directory is outside the API contract."""


@dataclass(frozen=True)
class SandboxResult:
    """Bounded result from one sandboxed command."""

    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    output_limited: bool = False

    @property
    def succeeded(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.output_limited

    def to_dict(self) -> dict[str, Any]:
        return {
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_seconds": self.duration_seconds,
            "timed_out": self.timed_out,
            "output_limited": self.output_limited,
        }


class DockerSandbox:
    """Run agent commands inside a resource-limited, network-isolated container.

    The image must already exist locally: AgentPrahari never pulls an image as
    a side effect of an agent tool call. Pin ``image`` to a digest in
    production. The workspace is the only host path mounted into the
    container; the container runs as a non-root user and cannot access the
    Docker socket unless the caller has incorrectly placed it in the
    workspace or image.

    ``workspace`` is the explicit security boundary. Files placed inside it
    are visible to the process; keep credentials and unrelated sensitive data
    outside it. The Docker daemon/host kernel remain trusted components.
    """

    _IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$")

    def __init__(
        self,
        workspace: os.PathLike[str] | str,
        *,
        image: str = "python:3.12-slim",
        docker: str = "docker",
        container_user: str = "1000:1000",
        timeout_seconds: float = 30.0,
        memory_limit: str = "512m",
        cpu_limit: float = 1.0,
        pids_limit: int = 128,
        output_limit_bytes: int = 256 * 1024,
        tmpfs_size: str = "64m",
        read_only_workspace: bool = False,
    ) -> None:
        root = Path(workspace).expanduser().resolve(strict=True)
        if not root.is_dir():
            raise SandboxInputError("workspace must be an existing directory")
        if "," in str(root):
            raise SandboxInputError("Docker bind-mount workspace paths cannot contain commas")
        if not self._IMAGE_RE.fullmatch(image):
            raise SandboxInputError("image must be a valid-looking Docker image reference")
        if image.startswith("-") or not docker or "\x00" in docker:
            raise SandboxInputError("Invalid Docker executable or image")
        if not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", container_user):
            raise SandboxInputError("container_user must be a non-root UID:GID pair")
        if timeout_seconds <= 0 or cpu_limit <= 0 or pids_limit < 1 or output_limit_bytes < 1:
            raise SandboxInputError("Resource limits must be positive")
        if not re.fullmatch(r"[1-9][0-9]*(?:m|g)", memory_limit.lower()):
            raise SandboxInputError("memory_limit must use a size such as '512m' or '2g'")
        if not re.fullmatch(r"[1-9][0-9]*(?:m|g)", tmpfs_size.lower()):
            raise SandboxInputError("tmpfs_size must use a size such as '64m'")

        self.workspace = root
        self.image = image
        self.docker = docker
        self.container_user = container_user
        self.timeout_seconds = timeout_seconds
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit
        self.output_limit_bytes = output_limit_bytes
        self.tmpfs_size = tmpfs_size
        self.read_only_workspace = read_only_workspace

    def register_command_tool(
        self,
        runtime: PrahariRuntime,
        *,
        name: str = "sandbox_command",
        requires_approval: bool = False,
    ) -> PrahariRuntime:
        """Register a command tool that can execute only inside this sandbox.

        The agent supplies an argument vector, never a host-side shell string.
        If shell behavior is required, explicitly invoke the shell inside the
        trusted container image (for example ``["sh", "-lc", "pytest"]``).
        """

        def run_sandboxed(argv: list[str], cwd: str = ".") -> dict[str, Any]:
            try:
                result = self.run(argv, cwd=cwd)
            except SandboxInputError as exc:
                raise DangerousToolCallError(str(exc)) from exc
            return result.to_dict()

        runtime.register(
            name,
            run_sandboxed,
            capabilities=frozenset(
                {PROCESS_EXECUTE, WORKSPACE_READ}
                | (set() if self.read_only_workspace else {WORKSPACE_WRITE, WORKSPACE_DELETE})
            ),
            requires_approval=requires_approval,
        )
        return runtime

    def run(self, argv: Sequence[str], *, cwd: str = ".") -> SandboxResult:
        """Execute ``argv`` without a host shell and return bounded output."""

        clean_argv = self._validate_argv(argv)
        workdir = self._resolve_cwd(cwd)
        container_cwd = "/workspace"
        relative = workdir.relative_to(self.workspace)
        if relative.parts:
            container_cwd += "/" + relative.as_posix()

        mount = f"type=bind,src={self.workspace},dst=/workspace"
        if self.read_only_workspace:
            mount += ",readonly"
        container_name = f"agentprahari-{uuid.uuid4().hex[:20]}"
        docker_argv = [
            self.docker,
            "run",
            "--rm",
            f"--name={container_name}",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--pids-limit={self.pids_limit}",
            f"--memory={self.memory_limit}",
            f"--cpus={self.cpu_limit:g}",
            f"--user={self.container_user}",
            f"--workdir={container_cwd}",
            f"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={self.tmpfs_size}",
            f"--mount={mount}",
            self.image,
            *clean_argv,
        ]
        started = time.monotonic()
        try:
            process = subprocess.Popen(
                docker_argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
            )
        except OSError as exc:
            raise SandboxUnavailableError("Could not start Docker; no command was executed") from exc

        output_limited = threading.Event()
        buffers = {"stdout": bytearray(), "stderr": bytearray()}

        def drain(name: str, stream: Any) -> None:
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    return
                remaining = self.output_limit_bytes - len(buffers[name])
                if remaining > 0:
                    buffers[name].extend(chunk[:remaining])
                if len(chunk) > remaining:
                    if not output_limited.is_set():
                        output_limited.set()
                        self._stop_container(container_name)
                        try:
                            process.kill()
                        except OSError:
                            pass

        readers = [
            threading.Thread(target=drain, args=("stdout", process.stdout), daemon=True),
            threading.Thread(target=drain, args=("stderr", process.stderr), daemon=True),
        ]
        for reader in readers:
            reader.start()
        timed_out = False
        try:
            process.wait(timeout=self.timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._stop_container(container_name)
            try:
                process.kill()
            except OSError:
                pass
            process.wait()
        for reader in readers:
            reader.join()
        duration = time.monotonic() - started
        return SandboxResult(
            returncode=process.returncode,
            stdout=buffers["stdout"].decode("utf-8", errors="replace"),
            stderr=buffers["stderr"].decode("utf-8", errors="replace"),
            duration_seconds=duration,
            timed_out=timed_out,
            output_limited=output_limited.is_set(),
        )

    def _stop_container(self, container_name: str) -> None:
        """Stop a container even if its local Docker client was interrupted."""
        try:
            subprocess.run(
                [self.docker, "rm", "--force", container_name],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass

    async def run_async(self, argv: Sequence[str], *, cwd: str = ".") -> SandboxResult:
        """Async wrapper that keeps blocking process I/O off the event loop."""
        return await asyncio.to_thread(self.run, argv, cwd=cwd)

    def _validate_argv(self, argv: Sequence[str]) -> list[str]:
        if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)) or not argv:
            raise SandboxInputError("argv must be a non-empty list of strings")
        if len(argv) > 256:
            raise SandboxInputError("argv cannot contain more than 256 items")
        clean: list[str] = []
        total = 0
        for item in argv:
            if not isinstance(item, str) or not item or "\x00" in item:
                raise SandboxInputError("Each argv item must be a non-empty string without NUL bytes")
            total += len(item.encode("utf-8"))
            if len(item) > 32 * 1024 or total > 128 * 1024:
                raise SandboxInputError("Command arguments exceed the configured size limit")
            clean.append(item)
        return clean

    def _resolve_cwd(self, cwd: str) -> Path:
        if not isinstance(cwd, str) or not cwd or "\x00" in cwd or "\\" in cwd:
            raise SandboxInputError("cwd must be a relative POSIX path inside the workspace")
        requested = PurePosixPath(cwd)
        if requested.is_absolute() or any(part in ("..", "") for part in requested.parts):
            raise SandboxInputError("cwd must not be absolute or traverse outside the workspace")
        candidate = (self.workspace / Path(*requested.parts)).resolve(strict=True)
        try:
            if os.path.commonpath((str(self.workspace), str(candidate))) != str(self.workspace):
                raise SandboxInputError("cwd resolves outside the workspace")
        except ValueError as exc:
            raise SandboxInputError("cwd resolves outside the workspace") from exc
        if not candidate.is_dir():
            raise SandboxInputError("cwd must resolve to a directory")
        return candidate


__all__ = ["DockerSandbox", "SandboxInputError", "SandboxResult", "SandboxUnavailableError"]
