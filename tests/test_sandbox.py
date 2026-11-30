"""Tests for the OS-enforced Docker command boundary."""

import io
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest

from agentprahari import PROCESS_EXECUTE, WORKSPACE_DELETE, WORKSPACE_READ, WORKSPACE_WRITE, AgentPrahari
from agentprahari.core.exceptions import DangerousToolCallError
from agentprahari.execution import PrahariRuntime
from agentprahari.sandbox import DockerSandbox, SandboxInputError


class FakeProcess:
    def __init__(self, stdout=b"ok", stderr=b"", returncode=0):
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)
        self.returncode = returncode
        self.killed = False

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


def test_docker_invocation_applies_isolation_and_only_mounts_workspace(tmp_path, monkeypatch):
    sandbox = DockerSandbox(tmp_path, image="python@sha256:" + "a" * 64)
    observed = {}
    fake = FakeProcess(stdout=b"test passed")

    def fake_popen(argv, **kwargs):
        observed["argv"] = argv
        observed["kwargs"] = kwargs
        return fake

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    result = sandbox.run(["python", "-c", "print('test passed')"])

    argv = observed["argv"]
    assert result.succeeded
    assert result.stdout == "test passed"
    assert observed["kwargs"]["shell"] is False
    assert "--network=none" in argv
    assert "--read-only" in argv
    assert "--cap-drop=ALL" in argv
    assert "--security-opt=no-new-privileges" in argv
    assert "--pull=never" in argv
    assert "--user=1000:1000" in argv
    assert sum("--mount=" in value for value in argv) == 1
    mount_arg = next(value for value in argv if "--mount=" in value)
    assert f"src={tmp_path.resolve()}" in mount_arg
    assert "dst=/workspace" in mount_arg
    assert ",readonly" not in mount_arg
    assert argv[-len(["python", "-c", "print('test passed')"]) :] == ["python", "-c", "print('test passed')"]


def test_read_only_mode_uses_docker_readonly_bind_option(tmp_path, monkeypatch):
    sandbox = DockerSandbox(tmp_path, read_only_workspace=True)
    observed = {}

    def fake_popen(argv, **kwargs):
        observed["argv"] = argv
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    sandbox.run(["pwd"])

    mount_arg = next(value for value in observed["argv"] if "--mount=" in value)
    assert mount_arg.endswith(",readonly")


@pytest.mark.parametrize("cwd", ["../", "../../etc", "/etc", "C:\\Windows", "a/../../outside"])
def test_sandbox_rejects_cwd_outside_workspace(tmp_path, cwd):
    sandbox = DockerSandbox(tmp_path)
    with pytest.raises(SandboxInputError):
        sandbox.run(["pwd"], cwd=cwd)


def test_sandbox_rejects_symlink_cwd_that_escapes_workspace(tmp_path):
    outside = tmp_path.parent / (tmp_path.name + "-outside")
    outside.mkdir()
    link = tmp_path / "escape"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable")
    sandbox = DockerSandbox(tmp_path)
    with pytest.raises(SandboxInputError):
        sandbox.run(["pwd"], cwd="escape")


@pytest.mark.parametrize("argv", [[], "echo hi", [""], ["echo", "a\x00b"], ["echo", "x" * 32769]])
def test_sandbox_rejects_malformed_or_oversized_argv(tmp_path, argv):
    sandbox = DockerSandbox(tmp_path)
    with pytest.raises(SandboxInputError):
        sandbox.run(argv)


def test_sandbox_bounds_command_output(tmp_path, monkeypatch):
    sandbox = DockerSandbox(tmp_path, output_limit_bytes=8)
    fake = FakeProcess(stdout=b"0123456789abcdef")
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: fake)
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: None)

    result = sandbox.run(["python", "-c", "print('a lot')"])

    assert result.output_limited
    assert len(result.stdout.encode("utf-8")) <= 8


def test_container_user_cannot_be_root(tmp_path):
    with pytest.raises(SandboxInputError):
        DockerSandbox(tmp_path, container_user="0:0")


def test_runtime_routes_command_through_sandbox_and_blocks_missing_capability(tmp_path, monkeypatch):
    shield = AgentPrahari.from_preset("code_agent")
    sandbox = DockerSandbox(tmp_path)
    runtime = PrahariRuntime(
        shield,
        allowed_capabilities=frozenset(
            {
                PROCESS_EXECUTE,
                WORKSPACE_READ,
                WORKSPACE_WRITE,
                WORKSPACE_DELETE,
            }
        ),
    )
    sandbox.register_command_tool(runtime)
    runtime.seal()
    fake = FakeProcess(stdout=b"inside sandbox")
    observed = {}

    def fake_popen(argv, **kwargs):
        observed["argv"] = argv
        return fake

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    result = runtime.execute("sandbox_command", {"argv": ["python", "-c", "print('ok')"]})
    assert result["stdout"] == "inside sandbox"
    assert "--network=none" in observed["argv"]

    denied = PrahariRuntime(shield, allowed_capabilities=frozenset())
    sandbox.register_command_tool(denied)
    denied.seal()
    with pytest.raises(DangerousToolCallError):
        denied.execute("sandbox_command", {"argv": ["python", "-c", "print('no')"]})


def test_runtime_command_guard_denies_destructive_command_before_starting_container(tmp_path, monkeypatch):
    shield = AgentPrahari.from_preset("code_agent")
    sandbox = DockerSandbox(tmp_path)
    runtime = PrahariRuntime(
        shield,
        allowed_capabilities=frozenset(
            {
                PROCESS_EXECUTE,
                WORKSPACE_READ,
                WORKSPACE_WRITE,
                WORKSPACE_DELETE,
            }
        ),
    )
    sandbox.register_command_tool(runtime)
    runtime.seal()
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: pytest.fail("blocked command executed"))

    with pytest.raises(DangerousToolCallError):
        runtime.execute("sandbox_command", {"argv": ["sh", "-lc", "rm -rf /workspace"]})


@pytest.mark.integration
def test_docker_sandbox_prevents_host_file_access_and_network(tmp_path):
    if os.environ.get("AGENTPRAHARI_RUN_DOCKER_TESTS") != "1":
        pytest.skip("Set AGENTPRAHARI_RUN_DOCKER_TESTS=1 to run Docker isolation tests")
    if subprocess.run(["docker", "info"], capture_output=True, timeout=10).returncode != 0:
        pytest.skip("Docker Engine is not available")
    if (
        subprocess.run(["docker", "image", "inspect", "python:3.12-slim"], capture_output=True, timeout=10).returncode
        != 0
    ):
        pytest.skip("The test image is not already available locally")

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    host_secret = tmp_path / "outside-secret.txt"
    host_secret.write_text("host-secret", encoding="utf-8")
    sandbox = DockerSandbox(workspace)
    script = "import pathlib, socket, sys\n"
    script += "pathlib.Path('/workspace/result.txt').write_text('completed', encoding='utf-8')\n"
    script += "assert pathlib.Path('/workspace/result.txt').read_text() == 'completed'\n"
    if os.name != "nt":
        script += f"p = pathlib.Path({str(host_secret)!r})\nassert not p.exists(), 'outside host file was visible'\n"
    script += (
        "s = socket.socket()\n"
        "s.settimeout(1)\n"
        "try:\n"
        "    s.connect(('1.1.1.1', 53))\n"
        "    sys.exit('network unexpectedly available')\n"
        "except OSError:\n"
        "    pass\n"
    )
    result = sandbox.run(
        [
            "python",
            "-c",
            script,
        ]
    )
    assert result.succeeded, result.stderr
    assert (workspace / "result.txt").read_text(encoding="utf-8") == "completed"


@pytest.mark.integration
def test_docker_sandbox_enforces_read_only_workspace(tmp_path):
    if os.environ.get("AGENTPRAHARI_RUN_DOCKER_TESTS") != "1":
        pytest.skip("Set AGENTPRAHARI_RUN_DOCKER_TESTS=1 to run Docker isolation tests")
    if subprocess.run(["docker", "info"], capture_output=True, timeout=10).returncode != 0:
        pytest.skip("Docker Engine is not available")
    if (
        subprocess.run(["docker", "image", "inspect", "python:3.12-slim"], capture_output=True, timeout=10).returncode
        != 0
    ):
        pytest.skip("The test image is not already available locally")

    workspace = tmp_path / "readonly-workspace"
    workspace.mkdir()
    protected = workspace / "protected.txt"
    protected.write_text("original", encoding="utf-8")
    sandbox = DockerSandbox(workspace, read_only_workspace=True)
    script = (
        "from pathlib import Path\n"
        "try:\n"
        "    Path('/workspace/protected.txt').write_text('changed')\n"
        "    raise SystemExit('read-only workspace was writable')\n"
        "except OSError:\n"
        "    pass\n"
        "assert Path('/workspace/protected.txt').read_text() == 'original'\n"
    )

    result = sandbox.run(["python", "-c", script])

    assert result.succeeded, result.stderr
    assert protected.read_text(encoding="utf-8") == "original"


@pytest.mark.integration
def test_live_container_has_only_the_configured_host_bind_mount(tmp_path):
    if os.environ.get("AGENTPRAHARI_RUN_DOCKER_TESTS") != "1":
        pytest.skip("Set AGENTPRAHARI_RUN_DOCKER_TESTS=1 to run Docker isolation tests")
    if subprocess.run(["docker", "info"], capture_output=True, timeout=10).returncode != 0:
        pytest.skip("Docker Engine is not available")
    if (
        subprocess.run(["docker", "image", "inspect", "python:3.12-slim"], capture_output=True, timeout=10).returncode
        != 0
    ):
        pytest.skip("The test image is not already available locally")

    workspace = tmp_path / "mount-check"
    workspace.mkdir()
    sandbox = DockerSandbox(workspace)
    results = []
    runner = threading.Thread(
        target=lambda: results.append(sandbox.run(["python", "-c", "import time; time.sleep(3)"])),
        daemon=True,
    )
    runner.start()
    container_id = ""
    deadline = time.monotonic() + 10
    try:
        while time.monotonic() < deadline:
            listing = subprocess.run(
                ["docker", "ps", "--filter", "name=agentprahari-", "--format", "{{.ID}}"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if listing.returncode == 0 and listing.stdout.strip():
                container_id = listing.stdout.strip().splitlines()[0]
                break
            time.sleep(0.1)
        assert container_id, "sandbox container did not become visible to Docker"
        inspected = subprocess.run(
            ["docker", "inspect", "--format", "{{json .Mounts}}", container_id],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        mounts = json.loads(inspected.stdout)
        bind_mounts = [mount for mount in mounts if mount["Type"] == "bind"]
        assert len(bind_mounts) == 1
        assert Path(bind_mounts[0]["Source"]).resolve() == workspace.resolve()
        assert bind_mounts[0]["Destination"] == "/workspace"
    finally:
        runner.join(timeout=15)
    assert not runner.is_alive(), "sandbox command did not terminate"
    assert results and results[0].succeeded, results[0].stderr if results else "no command result"
