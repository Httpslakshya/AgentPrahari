# AgentPrahari execution boundary

## Security objective

For command calls routed through `PrahariRuntime` and `DockerSandbox`, deny the
command access to host paths outside the configured workspace, host network
connectivity, elevated Linux capabilities, and unbounded CPU, memory, process
count, runtime, or captured output. The command executes in a Linux container;
the model does not receive a host shell.

This guarantee applies only to calls routed through the managed dispatcher and
the sandbox backend. It does not constrain another host tool that the
application exposes separately.

## Enforcement layers

1. `PrahariRuntime` denies calls until tool registration is sealed, denies
   unregistered tools, and checks declared capabilities against the configured
   allowlist.
2. AgentPrahari tool guards inspect the proposed command and arguments. They
   are a detection layer and are not the operating-system boundary.
3. `DockerSandbox` invokes Docker with a fixed argument vector and `shell=False`.
   The model cannot supply Docker options or alter the host mount list.
4. Docker starts a non-root container with a read-only container root, no
   network, no Linux capabilities, `no-new-privileges`, the default Docker
   seccomp profile, CPU/memory/process limits, a bounded temporary filesystem,
   and one mount for the configured workspace.
5. Command output is capped; a timeout or output-limit breach removes the
   named container.

## Trust assumptions and boundary contents

- The host operating system, Docker daemon, Docker installation, and approved
  container image are trusted. Production deployments should pin the image by
  digest and run a patched Docker Engine.
- The container defaults to UID/GID `1000:1000`. On Linux, configure a
  matching non-root UID/GID when host workspace ownership requires it; never
  solve write-permission issues by running the container as root.
- The complete configured workspace is visible to the command. In writable
  mode, files within it can be created, changed, and deleted. Keep credentials,
  unrelated projects, and sensitive local state outside the workspace. Writes
  to the mounted workspace are not capped by a disk quota; use a filesystem
  quota or disposable volume where disk-exhaustion risk must also be bounded.
- The container has no network. A future allowlisted egress feature must use an
  external policy-enforcing proxy or runtime; do not replace `--network=none`
  with unrestricted networking as a convenience setting.
- Generic Python handlers registered with `PrahariRuntime` still execute in
  the application process. They are trusted application code and are not
  sandboxed by this backend.
- Do not expose the Docker socket, host shell, unrestricted file APIs, or other
  bypass tools to the agent.
- Containers share the host kernel. This backend does not claim protection
  against a Docker daemon compromise, host-kernel vulnerability, or a
  deliberately overbroad application integration.

## Secure integration checklist

- Register `DockerSandbox` command tools before sealing the runtime.
- Grant only capabilities that match the configured mount mode. Writable mode
  grants workspace read, write, and delete access plus process execution.
- Give the agent only the runtime's managed dispatcher, never the raw handler.
- Keep secrets out of the mounted workspace and container image.
- Use a trusted, digest-pinned image already available on the host. Agent calls
  never trigger image pulls.
- Keep network access disabled for shell commands. Provide required external
  operations through separately scoped application tools or an audited egress
  broker.
- Run the optional Docker integration test on a machine with Docker Engine and
  the approved image present:

  ```powershell
  $env:AGENTPRAHARI_RUN_DOCKER_TESTS = "1"
  pytest tests/test_sandbox.py -q
  ```

The normal unit suite validates command construction and AgentPrahari dispatch.
Only the Docker integration tests exercise the operating-system/container
boundary, so they must run in CI or on a machine with the required runtime
before claiming that boundary has been integration-verified.
