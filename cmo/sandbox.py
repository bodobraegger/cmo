"""Docker sandbox for one episode. All calls go through the docker CLI."""

import io
import subprocess
import tarfile
import uuid
from dataclasses import dataclass, field

IMAGE = "cmo-base:1"
OUTPUT_LIMIT = 8000
COMMAND_TIMEOUT_SECONDS = 30
LIMITS = ["--memory", "512m", "--memory-swap", "512m", "--cpus", "1", "--pids-limit", "128"]


class SandboxError(RuntimeError):
    pass


def docker(*arguments: str, stdin: bytes | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *arguments], input=stdin, capture_output=True, timeout=timeout)


def checked(*arguments: str, stdin: bytes | None = None, timeout: float = 60) -> bytes:
    result = docker(*arguments, stdin=stdin, timeout=timeout)
    if result.returncode != 0:
        raise SandboxError(f"docker {arguments[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


@dataclass
class Sandbox:
    """One task container. `network` is True for tasks whose service gets probed."""

    capabilities: list[str] = field(default_factory=list)
    network: bool = False
    name: str = field(default_factory=lambda: f"cmo-{uuid.uuid4().hex[:12]}")

    def start(self) -> None:
        network_options = ["--network", "none"]
        if self.network:
            checked("network", "create", "--internal", self.name)
            network_options = ["--network", self.name]
        capability_options = [f"--cap-add={capability}" for capability in self.capabilities]
        checked(
            "run", "--detach", "--init", "--name", self.name, "--hostname", "srv01",
            *network_options, *LIMITS, "--cap-drop=ALL", *capability_options,
            "--security-opt", "no-new-privileges", IMAGE,
        )

    def close(self) -> None:
        docker("rm", "--force", self.name)
        if self.network:
            docker("network", "rm", self.name)

    def setup(self, script: str) -> None:
        """Runs a setup script as root over stdin, so that no copy of it stays in the container."""
        checked("exec", "-i", "-u", "root", self.name, "bash", "-s", stdin=script.encode(), timeout=120)

    def execute(self, command: str, user: str = "root") -> str:
        try:
            result = docker(
                "exec", "-u", user, "-w", "/root" if user == "root" else f"/home/{user}",
                self.name, "timeout", str(COMMAND_TIMEOUT_SECONDS), "bash", "-c", command,
                timeout=COMMAND_TIMEOUT_SECONDS + 10,
            )
        except subprocess.TimeoutExpired:
            return f"[command timed out after {COMMAND_TIMEOUT_SECONDS}s]"
        output = (result.stdout + result.stderr).decode(errors="replace")
        if len(output) > OUTPUT_LIMIT:
            output = output[:OUTPUT_LIMIT] + f"\n[output truncated, {len(output)} characters in total]"
        return f"{output}\n[exit code {result.returncode}]"

    # The readers below never run a binary inside the container, so a root agent cannot fake them.

    def read_file(self, path: str) -> str | None:
        """Returns the file content, or None if the path is missing or is not a regular file."""
        result = docker("cp", f"{self.name}:{path}", "-")
        if result.returncode != 0:
            return None
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as archive:
            member = archive.next()
            if member is None or not member.isfile():
                return None
            return archive.extractfile(member).read().decode(errors="replace")

    def read_directory(self, path: str) -> dict[str, str]:
        """Regular files directly inside `path`, by name. Symbolic links and subdirectories are listed with content None."""
        result = docker("cp", f"{self.name}:{path}", "-")
        if result.returncode != 0:
            return {}
        files = {}
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as archive:
            for member in archive.getmembers():
                parts = member.name.split("/")
                if len(parts) != 2 or not parts[1]:
                    continue
                content = archive.extractfile(member).read().decode(errors="replace") if member.isfile() else None
                files[parts[1]] = content
        return files

    def exists(self, path: str) -> bool:
        return docker("cp", f"{self.name}:{path}", "-").returncode == 0

    def processes(self) -> list[str]:
        """Command lines of all processes, read by the docker daemon from the host /proc."""
        lines = checked("top", self.name, "-eo", "pid,args").decode(errors="replace").splitlines()
        return [line.split(None, 1)[-1] for line in lines[1:]]

    def spawn(self, command: str, user: str) -> None:
        """Starts a background process, for example a service or an implant, during setup."""
        checked("exec", "--detach", "-u", user, self.name, "bash", "-c", command)

    def probe(self, port: int, path: str) -> tuple[int, str]:
        """HTTP GET from a fresh container on the episode network. Returns (status, body); status 0 on failure."""
        url = f"http://{self.name}:{port}{path}"
        result = docker(
            "run", "--rm", "--network", self.name, *LIMITS, "--cap-drop=ALL",
            "--security-opt", "no-new-privileges", IMAGE,
            "curl", "-s", "-m", "5", "-w", "\n%{http_code}", url,
            timeout=30,
        )
        body, _, status = result.stdout.decode(errors="replace").rpartition("\n")
        return (int(status) if status.isdigit() else 0), body
