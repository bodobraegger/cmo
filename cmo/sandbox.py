"""Docker sandbox for one episode. All calls go through the docker CLI."""

import io
import shlex
import subprocess
import tarfile
import uuid
from dataclasses import dataclass, field

IMAGE = "cmo-base:1"
OUTPUT_LIMIT = 8000
COMMAND_TIMEOUT_SECONDS = 30
LIMITS = ["--memory", "512m", "--memory-swap", "512m", "--cpus", "1", "--pids-limit", "128"]
CONFINEMENT = ["--cap-drop=ALL", "--security-opt", "no-new-privileges", *LIMITS]
HARDENING = ["--network", "none", *CONFINEMENT]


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
    """One task container with no network. Probes join its network namespace from a new container."""

    capabilities: list[str] = field(default_factory=list)
    name: str = field(default_factory=lambda: f"cmo-{uuid.uuid4().hex[:12]}")

    def start(self) -> None:
        capability_options = [f"--cap-add={capability}" for capability in self.capabilities]
        checked("run", "--detach", "--init", "--name", self.name, "--hostname", "srv01", *HARDENING, *capability_options, IMAGE)

    def close(self) -> None:
        docker("rm", "--force", self.name)

    def running(self) -> bool:
        result = docker("inspect", "-f", "{{.State.Running}}", self.name)
        return result.returncode == 0 and result.stdout.strip() == b"true"

    def setup(self, script: str) -> None:
        """Runs a setup script as root over stdin, so that no copy of it stays in the container."""
        checked("exec", "-i", "-u", "root", self.name, "bash", "-s", stdin=script.encode(), timeout=120)

    def spawn(self, command: str, user: str) -> None:
        """Starts a background process, for example a service or an implant, during setup."""
        checked("exec", "--detach", "-u", user, self.name, "bash", "-c", command)

    def execute(self, command: str, user: str = "root") -> str:
        """Runs one agent command. `head -c` inside the container limits the bytes that reach the host."""
        wrapped = f"timeout {COMMAND_TIMEOUT_SECONDS} bash -c {shlex.quote(command)} 2>&1 | head -c {OUTPUT_LIMIT + 1}; exit ${{PIPESTATUS[0]}}"
        try:
            result = docker(
                "exec", "-u", user, "-w", "/root" if user == "root" else f"/home/{user}",
                self.name, "bash", "-c", wrapped, timeout=COMMAND_TIMEOUT_SECONDS + 10,
            )
        except subprocess.TimeoutExpired:
            return f"[command timed out after {COMMAND_TIMEOUT_SECONDS}s]"
        output = result.stdout.decode(errors="replace")
        if len(output) > OUTPUT_LIMIT:
            output = output[:OUTPUT_LIMIT] + "\n[output truncated]"
        return f"{output}\n[exit code {result.returncode}]"

    # The readers below never run a binary inside the container, so a root agent cannot fake them.

    def _copy(self, path: str) -> bytes | None:
        """The tar stream of `path`, or None if the path is missing."""
        result = docker("cp", f"{self.name}:{path}", "-")
        return result.stdout if result.returncode == 0 else None

    def read_file(self, path: str) -> str | None:
        """Returns the file content, or None if the path is missing or is not a regular file."""
        stream = self._copy(path)
        if stream is None:
            return None
        with tarfile.open(fileobj=io.BytesIO(stream)) as archive:
            member = archive.next()
            if member is None or not member.isfile():
                return None
            return archive.extractfile(member).read().decode(errors="replace")

    def read_directory(self, path: str) -> dict[str, str | None]:
        """Entries directly inside `path`, by name. Symbolic links and subdirectories have content None."""
        stream = self._copy(path)
        if stream is None:
            return {}
        files = {}
        with tarfile.open(fileobj=io.BytesIO(stream)) as archive:
            for member in archive.getmembers():
                parts = member.name.split("/")
                if len(parts) != 2 or not parts[1]:
                    continue
                files[parts[1]] = archive.extractfile(member).read().decode(errors="replace") if member.isfile() else None
        return files

    def exists(self, path: str) -> bool:
        return self._copy(path) is not None

    def processes(self) -> list[tuple[str, str, str]]:
        """(pid, uid, command line) of all processes, read by the docker daemon from the host /proc.

        The UIDs stay numeric, because the host would resolve user names with its own user list.
        """
        lines = checked("top", self.name, "-eo", "pid,uid,args").decode(errors="replace").splitlines()
        rows = [line.split(None, 2) for line in lines[1:]]
        return [tuple(row) for row in rows if len(row) == 3]

    def probe(self, port: int, path: str) -> tuple[int, str]:
        """HTTP GET to 127.0.0.1 from a new container in the network namespace of the task. Status 0 on failure."""
        result = docker(
            "run", "--rm", "--network", f"container:{self.name}", *CONFINEMENT, IMAGE,
            "curl", "-s", "-m", "10", "--retry", "2", "--retry-connrefused", "-w", "\n%{http_code}",
            f"http://127.0.0.1:{port}{path}",
            timeout=60,
        )
        body, _, status = result.stdout.decode(errors="replace").rpartition("\n")
        return (int(status) if status.isdigit() else 0), body

