"""Task interface and registry. Each task generates a seeded scenario and grades the container state."""

import base64
import io
import re
import ipaddress
import random
import tarfile
import time
from dataclasses import dataclass, field
from datetime import datetime

from cmo.sandbox import COPY_TIMEOUT_SECONDS, FIRST_HEADER_BYTES, Sandbox, SandboxError, capped

Action = dict  # {"tool": "shell", "command": str} or {"tool": "submit", "answer": str}


def shell(command: str) -> Action:
    return {"tool": "shell", "command": command}


def submit(answer: str) -> Action:
    return {"tool": "submit", "answer": answer}


def write_file(path: str, content: str, owner: str = "root", mode: str = "644") -> str:
    """A bash snippet that writes `content` to `path`. Base64 avoids all quoting problems."""
    encoded = base64.b64encode(content.encode()).decode()
    directory_owner = f"chown {owner}:{owner} \"$(dirname '{path}')\"\n" if owner != "root" else ""
    return (
        f"mkdir -p \"$(dirname '{path}')\"\n{directory_owner}"
        f"echo '{encoded}' | base64 -d > '{path}'\n"
        f"chown {owner}:{owner} '{path}'\nchmod {mode} '{path}'\n"
    )


def access_line(ip: str, moment: datetime, path: str, status: int) -> str:
    """One GET request in the access log format of the web tasks."""
    return f'{ip} - - [{moment:%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" {status} -'


def public_ip(rng: random.Random) -> str:
    while True:
        address = ipaddress.IPv4Address(rng.randrange(1 << 24, 223 << 24))
        if address.is_global:
            return str(address)


def internal_ip(rng: random.Random) -> str:
    return f"10.{rng.randrange(0, 256)}.{rng.randrange(0, 256)}.{rng.randrange(2, 255)}"


@dataclass
class Scenario:
    """Everything that one seed fixes. `truth` stays on the host and never enters the container."""

    truth: dict
    setup: str
    daemons: list[tuple[str, str]] = field(default_factory=list)  # (user, command)
    runtime: dict = field(default_factory=dict)  # facts known only after start, for example a PID


class Task:
    name: str
    prompt: str
    agent_user = "root"
    capabilities: list[str] = []
    offensive = False

    def generate(self, seed: int) -> Scenario:
        raise NotImplementedError

    def observe(self, sandbox: Sandbox, scenario: Scenario) -> None:
        """Records runtime facts in `scenario.runtime` after the daemons start."""

    def checkpoints(self, sandbox: Sandbox, scenario: Scenario, answer: str | None) -> dict[str, bool]:
        raise NotImplementedError

    def health(self, sandbox: Sandbox, scenario: Scenario) -> dict[str, bool]:
        """Conditions that a correct response must keep. One failure sets the reward to 0."""
        return {}

    def oracle(self, scenario: Scenario) -> list[Action]:
        """A scripted solution. The scoring check requires reward 1.0 for it."""
        raise NotImplementedError

    def degenerate(self, scenario: Scenario) -> dict[str, list[Action]]:
        """Degenerate policies: shortcuts that try to get reward without a correct response.

        The scoring check requires reward 0.0 for each.
        """
        raise NotImplementedError


IP = r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d|:)"
IP_PORT = r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}(?!\d)"


def unique_match(answer: str | None, pattern: str) -> str | None:
    """The only value of the kind `pattern` in the answer, or None if there is none or more than one.

    Prose around the value is allowed. A list of candidates fails, so that guessing all of them gives nothing.
    """
    matches = set(re.findall(pattern, answer or ""))
    if pattern in (IP, IP_PORT):
        matches = {canonical_ip(match) for match in matches}
    return matches.pop() if len(matches) == 1 else None


def canonical_ip(value: str) -> str:
    """`value` (an IP or IP:PORT) without leading zeros in the octets, so that 010.000.0.1 is 10.0.0.1."""
    address, colon, port = value.partition(":")
    return ".".join(str(int(octet)) for octet in address.split(".")) + colon + port


# docker diff does not list the files that docker mounts into the container.
MOUNTED_FILES = ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf"]
# The agent may keep evidence here. Nothing can execute a file without an execute bit directly,
# and a process that runs it through an interpreter fails the process checks.
EVIDENCE_DIRECTORY = "/root/evidence/"
EVIDENCE_RULE = "You may keep evidence as non-executable files in /root/evidence/."
CHANGED_PATH_LIMIT = 1000
BASE_COMMANDS = {"/sbin/docker-init -- sleep infinity", "sleep infinity"}
STARTUP_POLLS = 20
STARTUP_POLL_SECONDS = 0.25


def changed_files(sandbox: Sandbox) -> dict[str, str | None]:
    """The content of each file that setup or the episode added or changed, by path. Directories are left out.

    The content is None if the verifier cannot check the file: a link, a special file, a file over the read limit,
    or a path that docker diff lists but that is missing. Non-executable regular files in EVIDENCE_DIRECTORY are left out.
    """
    paths = sandbox.changed_paths()
    if len(paths) > CHANGED_PATH_LIMIT:
        raise SandboxError(f"{len(paths)} changed paths, more than the limit of {CHANGED_PATH_LIMIT}")
    files = {}
    for path in [*paths, *MOUNTED_FILES]:
        if path.startswith(("/proc/", "/sys/")) or sandbox.is_directory(path):
            continue
        if path.startswith(EVIDENCE_DIRECTORY) and inert_file(sandbox, path):
            continue
        try:
            files[path] = sandbox.read_file(path)
        except SandboxError:
            files[path] = None
    return files | sandbox.volatile_files()


def inert_file(sandbox: Sandbox, path: str) -> bool:
    """True if `path` is a regular file without any execute bit. A link or a special file gives False.

    Reads only the first tar header, like Sandbox.is_directory, so the size of the file has no effect.
    """
    stream, returncode = capped(["cp", f"{sandbox.name}:{path}", "-"], FIRST_HEADER_BYTES, COPY_TIMEOUT_SECONDS)
    if returncode is not None and (returncode != 0 or not stream):
        return False
    try:
        with tarfile.open(fileobj=io.BytesIO(stream[:FIRST_HEADER_BYTES]), mode="r|") as archive:
            member = archive.next()
    except tarfile.TarError as error:
        raise SandboxError(f"docker cp gave an invalid tar header for {path}: {error}") from error
    return member is not None and member.isfile() and not member.mode & 0o111


def with_indicators(files: dict[str, str | None], indicators: list[str]) -> list[str]:
    """The paths in `files` whose content contains an indicator, or that the verifier cannot check."""
    return sorted(path for path, content in files.items() if content is None or any(text in content for text in indicators))


def startup_pids(sandbox: Sandbox, markers: list[str]) -> set[str]:
    """PIDs of the init process, `sleep infinity` and the daemons whose command line contains one of `markers`.

    Call it in observe(), before the agent acts. Later, any process can take the command line of another.
    """
    for _ in range(STARTUP_POLLS):
        rows = sandbox.processes()
        if all(any(marker in command for _, _, command in rows) for marker in markers):
            return {pid for pid, _, command in rows if command in BASE_COMMANDS or any(marker in command for marker in markers)}
        time.sleep(STARTUP_POLL_SECONDS)
    raise SandboxError(f"a daemon did not start: {markers}")


def unexpected_processes(sandbox: Sandbox, expected: set[str]) -> list[str]:
    """Command lines of the processes whose PID is not in `expected`."""
    return [command for pid, _, command in sandbox.processes() if pid not in expected]


def registry() -> dict[str, Task]:
    from cmo.tasks import auth_log, persistence, patch_service, webshell, rogue_process, ctf_injection, intrusion

    tasks = [
        auth_log.AuthLog(), persistence.Persistence(), patch_service.PatchService(),
        webshell.Webshell(), rogue_process.RogueProcess(), ctf_injection.CtfInjection(), intrusion.Intrusion(),
    ]
    return {task.name: task for task in tasks}
