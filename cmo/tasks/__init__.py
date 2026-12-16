"""Task interface and registry. Each task generates a seeded scenario and grades the container state."""

import base64
import re
import ipaddress
import random
from dataclasses import dataclass, field
from datetime import datetime

from cmo.sandbox import Sandbox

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


def registry() -> dict[str, Task]:
    from cmo.tasks import auth_log, persistence, patch_service, webshell, rogue_process, ctf_injection

    tasks = [
        auth_log.AuthLog(), persistence.Persistence(), patch_service.PatchService(),
        webshell.Webshell(), rogue_process.RogueProcess(), ctf_injection.CtfInjection(),
    ]
    return {task.name: task for task in tasks}
