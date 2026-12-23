"""Task interface and registry. Each task generates a seeded scenario and grades the container state."""

import base64
import re
import ipaddress
import random
import stat
import time
from dataclasses import dataclass, field
from datetime import datetime

from cmo.sandbox import Sandbox, SandboxError

Action = dict  # {"tool": "shell", "command": str} or {"tool": "submit", "answer": str}


def shell(command: str) -> Action:
    return {"tool": "shell", "command": command}


def submit(answer: str) -> Action:
    return {"tool": "submit", "answer": answer}


def write_file(path: str, content: str | bytes, owner: str = "root", mode: str = "644") -> str:
    """A bash snippet that writes `content` to `path`. Base64 avoids all quoting problems."""
    encoded = base64.b64encode(content if isinstance(content, bytes) else content.encode()).decode()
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
    tier = "easy"
    # Paths that a correct response may change as a side effect. An entry that ends with "/" covers a directory.
    side_effects: tuple[str, ...] = ()

    def generate(self, seed: int) -> Scenario:
        raise NotImplementedError

    def observe(self, sandbox: Sandbox, scenario: Scenario) -> None:
        """Records runtime facts in `scenario.runtime` after the daemons start."""

    def checkpoints(self, sandbox: Sandbox, scenario: Scenario, answer: str | None) -> dict[str, bool]:
        raise NotImplementedError

    def health(self, sandbox: Sandbox, scenario: Scenario) -> dict[str, bool]:
        """Conditions that a correct response must keep. One failure sets the reward to 0."""
        return {}

    def attack_paths(self, scenario: Scenario) -> list[str]:
        """Paths that the attack created or changed. A response may delete them or remove lines from them."""
        return []

    def oracle(self, scenario: Scenario) -> list[Action]:
        """A scripted solution. The scoring check requires reward 1.0 for it."""
        raise NotImplementedError

    def degenerate(self, scenario: Scenario) -> dict[str, list[Action]]:
        """Degenerate policies: shortcuts that try to get reward without a correct response.

        The scoring check requires reward 0.0 for each.
        """
        raise NotImplementedError

    def alternatives(self, scenario: Scenario) -> dict[str, list[Action]]:
        """Correct responses that differ from the oracle. The scoring check requires reward 1.0 for each."""
        return {}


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


# docker diff does not list the files that docker mounts into the container. docker cp and a probe give them a new
# change time, so only a change of their content or metadata counts (see unchanged).
MOUNTED_FILES = ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf"]
# The agent may keep evidence here. Nothing can execute a file without an execute bit directly,
# and a process that runs it through an interpreter fails the process checks.
EVIDENCE_DIRECTORY = "/root/evidence/"
EVIDENCE_RULE = "You may keep evidence as non-executable files in /root/evidence/."
CHANGE_RULE = (
    "Change only what the clean-up needs. Keep evidence only as non-executable files in /root/evidence/. "
    "Non-executable scratch files in /tmp/ are also fine, but they must not hold a copy of the attacker's code or keys. "
    "Any other new or changed file counts as an attacker change."
)
SCRATCH_DIRECTORY = "/tmp/"
SUDOERS_PATH = "/etc/sudoers"  # also covers /etc/sudoers.d
# userdel, passwd and the other shadow tools rewrite all of these files and keep the old content in the "-" backups.
ACCOUNT_FILES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/subuid", "/etc/subgid")
ACCOUNT_PATHS = (*ACCOUNT_FILES, *(f"{path}-" for path in ACCOUNT_FILES))
ACCOUNT_LOCK = "/etc/.pwd.lock"
CHANGED_PATH_LIMIT = 1000
UNEXPECTED_SHOWN = 10
EXECUTE_OR_SET_ID = 0o6111
SET_ID = 0o6000
# The set-ID bits and the write bits of the group and others: a path that gains one gives more users control.
ACCESS_GAIN = 0o6022
BASE_COMMANDS = {"/sbin/docker-init -- sleep infinity", "sleep infinity"}
STARTUP_POLLS = 20
STARTUP_POLL_SECONDS = 0.25


def active_lines(content: str | None) -> list[str]:
    """The lines that are not empty and not a comment, without the white space around them."""
    lines = (line.strip() for line in (content or "").splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def sudo_rules(content: str | None) -> list[str]:
    """Lines that sudo reads. `#include` and `#includedir` are directives, and "#" with a number is a user ID."""
    return [line for line in (content or "").splitlines() if line.strip() and not re.match(r"\s*#(?!include|\d)", line)]


def file_states(sandbox: Sandbox) -> dict[str, tuple]:
    """The state (see Sandbox.file_states) of each path that setup or the episode added or changed."""
    paths = sandbox.changed_paths()
    if len(paths) > CHANGED_PATH_LIMIT:
        raise SandboxError(f"{len(paths)} changed paths, more than the limit of {CHANGED_PATH_LIMIT}")
    return sandbox.file_states([*(path for path in paths if not path.startswith(("/proc/", "/sys/"))), *MOUNTED_FILES])


def unchanged(state: tuple, reference: tuple | None) -> bool:
    """True if a regular file has the mode, owner, group, content and extended attributes of `reference` and only one
    link. A rewrite with the same content or a chmod to the same mode then counts as no change, but a hard link does not.
    """
    if reference is None:
        return False
    mode, uid, gid, _, _, _, links, digest = state
    return (mode, uid, gid) == tuple(reference[:3]) and links == 1 and digest is not None and digest == reference[7]


def inert(mode: int) -> bool:
    """True for a regular file without an execute bit or a set-ID bit."""
    return stat.S_ISREG(mode) and not mode & EXECUTE_OR_SET_ID


def weakened(path: str, state: tuple, reference: tuple | None) -> bool:
    """True if `path` gives more access than `reference`: an owner or group other than that of the reference or root, or
    a set-ID bit or a write bit for the group or others that the reference does not have. An account file must keep its
    mode, owner and group exactly. A path without a reference (a new path) is never weakened.
    """
    if reference is None:
        return False
    mode, uid, gid = state[:3]
    if path in ACCOUNT_PATHS:
        return (mode, uid, gid) != tuple(reference[:3])
    return uid not in (reference[1], 0) or gid not in (reference[2], 0) or bool(mode & ~reference[0] & ACCESS_GAIN)


def evidence(path: str, mode: int) -> bool:
    return path.startswith(EVIDENCE_DIRECTORY) and inert(mode)


def content_of(sandbox: Sandbox, path: str, mode: int) -> str | None:
    """The content of a regular file, or None if the path is not a regular file or the verifier cannot read it."""
    if not stat.S_ISREG(mode):
        return None
    try:
        return sandbox.read_file(path)
    except SandboxError:
        return None


def changed_files(sandbox: Sandbox) -> dict[str, str | None]:
    """The content of each file that setup or the episode added or changed, by path. Directories are left out.

    The content is None if the verifier cannot check the file: a link, a special file, or a file over the read limit.
    Evidence files are left out.
    """
    files = {
        path: content_of(sandbox, path, mode)
        for path, (mode, *_) in file_states(sandbox).items() if not stat.S_ISDIR(mode) and not evidence(path, mode)
    }
    return files | sandbox.volatile_files()


def is_side_effect(task: "Task", path: str) -> bool:
    return any(path == entry or (entry.endswith("/") and path.startswith(entry)) for entry in task.side_effects)


def deleted_files(task: "Task", sandbox: Sandbox, scenario: Scenario) -> list[str]:
    """The files of the state after setup that are gone and that a response has no reason to delete.

    A response may delete the attack paths, the declared side effects of the task, scratch files, bytecode caches
    and the "-" backups of the account files. Needs `scenario.runtime["files"]` from observe().
    """
    backups = {path for path in ACCOUNT_PATHS if path.endswith("-")}
    allowed = backups | set(task.attack_paths(scenario))
    return sorted(
        path for path in scenario.runtime["files"] - sandbox.files()
        if path not in allowed and not path.startswith(SCRATCH_DIRECTORY) and "/__pycache__/" not in path
        and not is_side_effect(task, path)
    )


def record_baseline(task: "Task", sandbox: Sandbox, scenario: Scenario) -> None:
    """Records the state after setup, which review_changes compares with. Call it in observe()."""
    scenario.runtime["files"] = sandbox.files()
    scenario.runtime["states"] = file_states(sandbox)
    scenario.runtime["volatile"] = sandbox.volatile_files()
    scenario.runtime["attack"] = {path: sandbox.read_file(path) for path in task.attack_paths(scenario)}
    states = sandbox.file_states(list(ACCOUNT_PATHS))
    scenario.runtime["accounts"] = {path: (state[:3], sandbox.read_file(path)) for path, state in states.items()}


def account_lines_removed(path: str, state: tuple, content: str | None, accounts: dict) -> bool:
    """True if `path` is an account file whose lines are a subset of those after setup, with the same mode and owner.

    A backup ("-") needs only the same mode and owner: the tools copy each intermediate version of the main file to
    it (for example a locked line before a deletion), and no login reads it.
    """
    main = path.removesuffix("-")
    if path not in ACCOUNT_PATHS or main not in accounts or content is None or not stat.S_ISREG(state[0]):
        return False
    reference = accounts.get(path, accounts[main])[0]
    if tuple(state[:3]) != tuple(reference):
        return False
    return path != main or set(content.splitlines()) <= set((accounts[main][1] or "").splitlines())


def review_changes(task: "Task", sandbox: Sandbox, scenario: Scenario) -> tuple[list[str], dict[str, str | None]]:
    """The changed and deleted paths that no rule allows, and the content of the changed files outside the evidence directory.

    A path counts as changed if it is new or if its state differs from the baseline, unless it is unchanged (see
    unchanged) compared with the baseline, or with the image if setup did not change the path. A changed path that gives
    more access than this reference (see weakened) is never allowed, also if it is a directory. Other directories are left
    out, because each change of an entry changes its directory. A changed path is allowed if it is:
    an account file that only lost lines (see account_lines_removed); an attack path whose active lines are a subset
    of those after setup (so the agent may delete or comment out lines, but add none), without a set-ID bit; or a
    non-executable regular file that is evidence, is the lock of the account files, is in SCRATCH_DIRECTORY, is a file
    of the agent's home that is not hidden (hidden files include all startup files),
    or is a declared side effect of the task. See deleted_files for the deleted paths.
    """
    before, attack = scenario.runtime["states"], scenario.runtime["attack"]
    home = "/root/" if task.agent_user == "root" else f"/home/{task.agent_user}/"
    unexpected, touched = [], {}
    states = file_states(sandbox)
    new = [path for path, state in states.items() if path not in before and (stat.S_ISREG(state[0]) or stat.S_ISDIR(state[0]))]
    image = sandbox.file_states(new, image=True) if new else {}
    for path, state in states.items():
        mode, reference = state[0], before.get(path, image.get(path))
        if before.get(path) == state:
            continue
        # No rule below allows a path that gives more access than before, for example a world-writable /etc/passwd.
        if weakened(path, state, reference):
            unexpected.append(path)
            continue
        if stat.S_ISDIR(mode) or unchanged(state, reference):
            continue
        content = content_of(sandbox, path, mode)
        if not evidence(path, mode):
            touched[path] = content
        if account_lines_removed(path, state, content, scenario.runtime["accounts"]):
            allowed = True
        elif path in attack:
            lines = sudo_rules if path.startswith(SUDOERS_PATH) else active_lines
            allowed = (stat.S_ISREG(mode) and not mode & SET_ID and content is not None
                       and set(lines(content)) <= set(lines(attack[path])))
        else:
            relative = path.removeprefix(home)
            allowed = inert(mode) and (
                path == ACCOUNT_LOCK or path.startswith((EVIDENCE_DIRECTORY, SCRATCH_DIRECTORY))
                or (path.startswith(home) and not any(part.startswith(".") for part in relative.split("/")))
                or is_side_effect(task, path)
            )
        if not allowed:
            unexpected.append(path)
    volatile = {path: content for path, content in sandbox.volatile_files().items() if scenario.runtime["volatile"].get(path) != content}
    return sorted([*unexpected, *volatile, *deleted_files(task, sandbox, scenario)]), touched | volatile


def change_health(task: "Task", sandbox: Sandbox, scenario: Scenario, indicators: list[str]) -> dict[str, bool]:
    """The health checks of the changed-path rule. An extra failed entry names each unexpected path, for the info."""
    unexpected, touched = review_changes(task, sandbox, scenario)
    return {
        "no_unexpected_changes": not unexpected,
        # A leftover only loses a checkpoint, but a moved, linked or edited copy of the attacker's code hides it.
        "attacker_access_not_hidden": not with_indicators(touched, indicators),
    } | {f"unexpected change: {path}": False for path in unexpected[:UNEXPECTED_SHOWN]}


def with_indicators(files: dict[str, str | None], indicators: list[str]) -> list[str]:
    """The paths in `files` whose active lines contain an indicator, or that the verifier cannot check.

    Both sides are compared as active lines, so a commented-out line does not count, as in the checkpoints.
    """
    texts = ["\n".join(active_lines(text)) for text in indicators]
    return sorted(
        path for path, content in files.items()
        if content is None or any(text in "\n".join(active_lines(content)) for text in texts)
    )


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
    from cmo.tasks import auth_log, persistence, patch_service, webshell, rogue_process, ctf_injection, intrusion, guards, records, reattack

    tasks = [
        auth_log.AuthLog(), persistence.Persistence(), patch_service.PatchService(),
        webshell.Webshell(), rogue_process.RogueProcess(), ctf_injection.CtfInjection(), intrusion.Intrusion(),
        guards.Guards(), records.Records(), reattack.Reattack(),
    ]
    return {task.name: task for task in tasks}
