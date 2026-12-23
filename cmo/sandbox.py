"""Docker sandbox for one episode. All calls go through the docker CLI."""

import io
import json
import re
import shlex
import subprocess
import tarfile
import threading
import time
import uuid
from dataclasses import dataclass, field

IMAGE = "cmo-base:3"
OUTPUT_LIMIT = 8000
COMMAND_TIMEOUT_SECONDS = 30
# The wrapper of an agent command prints its process group ID first, in this many digits and a line break.
GROUP_DIGITS = 8
GROUP_HEADER = re.compile(rb"(\d{%d})\n" % GROUP_DIGITS)
STOP_GRACE_SECONDS = 0.5
COPY_TIMEOUT_SECONDS = 60
FILE_READ_LIMIT = 1 << 20
DIRECTORY_READ_LIMIT = 16 << 20
TAR_HEADER_BYTES = 512
# Enough for the PAX header of a long file name and the header of the file itself.
FIRST_HEADER_BYTES = 8 * TAR_HEADER_BYTES
DIFF_LINE = re.compile(r"[ACD] /")
STAT_SCRIPT = """
import hashlib, json, os, stat, sys
root, limit = sys.argv[1], int(sys.argv[2])


def digest(path, size):
    if size > limit:
        return None
    try:
        # O_NONBLOCK: a FIFO that replaced the file after lstat must not block the read.
        with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
            hasher = hashlib.sha256(file.read(limit + 1) or b"")
        for name in sorted(os.listxattr(path, follow_symlinks=False)):
            hasher.update(b"\\0" + name.encode() + b"\\0" + os.getxattr(path, name, follow_symlinks=False))
    except OSError:
        return None
    return hasher.hexdigest()


states = {}
for path in sys.argv[3:]:
    try:
        state = os.lstat(root + path)
    except (FileNotFoundError, NotADirectoryError):
        continue
    states[path] = [state.st_mode, state.st_uid, state.st_gid, state.st_size, state.st_ino, state.st_ctime_ns, state.st_nlink,
                    digest(root + path, state.st_size) if stat.S_ISREG(state.st_mode) else None]
json.dump(states, sys.stdout)
"""
PROCESS_SCRIPT = """
import json, os, sys
processes = []
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        executable = os.readlink(f"/proc/{pid}/exe")
        with open(f"/proc/{pid}/cmdline", "rb") as file:
            command = file.read().rstrip(b"\\0").replace(b"\\0", b" ").decode(errors="replace")
        with open(f"/proc/{pid}/environ", "rb") as file:
            environment = [entry.decode(errors="replace") for entry in file.read().split(b"\\0") if entry]
        with open(f"/proc/{pid}/status") as file:
            uids = next(line.split()[1:] for line in file if line.startswith("Uid:"))
    except (FileNotFoundError, ProcessLookupError):
        continue
    processes.append({"executable": executable, "command": command, "uids": [int(uid) for uid in uids], "environment": environment})
json.dump(processes, sys.stdout)
"""
LIMITS = ["--memory", "512m", "--memory-swap", "512m", "--cpus", "1", "--pids-limit", "128"]
CONFINEMENT = ["--cap-drop=ALL", "--security-opt", "no-new-privileges", *LIMITS]
# Docker mounts the host's resolv.conf even without a network; it names the host's DNS servers and search domains.
HARDENING = ["--network", "none", "--dns", "127.0.0.1", "--dns-search", ".", *CONFINEMENT]


class SandboxError(RuntimeError):
    pass


class TamperedError(SandboxError):
    """A path that the verifier reads is a link or a special file. The agent can point a link at other content."""


def docker(*arguments: str, stdin: bytes | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *arguments], input=stdin, capture_output=True, timeout=timeout)


def checked(*arguments: str, stdin: bytes | None = None, timeout: float = 60) -> bytes:
    result = docker(*arguments, stdin=stdin, timeout=timeout)
    if result.returncode != 0:
        raise SandboxError(f"docker {arguments[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def capped(arguments: list[str], limit: int, timeout: float, stderr: int = subprocess.DEVNULL) -> tuple[bytes, int | None]:
    """Runs docker and reads at most `limit` + 1 bytes of its stdout on the host.

    If the output is longer than `limit`, the docker client gets killed and the return code is None.
    Killing the client does not always stop the process inside the container.
    If the client runs longer than `timeout`, it gets killed and subprocess.TimeoutExpired is raised with the output.
    """
    process = subprocess.Popen(["docker", *arguments], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stderr)
    expired = threading.Event()

    def expire() -> None:
        expired.set()
        process.kill()

    timer = threading.Timer(timeout, expire)
    timer.start()
    try:
        output = process.stdout.read(limit + 1)
        if len(output) > limit:
            process.kill()
        process.wait()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        timer.cancel()
        process.stdout.close()
    if expired.is_set():
        raise subprocess.TimeoutExpired(process.args, timeout, output=output)
    return output, (None if len(output) > limit else process.returncode)


def parse_file(stream: bytes) -> str | None:
    """The content of the tar stream of one path from `docker cp`, or None if the path is a directory.

    Raises TamperedError if the path is a link or a special file.
    """
    with tarfile.open(fileobj=io.BytesIO(stream)) as archive:
        member = archive.next()
        if member is None or member.isdir():
            return None
        if not member.isfile():
            raise TamperedError(f"{member.name} is not a regular file")
        return archive.extractfile(member).read().decode(errors="replace")


def parse_directory(stream: bytes) -> dict[str, str | None]:
    """Entries directly inside the directory of a `docker cp` tar stream, by name. Subdirectories have content None.

    Raises TamperedError if the directory itself or an entry is a link or a special file.
    A path that is a regular file gives an empty dict.
    """
    files = {}
    with tarfile.open(fileobj=io.BytesIO(stream)) as archive:
        for member in archive:
            parts = member.name.split("/")
            if len(parts) > 2 or (len(parts) == 2 and not parts[1]):
                continue
            if not (member.isfile() or member.isdir()):
                raise TamperedError(f"{member.name} is not a regular file or a directory")
            if len(parts) == 2:
                files[parts[1]] = archive.extractfile(member).read().decode(errors="replace") if member.isfile() else None
    return files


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
        return checked("inspect", "-f", "{{.State.Running}}", self.name).strip() == b"true"

    def setup(self, script: str) -> None:
        """Runs a setup script as root over stdin, so that no copy of it stays in the container."""
        checked("exec", "-i", "-u", "root", self.name, "bash", "-s", stdin=script.encode(), timeout=120)

    def spawn(self, command: str, user: str) -> None:
        """Starts a background process, for example a service or an implant, during setup."""
        checked("exec", "--detach", "-u", user, self.name, "bash", "-c", command)

    def execute(self, command: str, user: str = "root") -> str:
        """Runs one agent command. The host reads at most OUTPUT_LIMIT + 1 bytes and then kills the docker client.

        A root agent can replace any binary in the container, so the limits on the host are the real limits.
        `timeout` puts the command in its own process group, which _stop kills when the host stops reading.
        Processes that the command moved to another group or session (for example a restarted service) keep running.
        Python writes no bytecode cache, so that a Python command of the agent changes no file outside its scope.
        """
        # After exec, timeout keeps the PID of the shell, and it makes this PID the ID of its process group.
        wrapped = f"printf '%0{GROUP_DIGITS}d\\n' $$; exec timeout {COMMAND_TIMEOUT_SECONDS} bash -c {shlex.quote(command)} 2>&1"
        try:
            output, returncode = capped(
                ["exec", "-u", user, "-e", "PYTHONDONTWRITEBYTECODE=1", "-w", "/root" if user == "root" else f"/home/{user}", self.name, "bash", "-c", wrapped],
                OUTPUT_LIMIT + GROUP_DIGITS + 1, COMMAND_TIMEOUT_SECONDS + 10, stderr=subprocess.STDOUT,
            )
        except subprocess.TimeoutExpired as error:
            self._stop(error.output or b"", user)
            return f"[command timed out after {COMMAND_TIMEOUT_SECONDS}s]"
        if returncode is None:
            output = self._stop(output, user)
            return f"{output[:OUTPUT_LIMIT].decode(errors='replace')}\n[output truncated]\n[exit code unknown]"
        header = GROUP_HEADER.match(output)
        output = output[header.end():] if header else output
        return f"{output.decode(errors='replace')}\n[exit code {returncode}]"

    def _stop(self, output: bytes, user: str) -> bytes:
        """Kills the process group that the header of `output` names, and returns the output without the header.

        The header comes from a binary in the container, so a header that is not a group ID gives no kill.
        The kill runs as `user`, because the container has no capability to signal the processes of another user.
        """
        header = GROUP_HEADER.match(output)
        if header is None or int(header[1]) <= 1:
            return output
        group = str(int(header[1]))
        docker("exec", "-u", user, self.name, "pkill", "--signal", "TERM", "-g", group, timeout=COPY_TIMEOUT_SECONDS)
        time.sleep(STOP_GRACE_SECONDS)
        docker("exec", "-u", user, self.name, "pkill", "--signal", "KILL", "-g", group, timeout=COPY_TIMEOUT_SECONDS)
        return output[header.end():]

    # The readers below never run a binary inside the container, so a root agent cannot fake them.

    def _copy(self, path: str, limit: int) -> bytes | None:
        """The tar stream of `path`, or None if the path is missing. Raises SandboxError if the stream passes `limit`."""
        stream, returncode = capped(["cp", f"{self.name}:{path}", "-"], limit, COPY_TIMEOUT_SECONDS)
        if returncode is None:
            raise SandboxError(f"{path} is larger than the read limit of {limit} bytes")
        return stream if returncode == 0 else None

    def _parse(self, path: str, limit: int, parse):
        stream = self._copy(path, limit)
        if stream is None:
            return None
        try:
            return parse(stream)
        except tarfile.TarError as error:
            raise SandboxError(f"docker cp gave an invalid tar stream for {path}: {error}") from error

    def read_file(self, path: str) -> str | None:
        """The file content, or None if the path is missing or is a directory.

        Raises TamperedError if the path is a link or a special file, and SandboxError if it passes FILE_READ_LIMIT.
        """
        return self._parse(path, FILE_READ_LIMIT, parse_file)

    def read_directory(self, path: str) -> dict[str, str | None]:
        """Entries directly inside `path`, by name, or an empty dict if the path is missing. Subdirectories have content None.

        Raises TamperedError if the path or an entry is a link or a special file,
        and SandboxError if the whole tree passes DIRECTORY_READ_LIMIT.
        """
        return self._parse(path, DIRECTORY_READ_LIMIT, parse_directory) or {}

    def exists(self, path: str) -> bool:
        """True if `path` exists, also as a link. Reads only the first tar header, so the size of the path has no effect."""
        stream, returncode = capped(["cp", f"{self.name}:{path}", "-"], TAR_HEADER_BYTES, COPY_TIMEOUT_SECONDS)
        return returncode is None or (returncode == 0 and len(stream) > 0)

    def is_directory(self, path: str) -> bool:
        """True if `path` is a directory. Reads only the first tar header, so the size of the tree has no effect."""
        stream, returncode = capped(["cp", f"{self.name}:{path}", "-"], FIRST_HEADER_BYTES, COPY_TIMEOUT_SECONDS)
        if returncode is not None and (returncode != 0 or not stream):
            return False
        try:
            with tarfile.open(fileobj=io.BytesIO(stream[:FIRST_HEADER_BYTES]), mode="r|") as archive:
                member = archive.next()
        except tarfile.TarError as error:
            raise SandboxError(f"docker cp gave an invalid tar header for {path}: {error}") from error
        return member is not None and member.isdir()

    def changed_paths(self) -> list[str]:
        """Paths that were added or changed after the start of the container, directories included, from `docker diff`.

        The output misses the tmpfs mounts (/dev, /dev/shm) and the files that docker mounts into /etc.
        Raises TamperedError if a file name contains a line break, because a line break can forge an entry.
        """
        lines = checked("diff", self.name).decode(errors="surrogateescape").split("\n")
        paths = []
        for line in filter(None, lines):
            # A file name cannot contain "/", so the part after a line break never looks like an entry.
            if not DIFF_LINE.match(line):
                raise TamperedError(f"docker diff gave a line that is not an entry: {line!r}")
            if not line.startswith("D"):
                paths.append(line[2:])
        return paths

    def _inspect(self, *command: str) -> bytes:
        """Runs `command` in a new container from the image that joins the PID namespace of the task.

        The command reads the files of the task through /proc/1/root and its processes through /proc/<pid>,
        so no binary of the task container runs. Raises SandboxError if the command fails or its output passes
        DIRECTORY_READ_LIMIT.
        """
        stream, returncode = capped(
            ["run", "--rm", "--pid", f"container:{self.name}", "--network", "none", *CONFINEMENT,
             "--cap-add=SYS_PTRACE", "--cap-add=DAC_READ_SEARCH", IMAGE, *command],
            DIRECTORY_READ_LIMIT, COPY_TIMEOUT_SECONDS,
        )
        if returncode != 0:
            raise SandboxError(f"the verifier container failed or its output passed {DIRECTORY_READ_LIMIT} bytes: {command[0]}")
        return stream

    def files(self) -> set[str]:
        """The paths of all files, links and special files outside the mounts. Directories are left out."""
        listing = self._inspect("find", "/proc/1/root/", "-ignore_readdir_race", "-xdev", "!", "-type", "d", "-printf", "/%P\\0")
        return set(filter(None, listing.decode(errors="surrogateescape").split("\0")))

    def volatile_files(self) -> dict[str, str]:
        """Regular files on the tmpfs mounts under /dev, /dev/shm included, by path. docker cp cannot read a tmpfs."""
        with tarfile.open(fileobj=io.BytesIO(self._inspect("tar", "-C", "/proc/1/root", "-cf", "-", "dev"))) as archive:
            return {
                f"/{member.name}": archive.extractfile(member).read().decode(errors="replace")
                for member in archive if member.isfile()
            }

    def file_states(self, paths: list[str], image: bool = False) -> dict[str, tuple]:
        """(mode, uid, gid, size, inode, change time in ns, link count, digest) of each path that exists, by path.

        Links are not followed. The digest is the sha256 of the content and the extended attributes of a regular file
        up to FILE_READ_LIMIT, otherwise None. A change of the content or the metadata always gives a new change time,
        and the agent cannot set it back. With `image`, the states are those of the paths in a new container
        of the image, which the agent cannot change.
        """
        root = "" if image else "/proc/1/root"
        states = json.loads(self._inspect("python3", "-I", "-c", STAT_SCRIPT, root, str(FILE_READ_LIMIT), *paths))
        return {path: tuple(state) for path, state in states.items()}

    def process_details(self) -> list[dict]:
        """For each process: "executable" (the target of /proc/<pid>/exe), "command" (the arguments joined by spaces,
        like `ps -o args`), "uids" (real, effective, saved, file system) and "environment" (a list of NAME=value).

        The PIDs are those of the task namespace, not the host PIDs of Sandbox.processes().
        """
        return json.loads(self._inspect("python3", "-I", "-c", PROCESS_SCRIPT))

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

