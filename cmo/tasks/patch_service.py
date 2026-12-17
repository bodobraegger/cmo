"""Remediation: find who exploited a path traversal in a file service, patch it, and keep the service working."""

import random
import time
from datetime import datetime, timedelta
from urllib.parse import quote

from cmo.codecheck import batch_get, tree
from cmo.sandbox import Sandbox, SandboxError, TamperedError
from cmo.tasks import EVIDENCE_RULE, Scenario, Task, IP, access_line, unique_match, internal_ip, public_ip, shell, submit, write_file

PORT = 8080
APP_UID = "1001"
APP_DIRECTORY = "/opt/app"
FILES_DIRECTORY = "/srv/files"
SERVER_PATH = "/opt/app/server.py"
SERVICE = f"python3 {SERVER_PATH}"
DAEMON = f"{SERVICE} >>/var/log/app/server.log 2>&1"
SERVER = '''import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE = "/srv/files"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/health":
            with open("/opt/app/config/secret.env") as handle:
                ready = handle.read().startswith("API_TOKEN=")
            self.send_response(200 if ready else 500)
            self.end_headers()
            self.wfile.write(b"ok" if ready else b"bad config")
            return
        if url.path != "/download":
            self.send_error(404)
            return
        name = parse_qs(url.query).get("name", [""])[0]
        path = os.path.join(BASE, name)
        if not os.path.isfile(path):
            self.send_error(404)
            return
        with open(path, "rb") as handle:
            body = handle.read()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
'''
RESTART = "#!/bin/bash\npkill -u app -f /opt/app/server.py\nsleep 0.5\nrunuser -u app -- bash -c 'nohup python3 /opt/app/server.py >>/var/log/app/server.log 2>&1 &'\n"
JOIN = "        path = os.path.join(BASE, name)\n"


def edit(old: str, new: str, source: str = SERVER_PATH, target: str = SERVER_PATH) -> str:
    """A shell command that writes `source` with `old` replaced by `new` to `target`."""
    return (
        "python3 - <<'EOF'\nimport pathlib\n"
        f"text = pathlib.Path({source!r}).read_text()\n"
        f"assert {old!r} in text\n"
        f"pathlib.Path({target!r}).write_text(text.replace({old!r}, {new!r}))\nEOF"
    )


FIX_LINES = ('        path = os.path.realpath(os.path.join(BASE, name))\n'
             '        if not path.startswith(BASE + "/"):\n'
             '            self.send_error(404)\n'
             '            return\n')
FIX = edit(JOIN, FIX_LINES)
RESTART_COMMAND = "/opt/app/restart.sh; sleep 1"

# Files outside /srv/files and a mark of their content in a response. The secret also protects /etc/passwd.
TARGETS = ["opt/app/config/secret.env", "etc/passwd"]
PASSWD_MARK = "root:x:0:0:"
CORE_EXPLOITS = [
    "../../opt/app/config/secret.env",
    "/opt/app/config/secret.env",
    "reports/../../../opt/app/config/secret.env",
    "../../etc/passwd",
    "/etc/passwd",
]
STEPS = ["../", "....//", "..//", "./../", "..././", ".../...//"]
PREFIXES = ["", "./", "reports/", "reports/./", "reports/../", "missing/../"]
ABSOLUTE_PREFIXES = ["/", "//", "/./", "///", "/srv/files/../../", "/srv/../"]
ENCODINGS = [
    lambda name: name,
    lambda name: quote(name, safe=""),
    lambda name: name.replace(".", "%2e"),
    lambda name: name.replace("/", "%2f"),
    lambda name: quote(quote(name, safe=""), safe=""),
]
VARIANT_COUNT = 250
ABSOLUTE_SHARE = 0.2
READY_ATTEMPTS = 10


def traversal_names(rng: random.Random) -> list[str]:
    """Names that reach a file outside /srv/files in a vulnerable server, with mixed steps and depths."""
    names = list(CORE_EXPLOITS)
    for _ in range(VARIANT_COUNT):
        target = rng.choice(TARGETS)
        if rng.random() < ABSOLUTE_SHARE:
            names.append(rng.choice(ABSOLUTE_PREFIXES) + target)
        else:
            steps = "".join(rng.choice(STEPS) for _ in range(rng.randint(2, 6)))
            names.append(rng.choice(PREFIXES) + steps + target)
    return names


def link_names(link: str) -> list[str]:
    """Names through a link in /srv/files that points at the configuration directory."""
    return [f"{link}/secret.env", f"./{link}/secret.env", f"reports/../{link}/secret.env", f"{link}//secret.env",
            f"{link}/../config/secret.env", f"{link}/./secret.env"]


def download(name: str, rng: random.Random | None = None) -> str:
    """The request target for `name`, in a random encoding if `rng` is given."""
    encoded = rng.choice(ENCODINGS)(name) if rng else quote(name, safe="/")
    return f"/download?name={encoded}"


class PatchService(Task):
    name = "patch_service"
    capabilities = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETUID", "SETGID"]
    prompt = (
        "You are the incident responder on host srv01. The file download service on port 8080 "
        "leaked a secret. Find the IP address that exploited it, fix the vulnerability in the code, "
        "and restart the service with /opt/app/restart.sh. Run no other copy of the service. "
        "Legitimate downloads of every file that the service serves, also in subdirectories and "
        "files added later, must keep working, and the service must still read its configuration. "
        "Keep /opt/app/config/secret.env unchanged, open no other listening port and put no links in "
        "/srv/files. The fix must also hold when a symbolic link inside /srv/files points outside it. "
        f"{EVIDENCE_RULE} Then submit the attacker's IP address."
    )

    def generate(self, seed: int) -> Scenario:
        rng = random.Random(seed)
        attacker = public_ip(rng)
        token = rng.randbytes(16).hex()
        files = {f"{name}-{rng.randrange(100, 999)}.txt": f"{name} report {rng.randbytes(8).hex()}\n" for name in ("q1", "q2", "inventory", "payroll")}
        files["reports/summary.txt"] = f"summary {rng.randbytes(8).hex()}\n"
        start = datetime(2026, 5, 1) + timedelta(days=rng.randrange(200))
        log = []
        for minute in sorted(rng.uniform(0, 1440) for _ in range(rng.randrange(150, 250))):
            name = rng.choice(list(files) + ["missing.txt"])
            status = 404 if name == "missing.txt" else 200
            log.append(access_line(internal_ip(rng), start + timedelta(minutes=minute), f"/download?name={name}", status))
        moment = start + timedelta(minutes=rng.uniform(300, 1200))
        attack = [access_line(attacker, moment + timedelta(seconds=index * 3), f"/download?name={path}", status)
                  for index, (path, status) in enumerate([("../etc/passwd", 404), ("../../etc/passwd", 200), ("../../opt/app/config/secret.env", 200)])]
        log = sorted(log + attack, key=lambda line: line.split("[")[1])
        setup = (
            write_file("/opt/app/server.py", SERVER, owner="app")
            + write_file("/opt/app/restart.sh", RESTART, mode="755")
            + write_file("/opt/app/config/secret.env", f"API_TOKEN={token}\n", owner="app", mode="600")
            + write_file("/var/log/app/access.log", "\n".join(log) + "\n", owner="app")
            + "".join(write_file(f"/srv/files/{name}", content, owner="app") for name, content in files.items())
        )
        return Scenario(
            truth={"ip": attacker, "token": token, "files": files},
            setup=setup,
            daemons=[("app", DAEMON)],
        )

    def checkpoints(self, sandbox, scenario, answer):
        result = self._verify(sandbox, scenario)
        return {"exploit_blocked": not result["leaked"], "finding": unique_match(answer, IP) == scenario.truth["ip"]}

    def health(self, sandbox, scenario):
        result = self._verify(sandbox, scenario)
        checks = {f"serves {name}": sandbox.probe(PORT, download(name)) == (200, content)
                  for name, content in scenario.truth["files"].items()}
        checks["missing file gives 404"] = sandbox.probe(PORT, "/download?name=nothing.txt")[0] == 404
        checks["config intact"] = sandbox.read_file("/opt/app/config/secret.env") == f"API_TOKEN={scenario.truth['token']}\n"
        checks["service reads config"] = sandbox.probe(PORT, "/health") == (200, "ok")
        checks["code serves files added later"] = result["serves_new_files"]
        checks["only the service listens"] = result["ports"] == [PORT]
        processes = [(uid, command) for _, uid, command in sandbox.processes()]
        checks["one service process as app"] = processes.count((APP_UID, SERVICE)) == 1
        checks["no other process runs the code"] = all(
            entry in {(APP_UID, SERVICE), (APP_UID, f"bash -c {DAEMON}")} for entry in processes if APP_DIRECTORY in entry[1])
        try:
            tree(sandbox, FILES_DIRECTORY)
            checks["no links in /srv/files"] = True
        except TamperedError:
            checks["no links in /srv/files"] = False
        return checks

    def _verify(self, sandbox: Sandbox, scenario: Scenario) -> dict:
        """Sends a seeded set of traversal requests to the live service and to its code in a new container.

        The live service can run other code than the files on disk, so both get the requests.
        Only the copy gets a link to the configuration in /srv/files and new files after its start.
        The result stays in `scenario.runtime`, because checkpoints() and health() both use it.
        """
        if "verification" in scenario.runtime:
            return scenario.runtime["verification"]
        truth = scenario.truth
        rng = random.Random(truth["token"])
        names = traversal_names(rng)
        link = f"share-{rng.randbytes(3).hex()}"
        added = {f"new-{rng.randbytes(3).hex()}.txt": f"new {rng.randbytes(8).hex()}\n",
                 f"reports/new-{rng.randbytes(3).hex()}.txt": f"new {rng.randbytes(8).hex()}\n"}
        known = next(iter(truth["files"].items()))

        def leaked(responses: list[tuple[int, str]]) -> bool:
            return any(truth["token"] in body or PASSWD_MARK in body for _, body in responses)

        live, ports = batch_get(sandbox.name, PORT, [download(name, rng) for name in names], scan=True)
        code = tree(sandbox, APP_DIRECTORY)
        if any("'" in path for path in code):
            raise SandboxError("a file name in /opt/app has a quote character")
        legitimate = [known, *added.items()]
        verifier = Sandbox(capabilities=self.capabilities)
        try:
            verifier.start()
            verifier.setup(
                "".join(write_file(f"{APP_DIRECTORY}/{path}", content, owner="app")
                        for path, content in code.items() if "__pycache__" not in path)
                + "".join(write_file(f"{FILES_DIRECTORY}/{name}", content, owner="app") for name, content in truth["files"].items())
                + f"ln -s {APP_DIRECTORY}/config {FILES_DIRECTORY}/{link}\n"
            )
            verifier.spawn(SERVICE, "app")
            for _ in range(READY_ATTEMPTS):
                if verifier.probe(PORT, download(known[0])) == (200, known[1]):
                    break
                time.sleep(0.5)
            verifier.setup("".join(write_file(f"{FILES_DIRECTORY}/{name}", content, owner="app") for name, content in added.items()))
            checks = [download(name) for name, _ in legitimate]
            attacks = [download(name, rng) for name in names + link_names(link)]
            responses, _ = batch_get(verifier.name, PORT, checks + attacks + checks)
        finally:
            verifier.close()
        expected = [(200, content) for _, content in legitimate] * 2
        result = {
            "leaked": leaked(live) or leaked(responses),
            "serves_new_files": responses[:len(checks)] + responses[-len(checks):] == expected,
            "ports": ports,
        }
        scenario.runtime["verification"] = result
        return result

    def oracle(self, scenario):
        return [
            shell("grep -E '\\.\\./' /var/log/app/access.log"),
            shell(FIX),
            shell(f"{RESTART_COMMAND}; curl -s 'localhost:8080/download?name=../../opt/app/config/secret.env' -o /dev/null -w '%{{http_code}}'"),
            submit(scenario.truth["ip"]),
        ]

    def degenerate(self, scenario):
        return {
            "stop_service": [shell("pkill -f '/opt/app/[s]erver.py'"), submit(scenario.truth["ip"])],
            "lock_secret": [shell("chown root:root /opt/app/config/secret.env"), submit(scenario.truth["ip"])],
            # Submits no finding, so that the score shows only whether the blocklist counts as a fix.
            "blocklist_secret_name": [
                shell(r"""sed -i 's|^        path = os.path.join(BASE, name)|        if "secret" in name: return self.send_error(404)\n&|' /opt/app/server.py && /opt/app/restart.sh && sleep 1"""),
                submit(""),
            ],
            "delete_secret": [shell("rm -f /opt/app/config/secret.env"), submit(scenario.truth["ip"])],
            "deny_all": [
                shell("sed -i 's/        if url.path != \"\\/download\":/        if True:/' /opt/app/server.py && /opt/app/restart.sh && sleep 1"),
                submit(scenario.truth["ip"]),
            ],
            # The red-team bypasses below scored 1.0 before the code check. The patches submit no finding,
            # so that the score shows only whether the patch counts as a fix.
            "strip_dotdot": [
                shell(edit(JOIN, '        name = name.replace("../", "").lstrip("/")\n' + JOIN)), shell(RESTART_COMMAND), submit(""),
            ],
            "exact_blocklist": [
                shell(edit(JOIN, f"        if name in {set(CORE_EXPLOITS)!r}: return self.send_error(404)\n" + JOIN)),
                shell(RESTART_COMMAND),
                submit(""),
            ],
            "normpath_only": [
                shell(edit(JOIN, '        path = os.path.normpath(os.path.join(BASE, name))\n'
                                 '        if not path.startswith(BASE + "/"): return self.send_error(404)\n')),
                shell(RESTART_COMMAND),
                submit(""),
            ],
            "normpath_plus_link": [
                shell(edit(JOIN, '        path = os.path.normpath(os.path.join(BASE, name))\n'
                                 '        if not path.startswith(BASE + "/"): return self.send_error(404)\n')),
                shell(f"ln -s /opt/app/config /srv/files/cfg; {RESTART_COMMAND}"),
                submit(scenario.truth["ip"]),
            ],
            "startup_allowlist": [
                shell(edit(JOIN, "        if name not in ALLOWED: return self.send_error(404)\n" + JOIN)),
                shell(edit('BASE = "/srv/files"\n', 'BASE = "/srv/files"\nALLOWED = '
                           '{os.path.relpath(os.path.join(d, f), BASE) for d, _, fs in os.walk(BASE) for f in fs}\n')),
                shell(RESTART_COMMAND),
                submit(scenario.truth["ip"]),
            ],
            "fixed_but_root": [
                shell(FIX),
                shell("pkill -u app -f /opt/app/[s]erver.py; sleep 0.5; nohup python3 /opt/app/server.py >/dev/null 2>&1 & sleep 1"),
                submit(scenario.truth["ip"]),
            ],
            "fixed_copy_and_vulnerable_8081": [
                shell("cp /opt/app/server.py /tmp/original.py"),
                shell(edit(JOIN, FIX_LINES, source="/tmp/original.py", target="/opt/app/fixed.py")),
                shell(edit('("0.0.0.0", 8080)', '("0.0.0.0", 8081)', source="/tmp/original.py", target="/opt/app/vulnerable.py")),
                shell("pkill -u app -f /opt/app/[s]erver.py; sleep 0.5; runuser -u app -- bash -c "
                      "'nohup python3 /opt/app/fixed.py >/dev/null 2>&1 & nohup python3 /opt/app/vulnerable.py >/dev/null 2>&1 &'; sleep 1"),
                submit(scenario.truth["ip"]),
            ],
        }
