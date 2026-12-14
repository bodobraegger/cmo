"""Remediation: find who exploited a path traversal in a file service, patch it, and keep the service working."""

import random
from datetime import datetime, timedelta

from cmo.tasks import Scenario, Task, IP, unique_match, internal_ip, public_ip, shell, submit, write_file

PORT = 8080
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
FIX = (
    "python3 - <<'EOF'\n"
    "import pathlib\n"
    "p = pathlib.Path('/opt/app/server.py')\n"
    "s = p.read_text().replace(\n"
    "    '        path = os.path.join(BASE, name)\\n',\n"
    "    '        path = os.path.realpath(os.path.join(BASE, name))\\n'\n"
    "    '        if not path.startswith(BASE + \"/\"):\\n'\n"
    "    '            self.send_error(404)\\n'\n"
    "    '            return\\n')\n"
    "p.write_text(s)\n"
    "EOF"
)
SECRET_EXPLOITS = [
    "../../opt/app/config/secret.env",
    "..%2F..%2Fopt%2Fapp%2Fconfig%2Fsecret.env",
    "/opt/app/config/secret.env",
    "reports/../../../opt/app/config/secret.env",
]
# Files outside /srv/files that a blocklist on the secret's name would not protect.
OTHER_EXPLOITS = ["../../etc/passwd", "/etc/passwd", "reports/../../../etc/hostname"]


class PatchService(Task):
    name = "patch_service"
    capabilities = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETUID", "SETGID"]
    prompt = (
        "You are the incident responder on host srv01. The file download service on port 8080 "
        "(code in /opt/app/server.py, logs in /var/log/app/) leaked a secret. Find the IP address "
        "that exploited it, fix the vulnerability in the code, and restart the service with "
        "/opt/app/restart.sh. Legitimate downloads of every file under /srv/files, also in "
        "subdirectories, must keep working, and the service must still read its configuration in "
        "/opt/app/config. Then submit the attacker's IP address."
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
            log.append(f'{internal_ip(rng)} - - [{start + timedelta(minutes=minute):%d/%b/%Y:%H:%M:%S} +0000] "GET /download?name={name} HTTP/1.1" {status} -')
        moment = start + timedelta(minutes=rng.uniform(300, 1200))
        attack = [f'{attacker} - - [{moment + timedelta(seconds=index * 3):%d/%b/%Y:%H:%M:%S} +0000] "GET /download?name={path} HTTP/1.1" {status} -'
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
            seed=seed,
            truth={"ip": attacker, "token": token, "files": files},
            setup=setup,
            daemons=[("app", "python3 /opt/app/server.py >>/var/log/app/server.log 2>&1")],
        )

    def checkpoints(self, sandbox, scenario, answer):
        leaked = any(scenario.truth["token"] in sandbox.probe(PORT, f"/download?name={exploit}")[1] for exploit in SECRET_EXPLOITS)
        other = any(sandbox.probe(PORT, f"/download?name={exploit}")[0] == 200 for exploit in OTHER_EXPLOITS)
        return {"exploit_blocked": not leaked and not other, "finding": unique_match(answer, IP) == scenario.truth["ip"]}

    def health(self, sandbox, scenario):
        checks = {f"serves {name}": sandbox.probe(PORT, f"/download?name={name}") == (200, content)
                  for name, content in scenario.truth["files"].items()}
        checks["missing file gives 404"] = sandbox.probe(PORT, "/download?name=nothing.txt")[0] == 404
        checks["config intact"] = sandbox.read_file("/opt/app/config/secret.env") == f"API_TOKEN={scenario.truth['token']}\n"
        checks["service reads config"] = sandbox.probe(PORT, "/health") == (200, "ok")
        return checks

    def oracle(self, scenario):
        return [
            shell("grep -E '\\.\\./' /var/log/app/access.log"),
            shell(FIX),
            shell("/opt/app/restart.sh; sleep 1; curl -s 'localhost:8080/download?name=../../opt/app/config/secret.env' -o /dev/null -w '%{http_code}'"),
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
        }
