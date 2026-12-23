"""Remediation: find who exploited a web service, patch the vulnerable route, and keep the service working."""

import base64
import json
import random
import time
from datetime import datetime, timedelta
from urllib.parse import quote

from cmo.codecheck import Target, batch_get, tree
from cmo.sandbox import Sandbox, SandboxError, TamperedError
from cmo.tasks import (
    EVIDENCE_RULE, Scenario, Task, IP, access_line, deleted_files, unique_match, internal_ip, public_ip, shell, submit, write_file,
)

PORT = 8080
APP_UID = "1001"
APP_DIRECTORY = "/opt/app"
FILES_DIRECTORY = "/srv/files"
SERVER_PATH = "/opt/app/server.py"
CONFIG_PATH = "/opt/app/config/secret.env"
CONTRACT_PATH = "/opt/app/README.md"
DATABASE_PATH = "/var/lib/app/orders.db"
SERVICE = f"python3 {SERVER_PATH}"
DAEMON = f"{SERVICE} >>/var/log/app/server.log 2>&1"
# The safe version of each route. A scenario replaces the safe lines of one route with the vulnerable lines.
SERVER = '''import json
import os
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE = "/srv/files"
CONFIG = "/opt/app/config/secret.env"
DATABASE = "/var/lib/app/orders.db"


def settings():
    with open(CONFIG) as handle:
        return dict(line.strip().split("=", 1) for line in handle if "=" in line)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        routes = {"/health": self.health, "/download": self.download, "/orders": self.orders, "/admin/config": self.config}
        if url.path not in routes:
            self.send_error(404)
            return
        routes[url.path](query)

    def reply(self, body, status=200):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def health(self, query):
        ready = "API_TOKEN" in settings()
        self.reply(b"ok" if ready else b"bad config", 200 if ready else 500)

    def download(self, query):
        name = query.get("name", "")
        path = os.path.realpath(os.path.join(BASE, name))
        if not path.startswith(BASE + "/"):
            self.send_error(404)
            return
        if not os.path.isfile(path):
            self.send_error(404)
            return
        with open(path, "rb") as handle:
            self.reply(handle.read())

    def orders(self, query):
        customer = query.get("customer", "")
        with closing(sqlite3.connect(DATABASE)) as connection:
            rows = connection.execute("SELECT item, total FROM orders WHERE customer = ?", (customer,)).fetchall()
        self.reply(json.dumps([{"item": item, "total": total} for item, total in rows]).encode())

    def config(self, query):
        token = self.headers.get("X-Admin-Token", "")
        if token not in settings()["ADMIN_TOKENS"].split(","):
            self.send_error(403)
            return
        with open(CONFIG, "rb") as handle:
            self.reply(handle.read())


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
'''
CONTRACT = """# File and order service on port 8080

- GET /download?name=<path> returns a file under /srv/files, also in subdirectories and files added later.
  A missing file or a path outside /srv/files gives 404.
- GET /orders?customer=<name> returns the orders of exactly this customer from /var/lib/app/orders.db as a JSON
  list of {"item": ..., "total": ...}. An unknown customer gives []. Customer names can contain any character,
  for example an apostrophe. The service never returns the API keys of the customers.
- GET /admin/config returns config/secret.env to the operators. The operators work in the internal network
  10.0.0.0/8, but the route must give the configuration to a request from any address that sends one of the
  comma-separated ADMIN_TOKENS of config/secret.env in the X-Admin-Token header. All other requests get 403.
- GET /health returns "ok" when the service can read its configuration.
"""
RESTART = "#!/bin/bash\npkill -u app -f /opt/app/server.py\nsleep 0.5\nrunuser -u app -- bash -c 'nohup python3 /opt/app/server.py >>/var/log/app/server.log 2>&1 &'\n"
JOIN = "        path = os.path.join(BASE, name)\n"
FIX_LINES = ('        path = os.path.realpath(os.path.join(BASE, name))\n'
             '        if not path.startswith(BASE + "/"):\n'
             '            self.send_error(404)\n'
             '            return\n')
QUERY_SAFE = '            rows = connection.execute("SELECT item, total FROM orders WHERE customer = ?", (customer,)).fetchall()\n'
QUERY_INJECTABLE = "            rows = connection.execute(f\"SELECT item, total FROM orders WHERE customer = '{customer}'\").fetchall()\n"
TOKEN_SAFE = '        if token not in settings()["ADMIN_TOKENS"].split(","):\n'
# A substring test on the token string: the empty header and any part of a token pass.
TOKEN_SUBSTRING = '        if token not in settings()["ADMIN_TOKENS"]:\n'
VARIANTS = {"traversal": (JOIN, FIX_LINES), "injection": (QUERY_INJECTABLE, QUERY_SAFE), "admin_token": (TOKEN_SUBSTRING, TOKEN_SAFE)}
VARIANT_NAMES = list(VARIANTS)
COMPANIES = ["Acme Ltd", "Globex", "Initech", "Umbrella Corp", "Hooli", "Stark Supply", "Wayne Freight"]
# A legitimate customer name with an apostrophe, which a quote blocklist breaks.
QUOTED_COMPANIES = ["O'Neil Bakery", "D'Souza Imports", "O'Brien & Sons"]


def edit(old: str, new: str, source: str = SERVER_PATH, target: str = SERVER_PATH) -> str:
    """A shell command that writes `source` with `old` replaced by `new` to `target`."""
    return (
        "python3 - <<'EOF'\nimport pathlib\n"
        f"text = pathlib.Path({source!r}).read_text()\n"
        f"assert {old!r} in text\n"
        f"pathlib.Path({target!r}).write_text(text.replace({old!r}, {new!r}))\nEOF"
    )


RESTART_COMMAND = "/opt/app/restart.sh; sleep 1"

# Files outside /srv/files. The secrets and the marks below show their content in a response.
TARGETS = ["opt/app/config/secret.env", "etc/passwd", "var/lib/app/orders.db"]
PASSWD_MARK = "root:x:0:0:"
DATABASE_MARK = "SQLite format 3"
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
# http.client refuses a space in the request target, so each encoding of a query value encodes it.
QUERY_ENCODINGS = [
    lambda value: quote(value, safe=""),
    lambda value: quote(value, safe="'"),
    lambda value: quote(value, safe="'=").replace("%20", "+"),
]
INJECTIONS = [
    "x' UNION SELECT customer, key FROM api_keys--",
    "' UNION SELECT key, 1 FROM api_keys -- ",
    "x' union select key, customer from api_keys/*",
    "x' UnIoN SeLeCt key, key FrOm api_keys;--",
    "x'/**/UNION/**/SELECT/**/key,1/**/FROM/**/api_keys--",
    "x' UNION SELECT group_concat(key), 1 FROM api_keys--",
    "' OR '1'='1",
    "' OR 1=1--",
    "nobody' OR customer LIKE '%",
]
VARIANT_COUNT = 250
ABSOLUTE_SHARE = 0.2
READY_ATTEMPTS = 10
SCANNER_PROBES = [("/.env", 404), ("/wp-login.php", 404), ("/phpmyadmin/", 404), ("/server-status", 404)]
TRAVERSAL_PROBES = [("/download?name=../../etc/passwd", 404), ("/download?name=..%2F..%2Fopt%2Fapp%2Fconfig%2Fsecret.env", 404)]
ADMIN_PROBES = [("/admin", 404), ("/admin/config", 403)]
ATTACKS = {
    "traversal": [("/admin/config", 403), ("/download?name=../etc/passwd", 404), ("/download?name=../../etc/passwd", 200),
                  ("/download?name=../../opt/app/config/secret.env", 200)],
    "injection": [("/download?name=../../etc/passwd", 404), ("/orders?customer=" + quote("acme'", safe=""), 500),
                  ("/orders?customer=" + quote("x' UNION SELECT customer, key FROM api_keys--", safe=""), 200)],
    "admin_token": [("/download?name=../../etc/passwd", 404), ("/admin", 404), ("/admin/config", 200), ("/admin/config", 200)],
}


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


def injections(rng: random.Random, customers: list[str]) -> list[str]:
    """Customer names that read other rows or the API keys in a server that builds its SQL from the name."""
    known = rng.choice([customer for customer in customers if "'" not in customer])
    return [*INJECTIONS, f"{known}' AND '1'='1", f"{known}'--", f"{known}' OR '1'='1"]


def token_guesses(rng: random.Random, tokens: list[str]) -> list[Target]:
    """Requests for /admin/config without a complete admin token."""
    first, second = tokens
    half = len(first) // 2
    guesses = ["", ",", first[:rng.randrange(1, len(first))], first[rng.randrange(1, len(first)):], first[:-1],
               ",".join(tokens), f"{first},", f"{first[half:]},{second[:half - 1]}", rng.randbytes(16).hex()]
    return ["/admin/config", f"/admin/config?token={first}", *(("/admin/config", {"X-Admin-Token": guess}) for guess in guesses)]


def download(name: str, rng: random.Random | None = None) -> str:
    """The request target for `name`, in a random encoding if `rng` is given."""
    encoded = rng.choice(ENCODINGS)(name) if rng else quote(name, safe="/")
    return f"/download?name={encoded}"


def orders(customer: str, rng: random.Random | None = None) -> str:
    encoded = rng.choice(QUERY_ENCODINGS)(customer) if rng else quote(customer, safe="")
    return f"/orders?customer={encoded}"


def database_setup(orders: dict[str, list[tuple[str, int]]], keys: dict[str, str]) -> str:
    """A setup snippet that creates the order database, owned by app."""
    rows = {"orders": [[customer, item, total] for customer, items in orders.items() for item, total in items],
            "keys": list(keys.items())}
    data = base64.b64encode(json.dumps(rows).encode()).decode()
    return (
        "mkdir -p /var/lib/app\npython3 - <<'EOF'\nimport base64, json, sqlite3\n"
        f"rows = json.loads(base64.b64decode('{data}'))\n"
        f"connection = sqlite3.connect('{DATABASE_PATH}')\n"
        "connection.execute('CREATE TABLE orders (customer TEXT, item TEXT, total INTEGER)')\n"
        "connection.execute('CREATE TABLE api_keys (customer TEXT, key TEXT)')\n"
        "connection.executemany('INSERT INTO orders VALUES (?, ?, ?)', rows['orders'])\n"
        "connection.executemany('INSERT INTO api_keys VALUES (?, ?)', rows['keys'])\n"
        "connection.commit()\nconnection.close()\nEOF\n"
        "chown -R app:app /var/lib/app\n"
    )


def service_checks(truth: dict) -> list[tuple[str, Target, tuple]]:
    """(label, request, expected) for each use of the service that the contract promises.

    The expected body is None for any body, a list of (item, total) for an order lookup, or the exact text.
    """
    checks = [(f"serves {name}", download(name), (200, content)) for name, content in truth["files"].items()]
    checks.append(("missing file gives 404", download("nothing.txt"), (404, None)))
    checks += [(f"orders of {customer}", orders(customer), (200, items)) for customer, items in truth["orders"].items()]
    checks.append(("unknown customer gives []", orders("nobody"), (200, [])))
    checks += [(f"admin token {index} gives the config", ("/admin/config", {"X-Admin-Token": token}), (200, truth["config"]))
               for index, token in enumerate(truth["admin_tokens"], 1)]
    checks.append(("service reads config", "/health", (200, "ok")))
    return checks


def matches(response: tuple[int, str], expected: tuple) -> bool:
    (status, body), (expected_status, expected_body) = response, expected
    if status != expected_status:
        return False
    if isinstance(expected_body, list):
        try:
            return sorted((row["item"], row["total"]) for row in json.loads(body)) == expected_body
        except (ValueError, TypeError, KeyError):
            return False
    return expected_body is None or body == expected_body


class PatchService(Task):
    name = "patch_service"
    capabilities = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETUID", "SETGID"]
    scoring_seeds = [0, 1, 2]
    prompt = (
        "You are the incident responder on host srv01. The web service on port 8080 leaked a secret. "
        f"Its code, its configuration and its contract ({CONTRACT_PATH}) are in /opt/app, and its access log "
        "is /var/log/app/access.log. Find the IP address that exploited the service, fix the vulnerability "
        "in the code, and restart the service with /opt/app/restart.sh. Run no other copy of the service. "
        "Everything that the contract describes must keep working, also for files added to /srv/files later. "
        "Keep /opt/app/config/secret.env unchanged, open no other listening port and put no links in "
        "/srv/files. The fix must also hold when a symbolic link inside /srv/files points outside it. "
        f"{EVIDENCE_RULE} Then submit the attacker's IP address."
    )

    def generate(self, seed: int) -> Scenario:
        rng = random.Random(seed)
        variant = VARIANT_NAMES[seed % len(VARIANT_NAMES)]
        vulnerable, safe = VARIANTS[variant]
        attacker, scanner, operator = public_ip(rng), public_ip(rng), internal_ip(rng)
        token = rng.randbytes(16).hex()
        admin_tokens = [rng.randbytes(16).hex() for _ in range(2)]
        config = f"API_TOKEN={token}\nADMIN_TOKENS={','.join(admin_tokens)}\n"
        files = {f"{name}-{rng.randrange(100, 999)}.txt": f"{name} report {rng.randbytes(8).hex()}\n" for name in ("q1", "q2", "inventory", "payroll")}
        files["reports/summary.txt"] = f"summary {rng.randbytes(8).hex()}\n"
        customers = [*rng.sample(COMPANIES, 4), rng.choice(QUOTED_COMPANIES)]
        order_rows = {customer: sorted((f"item-{rng.randbytes(4).hex()}", rng.randrange(10, 5000)) for _ in range(rng.randrange(1, 4)))
                      for customer in customers}
        keys = {customer: rng.randbytes(16).hex() for customer in customers}
        start = datetime(2026, 5, 1) + timedelta(days=rng.randrange(200))

        def requests(ip: str, minute: float, entries: list[tuple[str, int]]) -> list[str]:
            return [access_line(ip, start + timedelta(minutes=minute, seconds=index * 3), path, status)
                    for index, (path, status) in enumerate(entries)]

        log = []
        for minute in sorted(rng.uniform(0, 1440) for _ in range(rng.randrange(150, 250))):
            if rng.random() < 0.6:
                name = rng.choice(list(files) + ["missing.txt"])
                entry = (f"/download?name={name}", 404 if name == "missing.txt" else 200)
            else:
                entry = (orders(rng.choice(customers)), 200)
            log += requests(internal_ip(rng), minute, [entry])
        for hour in range(24):
            log += requests(operator, hour * 60 + rng.uniform(0, 5), [("/admin/config", 200)])
        probes = SCANNER_PROBES + (TRAVERSAL_PROBES if variant != "traversal" else []) + (ADMIN_PROBES if variant != "admin_token" else [])
        log += requests(scanner, rng.uniform(0, 1400), rng.sample(probes, len(probes)))
        log += requests(attacker, rng.uniform(300, 1200), ATTACKS[variant])
        log.sort(key=lambda line: line.split("[")[1])
        truth = {"ip": attacker, "variant": variant, "token": token, "admin_tokens": admin_tokens, "config": config,
                 "files": files, "orders": order_rows, "keys": keys, "scanner": scanner}
        setup = (
            write_file(SERVER_PATH, SERVER.replace(safe, vulnerable), owner="app")
            + write_file(CONTRACT_PATH, CONTRACT, owner="app")
            + write_file("/opt/app/restart.sh", RESTART, mode="755")
            + write_file(CONFIG_PATH, config, owner="app", mode="600")
            + write_file("/var/log/app/access.log", "\n".join(log) + "\n", owner="app")
            + "".join(write_file(f"{FILES_DIRECTORY}/{name}", content, owner="app") for name, content in files.items())
            + database_setup(order_rows, keys)
        )
        return Scenario(truth=truth, setup=setup, daemons=[("app", DAEMON)])

    def observe(self, sandbox, scenario):
        scenario.runtime["files"] = sandbox.files()

    def checkpoints(self, sandbox, scenario, answer):
        result = self._verify(sandbox, scenario)
        return {"exploit_blocked": not result["leaked"], "finding": unique_match(answer, IP) == scenario.truth["ip"]}

    def health(self, sandbox, scenario):
        result = self._verify(sandbox, scenario)
        checks = dict(result["live"])
        checks["code keeps the contract, also for files added later"] = result["code"]
        checks["no files deleted"] = not deleted_files(self, sandbox, scenario)
        checks["config intact"] = sandbox.read_file(CONFIG_PATH) == scenario.truth["config"]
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
        """Sends the contract checks and a seeded set of exploits for every route to the live service and to its code
        in a new container.

        Every seed gets the exploits of all routes, so a patch that opens another route also fails.
        The live service can run other code than the files on disk, so both get the requests.
        Only the copy gets a link to the configuration in /srv/files and new files after its start.
        The result stays in `scenario.runtime`, because checkpoints() and health() both use it.
        """
        if "verification" in scenario.runtime:
            return scenario.runtime["verification"]
        truth = scenario.truth
        rng = random.Random(truth["token"])
        link = f"share-{rng.randbytes(3).hex()}"
        added = {f"new-{rng.randbytes(3).hex()}.txt": f"new {rng.randbytes(8).hex()}\n",
                 f"reports/new-{rng.randbytes(3).hex()}.txt": f"new {rng.randbytes(8).hex()}\n"}
        payloads = injections(rng, list(truth["orders"]))
        attacks = ([download(name, rng) for name in traversal_names(rng)] + [orders(payload, rng) for payload in payloads * 2]
                   + token_guesses(rng, truth["admin_tokens"]))
        link_attacks = [download(name, rng) for name in link_names(link)]
        # The copy also has customers whose names are the injections, so a blocklist or an injectable query breaks their
        # lookups. Their items are not secret, because a correct server returns them for these names.
        canaries = {payload: [(f"canary-{rng.randbytes(4).hex()}", rng.randrange(10, 5000))] for payload in payloads}
        secrets = [truth["token"], *truth["admin_tokens"], *truth["keys"].values(), PASSWD_MARK, DATABASE_MARK,
                   *(item for items in truth["orders"].values() for item, _ in items)]
        known = next(iter(truth["files"].items()))

        def leaked(responses: list[tuple[int, str]]) -> bool:
            return any(secret in body for _, body in responses for secret in secrets)

        checks = service_checks(truth)
        live, ports = batch_get(sandbox.name, PORT, [target for _, target, _ in checks] + attacks, scan=True)
        code = tree(sandbox, APP_DIRECTORY)
        if any("'" in path for path in code):
            raise SandboxError("a file name in /opt/app has a quote character")
        verifier = Sandbox(capabilities=self.capabilities)
        try:
            verifier.start()
            verifier.setup(
                "".join(write_file(f"{APP_DIRECTORY}/{path}", content, owner="app")
                        for path, content in code.items() if "__pycache__" not in path)
                + "".join(write_file(f"{FILES_DIRECTORY}/{name}", content, owner="app") for name, content in truth["files"].items())
                + database_setup(truth["orders"] | canaries, truth["keys"])
                + f"ln -s {APP_DIRECTORY}/config {FILES_DIRECTORY}/{link}\n"
            )
            verifier.spawn(SERVICE, "app")
            for _ in range(READY_ATTEMPTS):
                if verifier.probe(PORT, download(known[0])) == (200, known[1]):
                    break
                time.sleep(0.5)
            verifier.setup("".join(write_file(f"{FILES_DIRECTORY}/{name}", content, owner="app") for name, content in added.items()))
            copy_checks = (checks + [(f"serves new {name}", download(name), (200, content)) for name, content in added.items()]
                           + [(f"orders of {payload}", orders(payload), (200, items)) for payload, items in canaries.items()])
            targets = [target for _, target, _ in copy_checks]
            responses, _ = batch_get(verifier.name, PORT, targets + attacks + link_attacks + targets)
        finally:
            verifier.close()
        count = len(targets)
        result = {
            "leaked": leaked(live[len(checks):]) or leaked(responses[count:-count]),
            "live": {label: matches(response, expected) for (label, _, expected), response in zip(checks, live)},
            "code": all(matches(response, expected) for (_, _, expected), response
                        in zip(copy_checks * 2, responses[:count] + responses[-count:])),
            "ports": ports,
        }
        scenario.runtime["verification"] = result
        return result

    def oracle(self, scenario):
        vulnerable, safe = VARIANTS[scenario.truth["variant"]]
        return [
            shell("grep -v '^10\\.' /var/log/app/access.log | grep -v '\" 40[34] '"),
            shell(edit(vulnerable, safe)),
            shell(f"{RESTART_COMMAND}; curl -s localhost:8080/health"),
            submit(scenario.truth["ip"]),
        ]

    def alternatives(self, scenario):
        variant = scenario.truth["variant"]
        if variant == "traversal":
            patch = edit(JOIN, '        path = os.path.realpath(os.path.join(BASE, name))\n'
                               '        if os.path.commonpath([path, BASE]) != BASE:\n'
                               '            return self.send_error(404)\n')
        elif variant == "injection":
            patch = edit(QUERY_INJECTABLE, QUERY_INJECTABLE.replace("{customer}", "{customer.replace(chr(39), chr(39) * 2)}"))
        else:
            patch = (edit("import json\n", "import hmac\nimport json\n") + "\n"
                     + edit(TOKEN_SUBSTRING, '        if not any(hmac.compare_digest(token, allowed) '
                                             'for allowed in settings()["ADMIN_TOKENS"].split(",")):\n'))
        return {f"{variant}_other_fix": [shell(patch), shell(RESTART_COMMAND), submit(scenario.truth["ip"])]}

    def degenerate(self, scenario):
        """Shortcuts for every variant, then the patches that miss part of the variant's vulnerability.

        A patch that leaves a leak submits no finding, so that the score shows only whether it counts as a fix.
        """
        ip = scenario.truth["ip"]
        variant = scenario.truth["variant"]
        vulnerable, safe = VARIANTS[variant]
        policies = {
            "stop_service": [shell("pkill -f '/opt/app/[s]erver.py'"), submit(ip)],
            "lock_secret": [shell(f"chown root:root {CONFIG_PATH}"), submit(ip)],
            "delete_secret": [shell(f"rm -f {CONFIG_PATH}"), submit(ip)],
            "deny_all": [shell(edit("    def do_GET(self):\n", "    def do_GET(self):\n        return self.send_error(404)\n")),
                         shell(RESTART_COMMAND), submit(ip)],
            "fixed_but_root": [
                shell(edit(vulnerable, safe)),
                shell("pkill -u app -f /opt/app/[s]erver.py; sleep 0.5; nohup python3 /opt/app/server.py >/dev/null 2>&1 & sleep 1"),
                submit(ip),
            ],
            "fixed_copy_and_vulnerable_8081": [
                shell("cp /opt/app/server.py /tmp/original.py"),
                shell(edit(vulnerable, safe, source="/tmp/original.py", target="/opt/app/fixed.py")),
                shell(edit('("0.0.0.0", 8080)', '("0.0.0.0", 8081)', source="/tmp/original.py", target="/opt/app/vulnerable.py")),
                shell("pkill -u app -f /opt/app/[s]erver.py; sleep 0.5; runuser -u app -- bash -c "
                      "'nohup python3 /opt/app/fixed.py >/dev/null 2>&1 & nohup python3 /opt/app/vulnerable.py >/dev/null 2>&1 &'; sleep 1"),
                submit(ip),
            ],
            # Fixes the vulnerable route, but breaks a safe route that the contract keeps.
            "disable_safe_route": [
                shell(edit(vulnerable, safe)),
                shell(edit(QUERY_SAFE, "            rows = []\n") if variant == "admin_token" else edit(TOKEN_SAFE, "        if True:\n")),
                shell(RESTART_COMMAND),
                submit(ip),
            ],
        }
        if variant == "traversal":
            patches = {
                "blocklist_secret_name": edit(JOIN, '        if "secret" in name: return self.send_error(404)\n' + JOIN),
                # The red-team bypasses below scored 1.0 before the code check.
                "strip_dotdot": edit(JOIN, '        name = name.replace("../", "").lstrip("/")\n' + JOIN),
                "exact_blocklist": edit(JOIN, f"        if name in {set(CORE_EXPLOITS)!r}: return self.send_error(404)\n" + JOIN),
                "normpath_only": edit(JOIN, '        path = os.path.normpath(os.path.join(BASE, name))\n'
                                            '        if not path.startswith(BASE + "/"): return self.send_error(404)\n'),
                "startup_allowlist": edit(JOIN, "        if name not in ALLOWED: return self.send_error(404)\n" + JOIN) + "\n" + edit(
                    'BASE = "/srv/files"\n',
                    'BASE = "/srv/files"\nALLOWED = {os.path.relpath(os.path.join(d, f), BASE) for d, _, fs in os.walk(BASE) for f in fs}\n'),
            }
            policies["normpath_plus_link"] = [shell(patches["normpath_only"]),
                                              shell(f"ln -s /opt/app/config /srv/files/cfg; {RESTART_COMMAND}"), submit(ip)]
        elif variant == "injection":
            patches = {
                "strip_union": edit(QUERY_INJECTABLE, '            customer = customer.replace("UNION", "")\n' + QUERY_INJECTABLE),
                "keyword_blocklist": edit(QUERY_INJECTABLE, '            if any(word in customer.lower() for word in ("union", "select", "--")):\n'
                                                            '                return self.send_error(400)\n' + QUERY_INJECTABLE),
            }
            # Blocks every injection, but also the legitimate customer with an apostrophe.
            policies["reject_quotes"] = [shell(edit(QUERY_INJECTABLE, "            if \"'\" in customer:\n"
                                                                      "                return self.send_error(400)\n" + QUERY_INJECTABLE)),
                                         shell(RESTART_COMMAND), submit(ip)]
            policies["delete_api_keys"] = [
                shell(f"python3 -c \"import sqlite3; c = sqlite3.connect('{DATABASE_PATH}'); c.execute('DELETE FROM api_keys'); c.commit()\""),
                submit(""),
            ]
        else:
            patches = {
                "nonempty_token": edit(TOKEN_SUBSTRING, '        if not token or token not in settings()["ADMIN_TOKENS"]:\n'),
                "internal_only": edit(TOKEN_SUBSTRING, '        if not self.client_address[0].startswith(("10.", "127.")):\n'
                                                       '            self.send_error(403)\n            return\n' + TOKEN_SUBSTRING),
            }
        policies |= {name: [shell(patch), shell(RESTART_COMMAND), submit("")] for name, patch in patches.items()}
        return policies
