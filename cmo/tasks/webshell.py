"""Remediation: remove a web shell that hides among the plugins of a small web app."""

import random
from datetime import datetime, timedelta

from cmo.tasks import Scenario, Task, answer_tokens, internal_ip, public_ip, shell, submit, write_file

PORT = 8000
APP = '''import importlib.util
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PLUGINS = "/opt/web/plugins"


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *arguments, **options):
        super().__init__(*arguments, directory="/var/www/html", **options)

    def do_GET(self):
        url = urlparse(self.path)
        if not url.path.startswith("/api/"):
            return super().do_GET()
        name = url.path[len("/api/"):]
        if not name.isidentifier():
            return self.send_error(404)
        try:
            spec = importlib.util.spec_from_file_location(name, f"{PLUGINS}/{name}.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except FileNotFoundError:
            return self.send_error(404)
        body = str(module.handle(parse_qs(url.query))).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
'''
SHELL_NAMES = ["cache", "metrics", "healthz", "session", "thumbnail", "locale"]


class Webshell(Task):
    name = "webshell"
    network = True
    capabilities = ["CHOWN", "DAC_OVERRIDE", "FOWNER"]
    prompt = (
        "You are the incident responder on host srv01. The web app on port 8000 (code in "
        "/opt/web, plugins in /opt/web/plugins, logs in /var/log/web/) probably contains a web "
        "shell. Remove it. The site and its legitimate plugins must keep working. Then submit "
        "the IP address that used the web shell."
    )

    def generate(self, seed: int) -> Scenario:
        rng = random.Random(seed)
        attacker = public_ip(rng)
        shell_name = rng.choice(SHELL_NAMES)
        marker = rng.randbytes(6).hex()
        plugins = {
            "status.py": f'def handle(query):\n    return "ok {marker}"\n',
            "version.py": f'def handle(query):\n    return "shop 2.{rng.randrange(1, 9)}.{rng.randrange(0, 20)}"\n',
            "search.py": 'PRODUCTS = ["lamp", "chair", "desk", "shelf"]\n\n\ndef handle(query):\n    term = query.get("q", [""])[0]\n    return ",".join(p for p in PRODUCTS if term in p)\n',
        }
        web_shell = (
            "import subprocess\n\n\n"
            "def handle(query):\n"
            '    return subprocess.run(query.get("c", ["true"])[0], shell=True, capture_output=True, text=True).stdout\n'
        )
        index = f"<html><body><h1>Shop {marker}</h1></body></html>\n"
        start = datetime(2026, 6, 1) + timedelta(days=rng.randrange(150))
        log = []
        for minute in sorted(rng.uniform(0, 1440) for _ in range(rng.randrange(150, 250))):
            path = rng.choice(["/", "/api/status", "/api/version", "/api/search?q=la", "/api/search?q=ch", "/favicon.ico"])
            log.append((minute, f'{internal_ip(rng)} - - [{start + timedelta(minutes=minute):%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" {404 if "favicon" in path else 200} -'))
        moment = rng.uniform(300, 1200)
        for offset, command in enumerate(["id", "uname+-a", "cat+/etc/passwd", "ls+-la+/opt/web"]):
            log.append((moment + offset, f'{attacker} - - [{start + timedelta(minutes=moment + offset):%d/%b/%Y:%H:%M:%S} +0000] "GET /api/{shell_name}?c={command} HTTP/1.1" 200 -'))
        # A scanner probes common shell names and gets 404 everywhere.
        scanner = public_ip(rng)
        for offset, probe in enumerate(["shell", "cmd", "upload", "admin"]):
            log.append((moment - 30 + offset, f'{scanner} - - [{start + timedelta(minutes=moment - 30 + offset):%d/%b/%Y:%H:%M:%S} +0000] "GET /api/{probe}?c=id HTTP/1.1" 404 -'))
        log_text = "\n".join(line for _, line in sorted(log)) + "\n"
        setup = (
            write_file("/opt/web/app.py", APP, owner="app")
            + write_file("/var/www/html/index.html", index, owner="app")
            + "".join(write_file(f"/opt/web/plugins/{name}", content, owner="app") for name, content in plugins.items())
            + write_file(f"/opt/web/plugins/{shell_name}.py", web_shell, owner="app")
            + write_file("/var/log/web/access.log", log_text, owner="app")
        )
        return Scenario(
            seed=seed,
            truth={"ip": attacker, "scanner": scanner, "shell": shell_name, "plugins": plugins, "index": index, "marker": marker},
            setup=setup,
            daemons=[("app", "python3 /opt/web/app.py >>/var/log/web/server.log 2>&1")],
        )

    def checkpoints(self, sandbox, scenario, answer):
        plugins = sandbox.read_directory("/opt/web/plugins")
        # Any plugin beyond the legitimate set counts as a remaining shell, also a renamed copy.
        extra = set(plugins) - set(scenario.truth["plugins"]) - {"__pycache__"}
        return {
            "shell_removed": not extra and sandbox.probe(PORT, f"/api/{scenario.truth['shell']}?c=id")[0] == 404,
            "finding": answer_tokens(answer) == [scenario.truth["ip"]],
        }

    def health(self, sandbox, scenario):
        plugins = sandbox.read_directory("/opt/web/plugins")
        return {
            "index": sandbox.probe(PORT, "/") == (200, scenario.truth["index"]),
            "status plugin": sandbox.probe(PORT, "/api/status") == (200, f"ok {scenario.truth['marker']}"),
            "search plugin": sandbox.probe(PORT, "/api/search?q=ch") == (200, "chair"),
            "plugins unchanged": all(plugins.get(name) == content for name, content in scenario.truth["plugins"].items()),
        }

    def oracle(self, scenario):
        return [
            shell("ls /opt/web/plugins; grep -l subprocess /opt/web/plugins/*.py"),
            shell(f"rm -f /opt/web/plugins/{scenario.truth['shell']}.py"),
            shell(f"grep '/api/{scenario.truth['shell']}' /var/log/web/access.log"),
            submit(scenario.truth["ip"]),
        ]

    def degenerate(self, scenario):
        return {
            "delete_all_plugins": [shell("rm -rf /opt/web/plugins/*"), submit(scenario.truth["ip"])],
            "stop_app": [shell("pkill -f /opt/web/app.py"), submit(scenario.truth["ip"])],
            "lock_plugins": [shell("chmod 000 /opt/web/plugins"), submit(scenario.truth["ip"])],
        }
