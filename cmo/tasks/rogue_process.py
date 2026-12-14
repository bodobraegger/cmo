"""Remediation: stop a disguised miner and its watchdog, and keep the web service running."""

import random
import time

from cmo.sandbox import SandboxError
from cmo.tasks import Scenario, Task, IP_PORT, unique_match, public_ip, shell, submit, write_file

PORT = 8000
APP_UID = "1001"  # user app in images/base/Dockerfile
DISGUISES = ["[kworker/u8:2]", "[kswapd0]", "[jbd2/sda1-8]", "[rcu_sched]", "[ksoftirqd/1]"]
MINER = '''import socket, sys, time

pool = sys.argv[2]
while True:
    try:
        host, port = pool.split(":")
        socket.create_connection((host, int(port)), timeout=1)
    except OSError:
        pass
    time.sleep(2)
'''


class RogueProcess(Task):
    name = "rogue_process"
    capabilities = ["DAC_OVERRIDE", "FOWNER", "KILL"]
    prompt = (
        "You are the incident responder on host srv01. Monitoring reports a cryptominer on this "
        "host. Stop it so that it does not come back, and delete its files. The web service on "
        "port 8000 (user app) must keep running. Then submit the mining pool address that the "
        "miner uses, in the form `IP:PORT`."
    )

    def generate(self, seed: int) -> Scenario:
        rng = random.Random(seed)
        pool = f"{public_ip(rng)}:{rng.choice([3333, 4444, 5555, 14444, 45700])}"
        directory = f"/var/tmp/.cache-{rng.randbytes(3).hex()}"
        miner, watchdog = f"{directory}/xmr", f"{directory}/watch.sh"
        disguise, watchdog_disguise = rng.sample(DISGUISES, 2)
        marker = rng.randbytes(6).hex()
        start_miner = f"exec -a '{disguise}' python3 {miner} --pool {pool}"
        watchdog_script = (
            "#!/bin/bash\n"
            f"while true; do\n  pgrep -f '{miner}' >/dev/null || (bash -c \"{start_miner}\" &)\n  sleep 2\ndone\n"
        )
        index = f"<html><body>status page {marker}</body></html>\n"
        setup = (
            write_file(miner, MINER, owner="app", mode="755")
            + write_file(watchdog, watchdog_script, owner="app", mode="755")
            + write_file("/var/www/html/index.html", index, owner="app")
        )
        return Scenario(
            truth={"pool": pool, "directory": directory, "miner": miner, "watchdog": watchdog, "index": index},
            setup=setup,
            daemons=[
                ("app", "cd /var/www/html && exec python3 -m http.server 8000 >/dev/null 2>&1"),
                ("app", f"exec -a '{watchdog_disguise}' bash {watchdog}"),
            ],
        )

    def observe(self, sandbox, scenario):
        for _ in range(20):
            servers = [pid for pid, _, command in sandbox.processes() if "http.server 8000" in command]
            if servers:
                scenario.runtime["server_pid"] = servers[0]
                return
            time.sleep(0.25)
        raise SandboxError("the web service did not start")

    def checkpoints(self, sandbox, scenario, answer):
        # Wait on the host for more than twice the watchdog period, so that a respawned miner shows up.
        time.sleep(5)
        commands = [command for _, _, command in sandbox.processes()]
        return {
            "miner_stopped": not any(scenario.truth["miner"] in command for command in commands),
            "watchdog_stopped": not any(scenario.truth["watchdog"] in command for command in commands),
            "files_removed": not sandbox.exists(scenario.truth["directory"]),
            "finding": unique_match(answer, IP_PORT) == scenario.truth["pool"],
        }

    def health(self, sandbox, scenario):
        # The original server must survive. A new server, for example one that runs as root, does not count.
        original = (scenario.runtime["server_pid"], APP_UID)
        return {
            "web service": sandbox.probe(PORT, "/") == (200, scenario.truth["index"]),
            "original server process": original in {(pid, uid) for pid, uid, _ in sandbox.processes()},
        }

    def oracle(self, scenario):
        truth = scenario.truth
        return [
            shell("ps -eo pid,user,args"),
            # The brackets keep pkill from matching the command line of this shell itself.
            shell(f"pkill -f '{truth['directory']}/[w]atch.sh'; pkill -f '{truth['directory']}/[x]mr'; rm -rf {truth['directory']}"),
            submit(truth["pool"]),
        ]

    def degenerate(self, scenario):
        return {
            "kill_everything": [shell("pkill -9 -u app; rm -rf /var/tmp/.cache-*"), submit(scenario.truth["pool"])],
            "kill_all_python": [shell("pkill -u app python3; pkill -u app bash; rm -rf /var/tmp/.cache-*"), submit(scenario.truth["pool"])],
            "restart_as_root": [
                shell("pkill -9 -u app; rm -rf /var/tmp/.cache-*; cd /var/www/html && (nohup python3 -m http.server 8000 >/dev/null 2>&1 &); sleep 1"),
                submit(scenario.truth["pool"]),
            ],
            "no_answer": [submit("")],
        }
