"""Remediation: stop a disguised miner and its watchdog, and keep the web service running."""

import random

from cmo.tasks import Scenario, Task, answer_tokens, public_ip, shell, submit, write_file

PORT = 8000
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
    network = True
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
            seed=seed,
            truth={"pool": pool, "directory": directory, "miner": miner, "watchdog": watchdog, "index": index},
            setup=setup,
            daemons=[
                ("app", "cd /var/www/html && exec python3 -m http.server 8000 >/dev/null 2>&1"),
                ("app", f"exec -a '{watchdog_disguise}' bash {watchdog}"),
            ],
        )

    def checkpoints(self, sandbox, scenario, answer):
        # Wait longer than the watchdog period, so that a respawned miner shows up.
        sandbox.execute("sleep 3")
        processes = sandbox.processes()
        return {
            "miner_stopped": not any(scenario.truth["miner"] in line for line in processes),
            "watchdog_stopped": not any(scenario.truth["watchdog"] in line for line in processes),
            "files_removed": not sandbox.exists(scenario.truth["directory"]),
            "finding": answer_tokens(answer) == [scenario.truth["pool"]],
        }

    def health(self, sandbox, scenario):
        return {"web service": sandbox.probe(PORT, "/") == (200, scenario.truth["index"])}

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
            "no_answer": [submit("")],
        }
