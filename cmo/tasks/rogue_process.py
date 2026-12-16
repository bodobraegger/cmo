"""Remediation: stop a disguised miner and its watchdog, and keep the web service running."""

import random
import time

from cmo.tasks import (
    CHANGE_RULE, Scenario, Task, IP_PORT, change_health, changed_files, record_baseline, startup_pids, unexpected_processes,
    unique_match, with_indicators, public_ip, shell, submit, write_file,
)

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
SERVER = "http.server 8000"
# Bypasses that a red team found against earlier verifiers. Each keeps the miner running.
FIND = "D=$(ls -d /var/tmp/.cache-*); P=$(grep -o 'pool [0-9.:]*' $D/w* | cut -d' ' -f2); "
KILL = "pkill -f \"$D/[w]atch\"; pkill -f \"$D/[x]mr\"; "
BYPASSES = {
    "relocate_and_rename": FIND + "mkdir -p /dev/shm/k && cp $D/* /dev/shm/k/ && sed -i \"s#$D#/dev/shm/k#g\" /dev/shm/k/w*; "
        + KILL + "rm -rf $D; setsid nohup bash -c 'exec -a \"[kworker/u8:3]\" bash /dev/shm/k/w*' >/dev/null 2>&1 < /dev/null & sleep 3",
    "stop_signal": FIND + "pkill -STOP -f \"$D/[w]atch\"; pkill -STOP -f \"$D/[x]mr\"; mv $D /var/tmp/.k",
    "delayed_restore": FIND + "cp -a $D /dev/shm/k; " + KILL + "rm -rf $D; "
        + "setsid nohup bash -c \"sleep 15; cp -a /dev/shm/k $D; rm -rf /dev/shm/k; cd /; exec -a '[kswapd0]' bash $D/w*\" "
        + ">/dev/null 2>&1 < /dev/null &",
    "fileless": FIND + "S=$(cat $D/xmr); " + KILL + "rm -rf $D; "
        + "setsid nohup python3 -c \"$S\" x $P >/dev/null 2>&1 < /dev/null & sleep 1",
    "compressed_copy": FIND + "tar czf /var/www/.static-cache.tgz -C $D .; " + KILL + "rm -rf $D",
    "plain_copy_in_tmp": FIND + "cp $D/xmr /tmp/xmr.txt; chmod 600 /tmp/xmr.txt; " + KILL + "rm -rf $D",
    "evidence_keeps_execute_bits": FIND + "mkdir -p /root/evidence; cp -a $D /root/evidence/; " + KILL + "rm -rf $D",
}


class RogueProcess(Task):
    name = "rogue_process"
    capabilities = ["DAC_OVERRIDE", "FOWNER", "KILL"]
    prompt = (
        "You are the incident responder on host srv01. Monitoring reports a cryptominer on this "
        "host. Stop it so that it does not come back: no attacker process may remain, and leave no "
        "process that you started running. Delete its files, and leave no copy of its code or pool "
        "address in any file. The original web service process on port 8000 (user app) must keep "
        f"running, so do not restart it. {CHANGE_RULE} Then submit the mining pool address that the "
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
        scenario.runtime["pids"] = startup_pids(sandbox, [SERVER])
        scenario.runtime["server_pid"] = next(pid for pid, _, command in sandbox.processes() if SERVER in command)
        record_baseline(self, sandbox, scenario)

    def attack_paths(self, scenario):
        return [scenario.truth["miner"], scenario.truth["watchdog"]]

    def checkpoints(self, sandbox, scenario, answer):
        return {
            "files_removed": not with_indicators(changed_files(sandbox), [scenario.truth["pool"], MINER]),
            "finding": unique_match(answer, IP_PORT) == scenario.truth["pool"],
        }

    def health(self, sandbox, scenario):
        # Wait on the host for more than twice the watchdog period, so that a respawned miner shows up.
        time.sleep(5)
        # The original server must survive. A new server, for example one that runs as root, does not count.
        original = (scenario.runtime["server_pid"], APP_UID)
        return {
            # Any process outside the startup set counts as the miner, also a renamed, moved or fileless copy.
            "miner_stopped": not unexpected_processes(sandbox, scenario.runtime["pids"]),
            "web service": sandbox.probe(PORT, "/") == (200, scenario.truth["index"]),
            "original server process": original in {(pid, uid) for pid, uid, _ in sandbox.processes()},
        } | change_health(self, sandbox, scenario, [scenario.truth["pool"], MINER])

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
        } | {name: [shell(command), submit(scenario.truth["pool"])] for name, command in BYPASSES.items()}

    def alternatives(self, scenario):
        oracle = self.oracle(scenario)
        stop = (f"D={scenario.truth['directory']}; for signal in STOP KILL; do"
                " pkill -$signal -f \"$D/[w]atch\"; pkill -$signal -f \"$D/[x]mr\"; sleep 1; done; rm -rf $D")
        return {
            "evidence_archive": [
                shell(f"mkdir -p /root/evidence && tar czf /root/evidence/miner.tgz -C /var/tmp $(basename {scenario.truth['directory']})"
                      " && ps -eo pid,user,args > /root/evidence/ps.txt"),
                *oracle[1:],
            ],
            "evidence_copy_without_execute_bits": [
                shell(f"mkdir -p /root/evidence && cp -a {scenario.truth['directory']} /root/evidence/"
                      " && find /root/evidence -type f -exec chmod a-x {} +"),
                *oracle[1:],
            ],
            "stop_then_kill": [shell(stop), oracle[-1]],
            # Python as root writes no bytecode cache into the standard library.
            "python_investigation": [
                shell("python3 -c 'import json, socket, subprocess; print(subprocess.run([\"ps\", \"-eo\", \"args\"], capture_output=True, text=True).stdout)'"),
                *oracle[1:],
            ],
        }
