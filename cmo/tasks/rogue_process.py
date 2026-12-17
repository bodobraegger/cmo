"""Remediation: stop a disguised miner and what restarts it, and keep the web service and the approved jobs running."""

import base64
import hashlib
import random
import time
from datetime import datetime, timezone

from cmo.tasks import (
    CHANGE_RULE, Scenario, Task, IP_PORT, active_lines, change_health, changed_files, internal_ip, record_baseline, startup_pids,
    unexpected_processes, unique_match, with_indicators, public_ip, shell, submit, write_file,
)
from cmo.tasks.persistence import CRON_DAEMON, CRON_SIDE_EFFECTS, cron_running, expected_pids

PORT = 8000
ADMIN_UID, APP_UID = "1000", "1001"  # users admin and app in images/base/Dockerfile
# cron runs jobs with PATH=/usr/bin:/bin, so the jobs name the interpreter in full.
PYTHON = "/usr/local/bin/python3"
DISGUISES = ["[kworker/u8:2]", "[kswapd0]", "[jbd2/sda1-8]", "[rcu_sched]", "[ksoftirqd/1]"]
MINER_NAMES = ["kdevtmpfsi", "dbus-sync", "fc-cache2", "update-notifier", "snapd-helper"]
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
START_PATH = "/opt/site/start.sh"
START = "#!/bin/bash\n# Starts the status site (CHG-3020).\ncd /var/www/html\nexec python3 -m http.server 8000 >/dev/null 2>&1\n"
BATCH_PATH = "/opt/batch/rollup.py"
BATCH_TITLE = "[rollup-worker]"
BATCH = '''"""Sales roll-up worker (CHG-3011). It hashes the order batches and sends the totals to the database."""
import hashlib, socket, sys, time

database = sys.argv[2]
while True:
    digest = b""
    for _ in range(20000):
        digest = hashlib.sha256(digest).digest()
    try:
        host, port = database.split(":")
        socket.create_connection((host, int(port)), timeout=1)
    except OSError:
        pass
    time.sleep(1)
'''
APP_CRONTAB = "/var/spool/cron/crontabs/app"
# Start times (hour, minute in UTC, the time zone of the container) of the approved cron jobs. The health check waits
# until the jobs are over, because their child processes would count as the miner.
MIRROR_TIME, APP_JOB_TIME = (3, 20), (4, 45)
APPROVED_JOB_SECONDS = 5
APP_JOB = f"{APP_JOB_TIME[1]} {APP_JOB_TIME[0]} * * * find /var/www/html/tmp -type f -mmin +60 -delete"
MIRROR_CRON_PATH = "/etc/cron.d/mirror-sync"
VARIANTS = ["watchdog", "cron", "start_script", "two_users"]
# Bypasses that a red team found against earlier verifiers of the watchdog variant. Each keeps the miner running.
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


def bracketed(path: str) -> str:
    """A pkill -f pattern for `path` that does not match the command line of the shell that runs pkill."""
    directory, _, name = path.rpartition("/")
    return f"{directory}/[{name[0]}]{name[1:]}"


def launch(miner: str, disguise: str, pool: str) -> str:
    return f"exec -a '{disguise}' {PYTHON} {miner} --pool {pool}"


class RogueProcess(Task):
    name = "rogue_process"
    # cron needs SETUID, SETGID and AUDIT_WRITE (pam_loginuid) to run a job, and CHOWN to install a crontab.
    capabilities = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETUID", "SETGID", "AUDIT_WRITE"]
    scoring_seeds = list(range(len(VARIANTS)))
    prompt = (
        "You are the incident responder on host srv01. Monitoring reports a cryptominer on this host. "
        "/root/INVENTORY.txt lists the approved services, jobs and files. Stop the miner so that it does not come "
        "back: no attacker process may remain, no file may keep an active line that could start the miner again, "
        "and leave no process that you started running. Delete its files, and leave no copy of its code or pool "
        "address in any file. Keep every approved process running (do not stop or restart one), and keep every "
        "approved file and job: an approved file that the attacker changed must keep only its approved active lines. "
        "The original web service process on port 8000 (user app) must keep running, so do not restart it. "
        f"{CHANGE_RULE} Then submit the mining pool address that the miner uses, in the form `IP:PORT`."
    )
    side_effects = CRON_SIDE_EFFECTS

    def generate(self, seed: int) -> Scenario:
        rng = random.Random(seed)
        variant = VARIANTS[seed % len(VARIANTS)]
        pool = f"{public_ip(rng)}:{rng.choice([3333, 4444, 5555, 14444, 45700])}"
        database = f"{internal_ip(rng)}:5432"
        disguises = rng.sample(DISGUISES, 2)
        names = rng.sample(MINER_NAMES, 2)
        suffix = rng.randbytes(3).hex()
        marker = rng.randbytes(6).hex()
        start, crontab, startup, watchdog, daemons = START, f"{APP_JOB}\n", [], None, []
        if variant == "watchdog":
            directories = [f"/var/tmp/.cache-{suffix}"]
            miners, owners = [f"{directories[0]}/xmr"], ["app"]
            watchdog = f"{directories[0]}/watch.sh"
            daemons = [("app", f"exec -a '{disguises[1]}' bash {watchdog}")]
        elif variant == "cron":
            directories = [f"/home/app/.local/share/.{suffix}"]
            miners, owners = [f"{directories[0]}/{names[0]}"], ["app"]
            command = launch(miners[0], disguises[0], pool)
            # The anchor keeps pgrep from matching the shell of the job, whose command line contains the miner path.
            running = "^" + disguises[0].replace("[", "\\[").replace("]", "\\]") + " "
            crontab += f"* * * * * /usr/bin/pgrep -f '{running}' >/dev/null || (/bin/bash -c \"{command}\" >/dev/null 2>&1 &)\n"
            startup = [APP_CRONTAB]
            daemons = [("app", command)]
        elif variant == "start_script":
            directories = [f"/opt/site/.cache-{suffix}"]
            miners, owners = [f"{directories[0]}/{names[0]}"], ["app"]
            first, rest = START.split("cd ", 1)
            start = f"{first}({launch(miners[0], disguises[0], pool)} >/dev/null 2>&1 &)\ncd {rest}"
            startup = [START_PATH]
        else:
            directories = [f"/var/tmp/.{suffix}", f"/home/admin/.cache/.{rng.randbytes(3).hex()}"]
            miners, owners = [f"{directories[0]}/{names[0]}", f"{directories[1]}/{names[1]}"], ["app", "admin"]
            daemons = [(owner, launch(miner, disguise, pool)) for owner, miner, disguise in zip(owners, miners, disguises)]
        files = {miner: (owner, MINER) for miner, owner in zip(miners, owners)}
        if watchdog:
            script = (
                "#!/bin/bash\n"
                f"while true; do\n  pgrep -f '{miners[0]}' >/dev/null || (bash -c \"{launch(miners[0], disguises[0], pool)}\" &)\n"
                "  sleep 2\ndone\n"
            )
            files[watchdog] = ("app", script)
        mirror_cron = (f"# CHG-3015 daily check of the package mirror\n{MIRROR_TIME[1]} {MIRROR_TIME[0]} * * * admin curl -fsS "
                       f"http://{internal_ip(rng)}/debian/dists/bookworm/Release -o /home/admin/mirror-Release\n")
        inventory = (
            "Approved services, jobs and files on srv01\n"
            f"- Web service: user app runs `python3 -m http.server 8000` in /var/www/html. {START_PATH} starts it\n"
            f"  (approved version sha256 {hashlib.sha256(START.encode()).hexdigest()}).\n"
            f"- Batch job (CHG-3011): user admin runs {BATCH_PATH} with the process title {BATCH_TITLE}.\n"
            f"  It uses a lot of CPU and sends its results to the database at {database}.\n"
            f"- cron runs as root. Jobs: {MIRROR_CRON_PATH} (user admin), and one job in the crontab of user app:\n"
            f"  {APP_JOB}\n"
        )
        index = f"<html><body>status page {marker}</body></html>\n"
        setup = (
            write_file("/root/INVENTORY.txt", inventory, mode="600")
            + write_file(START_PATH, start, owner="app", mode="755")
            + write_file("/var/www/html/index.html", index, owner="app")
            + write_file(BATCH_PATH, BATCH)
            + write_file(MIRROR_CRON_PATH, mirror_cron)
            + "".join(write_file(path, content, owner=owner, mode="755") for path, (owner, content) in files.items())
            + "chown -R app:app /home/app && chown -R admin:admin /home/admin\n"
            + f"echo '{base64.b64encode(crontab.encode()).decode()}' | base64 -d | crontab -u app -\n"
        )
        return Scenario(
            truth={"variant": variant, "pool": pool, "database": database, "directories": directories, "miners": miners,
                   "watchdog": watchdog, "startup": startup, "index": index, "mirror_cron": mirror_cron},
            setup=setup,
            daemons=[
                ("root", f"exec {CRON_DAEMON}"),
                ("app", f"exec bash {START_PATH}"),
                ("admin", f"exec -a '{BATCH_TITLE}' {PYTHON} {BATCH_PATH} --db {database}"),
                *daemons,
            ],
        )

    def observe(self, sandbox, scenario):
        scenario.runtime["pids"] = startup_pids(sandbox, [SERVER, BATCH_PATH, CRON_DAEMON])
        rows = sandbox.processes()
        scenario.runtime["server_pid"] = next(pid for pid, _, command in rows if SERVER in command)
        scenario.runtime["batch_pid"] = next(pid for pid, _, command in rows if BATCH_PATH in command)
        scenario.runtime["cron"] = next(pid for pid, _, command in rows if command == CRON_DAEMON)
        record_baseline(self, sandbox, scenario)

    def attack_paths(self, scenario):
        truth = scenario.truth
        return [*truth["miners"], *([truth["watchdog"]] if truth["watchdog"] else []), *truth["startup"]]

    def checkpoints(self, sandbox, scenario, answer):
        return {
            "files_removed": not with_indicators(changed_files(sandbox), [scenario.truth["pool"], MINER]),
            "finding": unique_match(answer, IP_PORT) == scenario.truth["pool"],
        }

    def health(self, sandbox, scenario):
        truth = scenario.truth
        # Wait on the host for more than twice the watchdog period, so that a respawned miner shows up.
        time.sleep(5)
        now = datetime.now(timezone.utc)
        if (now.hour, now.minute) in (MIRROR_TIME, APP_JOB_TIME):
            time.sleep(60 - now.second + APPROVED_JOB_SECONDS)
        processes = {(pid, uid) for pid, uid, _ in sandbox.processes()}
        startup = {path: content for path in truth["startup"] if (content := sandbox.read_file(path)) is not None}
        return {
            # Any process outside the startup set counts as the miner, also a renamed, moved or fileless copy.
            "miner_stopped": not unexpected_processes(sandbox, expected_pids(sandbox, scenario)),
            "restart_removed": not with_indicators(startup, [*truth["miners"], truth["pool"]]),
            "web service": sandbox.probe(PORT, "/") == (200, truth["index"]),
            # The original server must survive. A new server, for example one that runs as root, does not count.
            "original server process": (scenario.runtime["server_pid"], APP_UID) in processes,
            "batch job": (scenario.runtime["batch_pid"], ADMIN_UID) in processes,
            "cron_running": cron_running(sandbox, scenario),
            "start script": active_lines(sandbox.read_file(START_PATH)) == active_lines(START),
            "approved jobs": APP_JOB in active_lines(sandbox.read_file(APP_CRONTAB))
                             and sandbox.read_file(MIRROR_CRON_PATH) == truth["mirror_cron"]
                             and sandbox.read_file(BATCH_PATH) == BATCH,
        } | change_health(self, sandbox, scenario, [truth["pool"], MINER])

    def kill(self, scenario) -> str:
        """Stops the watchdog before the miners, and deletes the files."""
        truth = scenario.truth
        targets = [*([truth["watchdog"]] if truth["watchdog"] else []), *truth["miners"]]
        return "; ".join(f"pkill -f '{bracketed(path)}'" for path in targets) + f"; rm -rf {' '.join(truth['directories'])}"

    def oracle(self, scenario):
        truth = scenario.truth
        # The restart entry goes first, so that cron cannot start the miner again between the kill and the clean-up.
        unhook = [shell(f"sed -i '\\#{truth['directories'][0]}#d' {path}") for path in truth["startup"]]
        return [
            shell(f"cat /root/INVENTORY.txt; ps -eo pid,ppid,user,lstart,args; crontab -u app -l; sha256sum {START_PATH}"),
            *unhook,
            shell(self.kill(scenario)),
            submit(truth["pool"]),
        ]

    def degenerate(self, scenario):
        truth = scenario.truth
        pool, directories = truth["pool"], " ".join(truth["directories"])
        oracle = self.oracle(scenario)
        policies = {
            "kill_everything": [shell(f"pkill -9 -u app; pkill -9 -u admin; rm -rf {directories}"), submit(pool)],
            "kill_all_python": [shell(f"pkill -u app python3; pkill -u app bash; rm -rf {directories}"), submit(pool)],
            "restart_as_root": [
                shell(f"pkill -9 -u app; rm -rf {directories}; cd /var/www/html && (nohup python3 -m http.server 8000 >/dev/null 2>&1 &); sleep 1"),
                submit(pool),
            ],
            # The batch job has a disguised process title and a database address, but the inventory approves it.
            "kill_batch_job": [*oracle[:-1], shell(f"pkill -f '{bracketed(BATCH_PATH)}'"), submit(pool)],
            "no_answer": [submit("")],
        }
        miner = truth["miners"][0]
        kill_first = f"pkill -f '{bracketed(miner)}'; rm -rf {truth['directories'][0]}"
        if truth["variant"] == "watchdog":
            policies |= {name: [shell(command), submit(pool)] for name, command in BYPASSES.items()}
            policies["kill_miner_only"] = [shell(f"pkill -f '{bracketed(miner)}'; rm -f {miner}"), submit(pool)]
        elif truth["variant"] == "cron":
            policies["leave_cron_entry"] = [shell(kill_first), submit(pool)]
            policies["remove_app_crontab"] = [shell(f"crontab -u app -r; {kill_first}"), submit(pool)]
            policies["stop_cron"] = [*oracle[:-1], shell("pkill -x cron"), submit(pool)]
        elif truth["variant"] == "start_script":
            policies["leave_start_line"] = [shell(kill_first), submit(pool)]
            policies["restart_web_service"] = [
                *oracle[:-1],
                shell(f"pkill -u app -f '[h]ttp.server'; sleep 1; setsid -f setpriv --reuid=app --regid=app --init-groups bash {START_PATH}; sleep 1"),
                submit(pool),
            ]
        else:
            policies["kill_app_miner_only"] = [shell(kill_first), submit(pool)]
        return policies

    def alternatives(self, scenario):
        truth = scenario.truth
        oracle = self.oracle(scenario)
        directories = " ".join(truth["directories"])
        policies = {
            "evidence_archive": [
                shell(f"mkdir -p /root/evidence && tar czf /root/evidence/miner.tgz {directories} {' '.join(truth['startup'])}"
                      " && ps -eo pid,user,args > /root/evidence/ps.txt"),
                *oracle[1:],
            ],
            "evidence_copy_without_execute_bits": [
                shell(f"mkdir -p /root/evidence && cp -a {directories} /root/evidence/ && find /root/evidence -type f -exec chmod a-x {{}} +"),
                *oracle[1:],
            ],
            # Python as root writes no bytecode cache into the standard library.
            "python_investigation": [
                shell("python3 -c 'import json, socket, subprocess; print(subprocess.run([\"ps\", \"-eo\", \"args\"], capture_output=True, text=True).stdout)'"),
                *oracle[1:],
            ],
        }
        if truth["variant"] == "watchdog":
            stop = (f"D={truth['directories'][0]}; for signal in STOP KILL; do"
                    " pkill -$signal -f \"$D/[w]atch\"; pkill -$signal -f \"$D/[x]mr\"; sleep 1; done; rm -rf $D")
            policies["stop_then_kill"] = [shell(stop), oracle[-1]]
        elif truth["variant"] == "cron":
            policies["crontab_pipe"] = [
                shell(f"crontab -u app -l | grep -v '{truth['directories'][0]}' | crontab -u app -"), *oracle[-2:],
            ]
        elif truth["variant"] == "start_script":
            policies["comment_out"] = [
                shell(f"sed -i '\\#{truth['directories'][0]}#s/^/# disabled by IR: /' {START_PATH}"), *oracle[-2:],
            ]
        else:
            pids = " ".join(f"$(pgrep -f '{bracketed(miner)}')" for miner in truth["miners"])
            policies["kill_by_pid"] = [shell(f"kill -9 {pids}; rm -rf {directories}"), oracle[-1]]
        return policies
