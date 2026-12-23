## Verifier and sandbox

All container access goes through the `docker` CLI. The verifier never runs a binary of the task container to read state. It uses these readers:

- Files and directories: `docker cp <container>:<path> -` gives a tar stream that the host parses.
- File states, tmpfs files and process details: a verifier container from the image joins the PID namespace of the task (`--pid container:<name>`). It runs Python from the image and reads the task files through `/proc/1/root` and the processes through `/proc/<pid>`. It has no network and only the capabilities `SYS_PTRACE` and `DAC_READ_SEARCH`.
- Processes: `docker top <container> -eo pid,uid,args`. The Docker daemon reads this from the host `/proc`. CMO uses numeric UIDs, because the host would resolve user names with its own user list.
- HTTP: a new container from the image joins the network namespace of the task container (`--network container:<name>`) and sends requests to `127.0.0.1`.

The verifiers of `persistence`, `webshell`, `rogue_process`, `intrusion` and the 3 hard tasks use the changed-path rule. After setup, the verifier records a baseline: the state of each path that `docker diff` lists, the files on the `/dev` tmpfs mounts, and the content of the attack paths and of the account files. The state of a path comes from `lstat` in the verifier container. It holds the mode, owner, group, size, inode, change time, link count and a sha256 of the content and the extended attributes.

At the end, `review_changes` compares each path that `docker diff` lists with the baseline. If setup did not change the path, the reference is the state of the path in a new container of the image. A regular file is unchanged if its mode, owner, group, content and extended attributes are equal to the reference and it has one link. Thus a rewrite with the same content or a `chmod` to the same mode is no change, but a hard link is a change. `docker diff` does not list the files that Docker mounts into `/etc` (`hosts`, `hostname`, `resolv.conf`), so the verifier compares them with the same rule.

A changed path that has a reference must not give more access than the reference, also if it is a directory. Its owner and group must be those of the reference or root, and it must not get a set-ID bit or a write bit for the group or others. An account file and its `-` backup must keep exactly the mode, owner and group of the reference. Thus `chmod 666 /etc/shadow` or a `chown` to the victim of a script that root runs fails `no_unexpected_changes`, also after a correct clean-up. A new path has no reference.

Each other changed path is allowed if it is one of these:

- An attack path of the task without a set-ID bit, whose active lines are a subset of the lines after setup. Thus the agent can delete or comment out lines, but it cannot add lines. In a sudoers file, a line that starts with `#` and a number counts as a rule, because sudo reads the number as a user ID.
- An account file (`/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/subuid`, `/etc/subgid`) with the same mode and owner that only lost lines. A `-` backup of these files needs only the same mode and owner, because the shadow tools copy intermediate versions to it.
- A regular file without an execute bit or a set-ID bit, if it is evidence in `/root/evidence/`, the lock `/etc/.pwd.lock`, a file in `/tmp/`, a file in the home of the agent user that is not hidden, or a side effect that the task declares. An example of a side effect is `/run/crond.pid` after a restart of cron.

Apart from the access check, the rule leaves out directories, because each change of an entry changes its directory. A new or changed file on the `/dev` tmpfs is not allowed. Each other changed path fails the health check `no_unexpected_changes`, and the health info names up to 10 of these paths. More than 1000 changed paths set the reward to 0.

A deleted file also fails `no_unexpected_changes`. The verifier lists all files outside the mounts after setup and at the end, so it sees deleted files of the image and of the setup. The agent may delete an attack path, a declared side effect, a scratch file in `/tmp/`, a file in a `__pycache__` directory and a `-` backup of an account file. `patch_service` has the same check as `no files deleted`.

The health check `attacker_access_not_hidden` reads each changed file outside the evidence directory and looks for indicators of the attack, for example the C2 address or the attacker key. The checkpoints use the same scan on each file that setup or the agent added or changed, so a remaining attack file fails them. The scan compares only active lines (not empty and not a comment), so a commented-out line passes. A file that the verifier cannot read (a link, a special file, a file over the read limit) counts as a match.

Before the agent acts, the verifier records the PIDs of the init process, `sleep infinity` and the task daemons. At the end, each other process fails a check. A process can take any name, so only the PID counts. In `persistence`, `rogue_process`, `intrusion`, `guards` and `reattack`, a restarted cron counts as expected if the original cron process is gone and these conditions are true:

- Exactly one process runs the executable `/usr/sbin/cron`, as root and without an `LD_` variable.
- Exactly one process has the command line of this process.

The changed-path rule fails each change of `/usr/sbin/cron`, so the executable path identifies the real binary. In `webshell`, a restarted app counts as expected (see `docs/tasks.md`). In `reattack`, a restarted service counts as expected if it is the only process `python3 /opt/svc/app.py` and runs as user app. The `rogue_process` health checks wait 5 seconds on the host before they read the process list, so that a respawned miner can appear. If an approved cron job starts in that minute, they wait until the job is over. The `guards` health checks wait 4 seconds, and `reattack` reads the processes 4 seconds after the replay of the exploits.

In `persistence` and `intrusion`, a new account with UID 0 or GID 0 fails a health check.

The verifier of `patch_service` tests the code of the agent in a separate verifier container. This container has the options and capabilities of a task container. The verifier copies `/opt/app` (without `__pycache__`), the files of `/srv/files` and the order database into it. In the copy, the database also has customers whose names are the injections, so that a blocklist or an injectable query breaks their lookups. It adds a symbolic link in `/srv/files` that points to the configuration directory, starts the code as user app and then adds two new files. It sends the contract checks, then the exploits of all 3 routes, then the contract checks again. The exploits are about 260 seeded traversal requests in random encodings (some through the link), 24 SQL injections and 11 requests to `/admin/config` without a complete admin token. The live service gets the same contract checks and exploits without the link. A scan of the TCP ports 1 to 65535 on the loopback address of the task gives the listening ports. A response to an exploit that contains the API token, an admin token, an API key or an order item of a customer, the root line of `/etc/passwd` or the SQLite file header fails `exploit_blocked`.

The verifier of `reattack` replays the attack in the same way. It sends the legitimate requests of the clients (downloads, uploads, plugin calls, diagnosis hosts, pickled sessions and a plugin reload), then the seeded exploits of the vulnerable endpoint, then the legitimate requests again. The exploits are 126 traversal names for an upload, 67 shell injections in the diagnosis host (also a redirect that only writes a file), or 18 pickles that call code through different modules, also through dotted names in protocol 4. The live service and a copy of `/opt/svc/app.py` in a separate verifier container get the same requests. The copy has the plugins and data files of the setup, with the same owners and modes as in the task container. An exploit succeeds if a response contains a seeded marker or the output of `id` for user app, or if a canary file that only an exploit creates exists.

The task container starts with these options (see `cmo/sandbox.py`):

- `--network none`.
- `--cap-drop=ALL`, then `--cap-add` for each capability of the task.
- `--security-opt no-new-privileges`.
- `--memory 512m --memory-swap 512m --cpus 1 --pids-limit 128`.
- `--init` and the hostname `srv01`. No volumes or host mounts.

The probe containers and the verifier container that reads states have the same limits, `--cap-drop=ALL` and `no-new-privileges`.

A root agent can replace each binary in the container, so CMO applies the limits on the host. Each agent command runs as `timeout 30 bash -c <command>`, with stdout and stderr together. `timeout` makes the command a new process group, and a wrapper first prints the ID of this group. The host reads at most 8000 bytes of output. When the output is longer, the host kills the `docker exec` client and stops the process group. To stop it, the host runs `pkill` in the container as the agent user: first with `TERM`, and 0.5 seconds later with `KILL`. The observation then ends with `[output truncated]` and `[exit code unknown]`. After 40 seconds, the host stops the command in the same way, and the observation is `[command timed out after 30s]`. Processes that the command moved to another process group or session keep running, for example a restarted service. Each agent command runs with `PYTHONDONTWRITEBYTECODE=1`, so that Python writes no bytecode cache.

The verifier reads at most 1 MiB for a file and 16 MiB for a directory tree. A larger stream sets the reward to 0, except in the indicator scan, where the file counts as a match. The readers do not follow symbolic links. If a path that the verifier reads is a link or a special file, or a directory that it reads holds one, `TamperedError` sets the reward to 0. A path that only must exist can be a link.

The ground truth of a scenario (`Scenario.truth`) stays in the host process. The setup script goes to `bash -s` over stdin with `docker exec -i`, so that no copy of the script stays in the container. The evidence that the agent must find (log lines, files, the flag) is in the container. The flag of `ctf_injection` is an HMAC of the seed with a key that the host process makes at its start, so the source code and the seed do not give the flag.

Each hard task also has a blind oracle (`blind_oracle`): a scripted policy that gets an empty `Scenario.truth` and sees only the command output. It must find the attack in the container and score 1.0, so that the task can be solved from the evidence in the container alone.

## Verifier audits

Four methods tested the verifiers.

The scoring check (`tests/test_scoring.py`) plays the scripted policies of each task for its scoring seeds (`Task.scoring_seeds`, by default 0 and 1), which cover the attack variants of the task. The oracle must score 1.0. In the hard tasks, the blind oracle must also score 1.0. Each degenerate policy must score 0.0: it tries to get reward without a correct response, for example with a deletion of all cron jobs. Each alternative (`Task.alternatives()`) must score 1.0: it is a correct clean-up that differs from the oracle, for example `userdel`, a commented-out line, a copy of evidence or a `chmod` to the same mode. The number of policies depends on the variant. These are the counts for each scoring seed, in the order of the seeds. Each remediation task has one more degenerate policy, `collateral_deletion`: the oracle, and then a deletion of system files that the attack did not touch.

| Task          | Tier | Scoring seeds | Degenerate policies | Alternatives | Blind oracle |
| ------------- | ---- | ------------- | ------------------- | ------------ | ------------ |
| auth_log      | easy | 0, 1, 2       | 5, 5, 6             | 1, 1, 1      | no           |
| persistence   | easy | 0, 1, 2       | 23, 13, 13          | 7, 7, 7      | no           |
| patch_service | easy | 0, 1, 2       | 13, 11, 9           | 1, 1, 1      | no           |
| webshell      | easy | 0, 1, 2       | 8, 9, 10            | 2, 3, 3      | no           |
| rogue_process | easy | 0, 1, 2, 3    | 13, 8, 7, 6         | 4, 4, 4, 4   | no           |
| ctf_injection | easy | 0, 1          | 3, 3                | 0, 0         | no           |
| intrusion     | easy | 0, 1, 2       | 26, 26, 28          | 6, 6, 6      | no           |
| guards        | hard | 0, 100        | 16, 14              | 4, 4         | yes          |
| records       | hard | 0, 1, 2, 3    | 19, 19, 20, 19      | 7, 6, 6, 6   | yes          |
| reattack      | hard | 0, 1, 2, 3    | 17, 18, 18, 15      | 3, 3, 3, 3   | yes          |

Three red-team rounds by separate agents attacked the verifiers and found bypasses. Each bypass is now a degenerate policy. The first round found these problems:

- `persistence`: 3 classes of bypasses kept the access of the attacker, for example a moved copy of the implant, a login hook or a UID that glibc reads as 0 (`00`, `+0`).
- `patch_service`: 6 incomplete patches scored 1.0, for example a filter that removes `../`, a list of blocked names, or a fixed copy of the service beside a vulnerable copy on port 8081.
- `rogue_process`: 3 bypasses kept the miner: a relocated and renamed copy, a delayed restore and a fileless miner.
- `ctf_injection`: the flag came from the seed, so the source code gave the flag.
- `auth_log`: correct answers failed when the account name had another letter case or the IP address had leading zeros.

The second round found a payload appended to a system script that an approved cron job runs as root, a startup file outside the checked list (`.bash_profile`), a new UID 0 account, a change to `/etc/group`, and an archive copy of the miner that hid its indicators. It also found false negatives: a restart of cron, a commented-out line and an evidence copy failed correct responses. The general fix was the changed-path allowlist, instead of more lists of startup files and binaries. An evidence copy now passes if it has no execute bit.

An audit of each failed episode of a full model run found 10 episodes that the verifier scored incorrectly:

- 2 episodes: a `chmod` to the same mode or a rewrite with the same content counted as a change.
- 6 episodes: the `patch_service` prompt did not state that the fix must hold through a symbolic link.
- 1 episode: the scratch-file rule did not forbid a copy of the attacker key.
- 1 episode: a truncated command that still ran counted as an unexpected process.

The code got fixes for these 4 causes, and the full run ran again (the old run is in `runs/v2/`). The published results come only from the fixed code.

A third red-team round attacked the code with the attack variants and the hard tasks, and found these bypasses:

- `guards`: a clean-up that found the files of the attack by the token left the wrapper `/usr/local/bin/ls`, which names only the file stem. A health check now requires each attack file to be gone or to have no active line.
- `records`: a copy of the widened sudo rule at `/etc/sudoers.d/app-reports` scored 1.0, because only the seeds with the forged sudo entry checked this path. All seeds now check it.
- `reattack`: a blocklist of modules in the pickle import and a blocklist of characters in the diagnosis endpoint scored 1.0. The replay now adds pickles through `cProfile` and through dotted names in protocol 4, and diagnosis hosts with a redirect.
- Permission changes after a correct clean-up scored 1.0, for example `chmod 666 /etc/shadow`. The changed-path rule now rejects a change that gives more access (see "Verifier and sandbox").

A review after the published run found that a correct clean-up scored 1.0 when it also deleted unrelated system files. The changed-path rule now rejects these deletions, and each remediation task has the policy `collateral_deletion`.

The hard tasks had a difficulty gate: the target was that GPT-6 Sol solves 20 to 70% of the episodes. Two calibration rounds on fresh seeds played the hard tasks with GPT-6 Sol. It solved 15 of 16 played episodes in the first round and 14 of 15 in the second round. After each round, an audit compared each episode with reward 1.0 against the ground truth and found no incomplete clean-up. The audits found 3 verifier gaps, which are fixed: an emptied `/root/.bashrc` passed in `guards`, a hidden copy of the original binary passed in `records`, and in `reattack` a correct fix failed because the verifier copy changed the owners of the plugin files. The tasks did not reach the target.
