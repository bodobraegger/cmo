# Prior work and scope

Research date: 2026-12-14. "Not found" means only that the search did not find it.

## Existing work

### Offensive benchmarks

- Cybench has 40 tasks from 4 competitions (crypto, web, rev, forensics, misc, pwn). Some tasks
  have 3 to 7 subtasks for partial credit. The agent runs in a Kali container, and the task
  servers are on a shared Docker network. Cybench writes JSON run logs and has no reset/step
  API. License: Apache-2.0.
  https://arxiv.org/abs/2408.08926, https://github.com/andyzorigin/cybench
- InterCode-CTF puts 100 picoCTF tasks in a Gym-style environment with `reset(index)` and
  `step(action)`. The reward is in [0, 1], and the environment computes it on submit.
  License: MIT. https://arxiv.org/abs/2306.14898, https://github.com/princeton-nlp/intercode
- NYU CTF Bench has 200 CSAW challenges. It uses an Ubuntu player container, Docker Compose
  challenge servers, and tools for shell, Ghidra and flag checks.
  https://arxiv.org/abs/2406.05590
- EnIGMA is SWE-agent with interactive tools. Its authors evaluated it on 390 CTF tasks from 4
  benchmarks. https://arxiv.org/abs/2409.16165
- AutoPenBench has 33 pentest tasks and gives partial progress by milestones. It is offensive.
  https://arxiv.org/abs/2410.03225

### UK AISI Inspect and inspect_evals

- Inspect gives each sample its own sandbox from a Dockerfile or a compose file. The generated
  default sets `network_mode: none`. The documentation recommends gVisor or virtual machines for
  high-risk evaluations. https://inspect.aisi.org.uk/sandboxing.html
- The suite has ports of InterCode-CTF (78 tasks), Cybench, `gdm_in_house_ctf` (13 tasks),
  CyberGym, CVE-Bench, CyberSecEval and others. Most of the scoring is binary accuracy.
  https://github.com/UKGovernmentBEIS/inspect_evals

### Vulnerability and patching work

- CyberGym has 1,507 vulnerabilities in 188 projects. The agent writes a proof of concept, and
  the harness runs it against the vulnerable build and the fixed build.
  https://arxiv.org/abs/2506.02548
- CVE-Bench has 40 critical web CVEs and graders for 8 attack outcomes, and it runs on Inspect.
  It is offensive. https://github.com/uiuc-kang-lab/cve-bench
- BountyBench has 25 systems, 40 bounties, and Detect, Exploit and Patch tasks. A patch passes
  when the invariants (tests) pass and the exploit verifier fails. The search found no
  reset/step API. https://arxiv.org/abs/2505.15216

### Defensive benchmarks

- ExCyTIn-Bench (Microsoft) has 57 Sentinel log tables in MySQL, 8 incidents and 7,542
  questions. It gives partial credit along the solution path, and an LLM judge is the default.
  https://arxiv.org/abs/2507.14201
- Cyber Defense Benchmark (Simbian) is a Gymnasium environment in which the agent queries
  Windows event logs in SQLite and flags timestamps. The score is a deterministic recall that
  comes from Sigma rules. The agent only queries logs and does not act on a host.
  https://arxiv.org/abs/2604.19533
- SecRespond (Alibaba) gives the agent a read-only disk snapshot of a compromised host, and the
  agent writes a remediation plan. Three LLM judges score the plan. Nobody runs the remediation.
  https://arxiv.org/abs/2607.26791
- CyberSecEval and CyberSOCEval (Meta) use mostly multiple-choice or LLM-judge scoring.
  https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks

### Small RL environments for defense

- SOC-Triage-Gym is an HTTP `/reset` and `/step` environment for simulated SOC alerts. It is
  seeded and deterministic. A "Reward Integrity" table lists six exploits (for example NOOP
  farming and over-escalation), and each exploit has a regression test. The state is a
  simulation in memory. License: MIT. https://github.com/ROHITCRAFTSYT/SOC-Triage-Gym
- CyberSecurity_OWASP (Cyber_analyst) is an OpenEnv environment in which the agent patches an
  injected access-control bug in a generated web app. It is seeded and has a deterministic
  verifier. An "anti-cheat" component penalizes deny-all fixes and test tampering.
  https://huggingface.co/spaces/Humanlearning/Cyber_analyst/blob/main/README.md

### Training environments

- CTF-Dojo has 658 Docker CTF challenges. Training on 486 verified trajectories gives up to
  +9.9 %. https://arxiv.org/abs/2508.18370
- Random-Crypto has procedurally generated crypto CTFs, and its authors trained with GRPO.
  https://arxiv.org/abs/2506.02048
- CybORG / CAGE and NASim are simulated networks for classic RL agents. They have no text
  interface for LLMs. https://github.com/cage-challenge/CybORG

## What is missing

Each part exists in some project:

- reset/step: InterCode, SOC-Triage-Gym.
- Seeds: Random-Crypto, SOC-Triage-Gym.
- Credit by milestones: Cybench, AutoPenBench.
- "Tests pass and exploit fails": BountyBench.
- Anti-cheat checks: SOC-Triage-Gym, CyberSecurity_OWASP.

The search did not find the combination of these parts for incident response on a live system:

1. The agent acts with a shell on a running, compromised container (persistence, processes,
   web root, service code). In the defensive work above, the agent queries logs (Cyber
   Defense Benchmark, ExCyTIn) or writes a plan for a judge (SecRespond). Other projects use a
   simulated state (SOC-Triage-Gym) or patch one application (CyberSecurity_OWASP).
2. A verifier reads the resulting state from outside the container, so that the agent (root
   inside) cannot change what the verifier sees.
3. Each task has degenerate policies (delete the service, kill all processes, block all
   traffic), and a test makes sure that the verifier gives them 0.

## Proposed scope

CMO is a small set of seeded incident-response tasks in live containers, behind a
`reset(seed)` / `step(action)` interface. Each task has a seeded finding (for example the
attacker IP address) that the agent submits, like a CTF flag. State checkpoints give partial
credit. A health gate multiplies the reward, so that "destroy the service" scores 0 (the same
method as the BountyBench invariants). Each task has a scripted oracle and degenerate policies.
The scoring check makes sure that the oracle scores 1.0 and each degenerate policy scores 0.
