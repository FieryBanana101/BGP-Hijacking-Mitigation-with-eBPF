# Live research validation

`test_research.py` is a separate test harness. It never modifies `test.py`, `runner.py`, or the original `bgp-lab` configuration. It generates and uses **bgp-research**, a separate four-AS lab.

## Scope: an intermediate milestone, not full completion of context.md

Implemented: four ASes, real FRR route injection and RIB/FIB confirmation, actual router evidence passed to Ollama, exact policy validation, offered 100 Mbps UDP traffic, XDP and equivalent iptables destination quarantine, repeated trials, separated timings, measured receiver throughput, JSON/CSV exports, and per-trial withdrawal/filter cleanup with recovery checks.

Still required for the complete proposal: BMP/pybgpstream collector, ExaBGP injector, retrieval from a pre-verified template library, XDP map packet counters, packet-level containment timestamps, CPU-per-drop measurements, manual/Ansible baselines, and corresponding containment statistics. The result metadata explicitly lists these gaps. Do not present this harness as fulfilling those requirements.

The enforcement policy deliberately reproduces prefix quarantine on **AS200 eth2 ingress**, where traffic from AS300 passes before being forwarded to AS666. This can prevent delivery to the attacker but also makes the quarantined victim subnet unavailable. The test checks a separate, unaffected victim subnet as a collateral-traffic control; that does not establish availability of the quarantined subnet.

## Install inside WSL Ubuntu

Use Docker Engine inside this distro, not the Docker Desktop daemon. Containerlab and Ollama must already be installed. The namespace preflight rejects a mismatched Docker host.

```bash
sudo apt update
sudo apt install -y clang llvm gcc libbpf-dev linux-libc-dev iproute2 util-linux iptables iperf3 iputils-ping
source ~/.venvs/bgp-research/bin/activate
python -m pip install -r requirements.txt
ollama pull qwen2.5-coder:1.5b
```

Run `ollama serve` in another terminal if it is not already running.

## Run from the repository root

Prepare the topology **inside WSL**, since its bind paths are absolute:

```bash
python test_research.py --prepare
sudo clab deploy -t research/lab/topology.clab.yml
sudo ~/.venvs/bgp-research/bin/python test_research.py --run --repeats 1
```

After reviewing the smoke-test results:

```bash
sudo ~/.venvs/bgp-research/bin/python test_research.py --run --repeats 20 --seconds 5
```

The default performs 20 trials **per method** (40 trials total), alternating XDP/iptables ordering. Each trial offers 100 Mbps for the configured duration during baseline, verified attack, and unaffected-prefix phases. Report **measured receiver throughput**, not the requested 100 Mbps as achieved throughput. These traffic phases are sequential and are not a continuous trace of attack onset.

Use `--methods xdp` for XDP only, or `--model EXACT_OLLAMA_TAG` to change models. This harness uses one sub-prefix hijack scenario; it does not claim coverage of every origin hijack or bogon case.

## Results and interpretation

Results are in `research/results/<timestamp>/results.json` and `trials.csv`. Raw BGP/FIB snapshots, iperf client/server output, decisions, and recovery checks are retained in JSON. Scalar throughput/timing fields are exported to CSV. Each XDP attempt retains generated C, its object, and attach output.

- `detection_s`: from start of FRR injection command until AS200 RIB and FIB confirmation; includes propagation and polling overhead.
- `synthesis_s`: the existing Ollama triage call including postprocessing.
- `compile_s`, `attach_s`: separate XDP compilation and successful loading/attachment durations.
- `deployment_s`: combined enforcement operation duration; includes compiler discovery and generation for XDP.
- `baseline_mbps`: received traffic at AS100 before attack.
- `attacker_mbps`: received traffic at AS666 after the hijack is confirmed.
- `unaffected_mbps`: traffic delivered to a different AS100 subnet while quarantine is active.
- `verifier_status`: successful XDP loading implies verifier acceptance; failed attachment logs must be inspected before attributing a failure to the verifier.

A passed trial requires a verified hijack, nonzero baseline/attacker/control traffic, valid LLM policy, successful enforcement, blocked target ping, and recovered connectivity after cleanup. A blocked ping is a reachability observation, **not proof of UDP drop counts or an exact containment timestamp**. No P99 containment or CPU-per-packet values are invented. There is no enforced minimum throughput threshold; examine measured loss and throughput for degradation.

For slides, use CSV to compare deployment latency and measured throughput by method; use JSON snapshots as evidence of route selection and actual delivery to AS666. Label results as *destination-prefix quarantine validation*, not route recovery.

If cleanup fails, testing stops to avoid contaminated subsequent trials. Ctrl+C runs cleanup for the active trial and saves results. A forced process kill cannot guarantee cleanup; destroy/redeploy this dedicated lab before continuing.

```bash
sudo clab destroy -t research/lab/topology.clab.yml
```

## Offline verification

```bash
python -m unittest research.test_harness
```

These unit tests do not require the lab or Ollama and do not constitute live validation.
