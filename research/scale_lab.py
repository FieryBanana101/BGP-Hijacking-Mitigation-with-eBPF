#!/usr/bin/env python3
"""Scalable N-AS Containerlab generator and multi-variant live experiment harness.

Supports N = 3, 4, 6, 8, 12 (or any N >= 3) ASes in isolated topologies under
research/labs/as_<N>/ without modifying the original bgp-lab or bgp-research labs.
"""

import argparse
import csv
import ipaddress
import json
import platform
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import runner
from ebpf import manager as bpf_mgr

LABS_DIR = ROOT / "research" / "labs"
RESULTS_DIR = ROOT / "research" / "results"
HIJACK_PREFIX = "10.100.1.0/24"
TARGET_IP = "10.100.1.10"
CLEAN_IP = "10.100.2.10"

METHODS = ("xdp_lpm", "xdp_bgp_ctrl", "tc_lpm", "xdp_recompile", "iptables")


def _run(args, timeout=30):
    res = subprocess.run([str(a) for a in args], text=True, capture_output=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"{args}: {res.stderr.strip()} {res.stdout.strip()}")
    return res.stdout


def build_topology_spec(n_as):
    """Build deterministic multi-tier N-AS topology metadata (N >= 3).

    Core ASes:
      - 100: Victim (announces 10.100.0.0/16, hosts TARGET_IP and CLEAN_IP)
      - 200: Protector transit node
      - 666: Attacker (announces HIJACK_PREFIX during attack phase)
    For N >= 4:
      - 300: Traffic-originating edge AS at the far end of the transit graph
      - 301..300+(N-4): Multi-tier transit/peering ASes with lateral peering links
    """
    if n_as < 3:
        raise ValueError("Number of ASes must be >= 3")

    asns = [100, 200, 666]
    extra_transit = []
    if n_as >= 4:
        extra_transit = [301 + i for i in range(n_as - 4)]
        asns.extend(extra_transit)
        asns.append(300)

    # Build edges: (asn_a, asn_b)
    # Link 0: (100, 200) -> AS200:eth1
    # Link 1: (666, 200) -> AS200:eth2 (attacker_iface)
    edges = [(100, 200), (666, 200)]

    if n_as == 4:
        edges.append((300, 200))
    elif n_as > 4:
        # Tier-1 backbone chain from 200 through first half of transit ASes to 300
        # Plus branching Tier-2/lateral links so path lengths and convergence scale with N
        backbone_len = max(1, (len(extra_transit) + 1) // 2)
        backbone = extra_transit[:backbone_len]
        branches = extra_transit[backbone_len:]

        prev = 200
        for node in backbone:
            edges.append((node, prev))
            prev = node
        edges.append((300, prev))

        for idx, bnode in enumerate(branches):
            parent = backbone[idx % len(backbone)]
            edges.append((bnode, parent))
            if idx > 0 and idx % 2 == 1:
                edges.append((bnode, branches[idx - 1]))
            if idx == len(branches) - 1:
                edges.append((300, bnode))

    # Assign /30 point-to-point subnets from 198.18.0.0/15
    base = ipaddress.IPv4Address("198.18.0.0")
    iface_counters = {asn: 0 for asn in asns}
    node_ifaces = {asn: [] for asn in asns}
    peers = {asn: [] for asn in asns}
    links = []
    as200_ifaces = {}
    attacker_peer_ip = None

    for link_idx, (a, b) in enumerate(edges):
        net = ipaddress.IPv4Network(f"{base + link_idx * 4}/30")
        ip_a = str(net.network_address + 1)
        ip_b = str(net.network_address + 2)
        iface_counters[a] += 1
        iface_counters[b] += 1
        if_a = f"eth{iface_counters[a]}"
        if_b = f"eth{iface_counters[b]}"

        node_ifaces[a].append((if_a, f"{ip_a}/30"))
        node_ifaces[b].append((if_b, f"{ip_b}/30"))
        peers[a].append((ip_b, b))
        peers[b].append((ip_a, a))
        links.append({"endpoints": [f"AS{a}:{if_a}", f"AS{b}:{if_b}"]})

        if b == 200:
            as200_ifaces[a] = if_b
        elif a == 200:
            as200_ifaces[b] = if_a

        if {a, b} == {200, 666}:
            attacker_peer_ip = ip_a if a == 666 else ip_b

    # Loopback prefixes per AS
    loopbacks = {}
    for idx, asn in enumerate(asns):
        if asn == 100:
            node_ifaces[asn].extend([("lo", "10.100.1.10/16"), ("lo", "10.100.2.10/32")])
            loopbacks[asn] = "10.100.0.0/16"
        elif asn == 666:
            node_ifaces[asn].append(("lo", "10.100.1.10/24"))
            loopbacks[asn] = None
        elif asn == 300:
            node_ifaces[asn].append(("lo", "10.30.0.1/24"))
            loopbacks[asn] = "10.30.0.0/24"
        else:
            octet = 40 + idx
            node_ifaces[asn].append(("lo", f"10.{octet}.0.1/24"))
            loopbacks[asn] = f"10.{octet}.0.0/24"

    # Choose AS200's transit-facing interface (toward AS300 / backbone) for data-plane quarantine
    transit_neighbors = [nbr for nbr in as200_ifaces if nbr not in (100, 666)]
    transit_iface = as200_ifaces[transit_neighbors[0]] if transit_neighbors else as200_ifaces[100]

    return {
        "n_as": n_as,
        "lab_name": f"bgp-scale-{n_as}",
        "asns": asns,
        "observers": [a for a in asns if a != 666],
        "edges": edges,
        "links": links,
        "node_ifaces": node_ifaces,
        "peers": peers,
        "loopbacks": loopbacks,
        "attacker_iface": as200_ifaces[666],
        "transit_iface": transit_iface,
        "transit_ifaces": [as200_ifaces[n] for n in transit_neighbors] or [as200_ifaces[100]],
        "attacker_peer_ip": attacker_peer_ip,
    }


def prepare_lab(n_as, labs_root=LABS_DIR):
    """Generate Containerlab topology and FRR configs for an N-AS experiment."""
    spec = build_topology_spec(n_as)
    lab_dir = Path(labs_root) / f"as_{n_as}"
    lab_dir.mkdir(parents=True, exist_ok=True)
    daemons_src = ROOT / "configs" / "AS100" / "daemons"

    nodes = {}
    for asn in spec["asns"]:
        folder = lab_dir / f"AS{asn}"
        folder.mkdir(exist_ok=True)
        lines = [
            "frr version 8.4.1",
            "frr defaults traditional",
            f"hostname AS{asn}",
            "log stdout",
        ]
        for iface, addr in spec["node_ifaces"][asn]:
            lines += [f"interface {iface}", f" ip address {addr}", "!"]
        lines += [
            f"router bgp {asn}",
            f" bgp router-id 10.255.{asn // 256}.{asn % 256}",
            " no bgp ebgp-requires-policy",
        ]
        for peer_ip, remote_as in spec["peers"][asn]:
            lines += [f" neighbor {peer_ip} remote-as {remote_as}"]
        lines += [" address-family ipv4 unicast"]
        if spec["loopbacks"][asn]:
            lines += [f"  network {spec['loopbacks'][asn]}"]
        lines += [" exit-address-family", "!"]

        (folder / "frr.conf").write_text("\n".join(lines) + "\n", encoding="utf-8")
        shutil.copyfile(daemons_src, folder / "daemons")
        nodes[f"AS{asn}"] = {
            "kind": "linux",
            "image": "frrouting/frr:v8.4.1",
            "binds": [
                f"{folder.as_posix()}/frr.conf:/etc/frr/frr.conf",
                f"{folder.as_posix()}/daemons:/etc/frr/daemons",
            ],
            "sysctls": {"net.ipv4.ip_forward": "1"},
        }

    topology = {
        "name": spec["lab_name"],
        "topology": {
            "nodes": nodes,
            "links": spec["links"],
        },
    }
    topo_path = lab_dir / "topology.clab.yml"
    topo_path.write_text(json.dumps(topology, indent=2) + "\n", encoding="utf-8")
    (lab_dir / "spec.json").write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8")
    return topo_path, spec


def best_origin(table, prefix):
    for path in table.get("routes", {}).get(prefix, []):
        best = path.get("bestpath")
        if best is True or (isinstance(best, dict) and best.get("overall")):
            tokens = path.get("path", "").split()
            if tokens and tokens[-1].isdigit():
                return int(tokens[-1])
    return None


class ScaleLab:
    """Runtime controller for an N-AS Containerlab deployment."""

    def __init__(self, spec):
        self.spec = spec
        self.lab_name = spec["lab_name"]
        self.pids = {}
        for asn in spec["asns"]:
            cname = f"clab-{self.lab_name}-AS{asn}"
            pid = int(_run(["docker", "inspect", "-f", "{{.State.Pid}}", cname]).strip())
            if pid <= 0:
                raise RuntimeError(f"{cname} is not running")
            self.pids[asn] = pid

    def ns_args(self, asn, cmd):
        return ["nsenter", "-t", str(self.pids[asn]), "-n", *map(str, cmd)]

    def run(self, asn, cmd, timeout=30):
        return _run(self.ns_args(asn, cmd), timeout=timeout)

    def vty(self, asn, *commands):
        args = ["docker", "exec", f"clab-{self.lab_name}-AS{asn}", "vtysh"]
        for c in commands:
            args += ["-c", c]
        out = _run(args)
        if "% " in out or "Unknown command" in out:
            raise RuntimeError(out)
        return out

    def announce_hijack(self, enabled):
        if not enabled:
            cfg = self.vty(666, "show running-config")
            if not any(line.strip() == f"network {HIJACK_PREFIX}" for line in cfg.splitlines()):
                return
        self.vty(
            666,
            "configure terminal",
            "router bgp 666",
            "address-family ipv4 unicast",
            ("" if enabled else "no ") + f"network {HIJACK_PREFIX}",
        )

    def measure_convergence(self, attack, timeout=45):
        """Poll all non-attacker ASes until BGP bestpaths reflect expected attack/clean state."""
        t0 = time.perf_counter()
        deadline = t0 + timeout
        observers = self.spec["observers"]
        last_poisoned = 0

        while time.perf_counter() < deadline:
            poisoned = 0
            for asn in observers:
                table = json.loads(self.vty(asn, "show bgp ipv4 unicast json"))
                origin = best_origin(table, HIJACK_PREFIX)
                if origin == 666:
                    poisoned += 1
            last_poisoned = poisoned
            if (attack and poisoned == len(observers)) or (not attack and poisoned == 0):
                return {
                    "convergence_s": time.perf_counter() - t0,
                    "poisoned_ases": poisoned,
                    "observer_count": len(observers),
                    "blast_radius_pct": round(100.0 * poisoned / len(observers), 2),
                }
            time.sleep(0.25)

        raise RuntimeError(
            f"BGP convergence timeout (attack={attack}, poisoned={last_poisoned}/{len(observers)})"
        )

    def ping_from_source(self, target_ip):
        src_asn = 300 if 300 in self.spec["asns"] else 200
        src_args = ["-I", "10.30.0.1"] if src_asn == 300 else []
        res = subprocess.run(
            self.ns_args(src_asn, ["ping", "-n", *src_args, "-c", "3", "-W", "1", target_ip]),
            text=True,
            capture_output=True,
            timeout=8,
        )
        return res.returncode == 0

    def run_udp_traffic(self, server_asn, target_ip, seconds=5, port=5201):
        client_asn = 300 if 300 in self.spec["asns"] else 200
        bind_opt = ["-B", "10.30.0.1"] if client_asn == 300 else []
        server = subprocess.Popen(
            self.ns_args(server_asn, ["iperf3", "-s", "-1", "-B", target_ip, "-p", str(port), "-J"]),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            time.sleep(0.3)
            client = json.loads(
                self.run(
                    client_asn,
                    ["iperf3", *bind_opt, "-c", target_ip, "-p", str(port), "-u", "-b", "100M", "-t", str(seconds), "-J"],
                    timeout=seconds + 15,
                )
            )
            out, err = server.communicate(timeout=10)
            receiver = json.loads(out)
            if server.returncode or client.get("error") or receiver.get("error"):
                raise RuntimeError(f"iperf3 error: {client.get('error')} {receiver.get('error')} {err}")
            total = receiver.get("end", {}).get("sum_received") or receiver.get("end", {}).get("sum", {})
            return {
                "received_mbps": total["bits_per_second"] / 1e6,
                "received_bytes": total["bytes"],
                "lost_percent": total.get("lost_percent"),
            }
        finally:
            if server.poll() is None:
                server.terminate()
                server.communicate(timeout=3)


def run_scaling_experiment(n_as, methods, repeats, seconds, model):
    lab_dir = LABS_DIR / f"as_{n_as}"
    spec_path = lab_dir / "spec.json"
    if not spec_path.exists():
        raise FileNotFoundError(f"Missing {spec_path}; run with --prepare --as-counts {n_as} first")
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    lab = ScaleLab(spec)

    out_dir = RESULTS_DIR / f"scale_as{n_as}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}"
    out_dir.mkdir(parents=True)
    runner.OLLAMA_MODEL = model

    metadata = {
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.platform(),
        "kernel": platform.release(),
        "n_as": n_as,
        "observers": spec["observers"],
        "methods": list(methods),
        "model": model,
        "repeats": repeats,
        "seconds": seconds,
        "interrupted": False,
    }

    # Pre-compile map-based BPF variants once before trial loop
    precompiled = {}
    for m in methods:
        if m in bpf_mgr.VARIANTS:
            obj = out_dir / f"{m}.o"
            compile_s = bpf_mgr.compile_variant(m, obj)
            precompiled[m] = (obj, compile_s)

    rows = []

    def _build_summary():
        summary = []
        for method in methods:
            grp = [r for r in rows if r["method"] == method and r["status"] == "passed"]
            attempts = len([r for r in rows if r["method"] == method])
            def _med(field):
                vals = [r[field] for r in grp if r.get(field) is not None]
                return statistics.median(vals) if vals else None
            summary.append({
                "n_as": n_as,
                "method": method,
                "passed": len(grp),
                "attempts": attempts,
                "median_deployment_s": _med("deployment_s"),
                "median_compile_s": _med("compile_s"),
                "median_attach_s": _med("attach_s"),
                "median_map_update_s": _med("map_update_s"),
                "median_convergence_s": _med("convergence_s"),
                "median_blast_radius_pct": _med("blast_radius_pct"),
                "median_baseline_mbps": _med("baseline_mbps"),
                "median_attacker_mbps": _med("attacker_mbps"),
                "median_unaffected_mbps": _med("unaffected_mbps"),
            })
        return summary

    def _save_all():
        metadata["updated_utc"] = datetime.now(timezone.utc).isoformat()
        summary = _build_summary()
        (out_dir / "results.json").write_text(
            json.dumps({"metadata": metadata, "trials": rows, "summary": summary}, indent=2),
            encoding="utf-8",
        )
        if rows:
            fields = list(dict.fromkeys(k for r in rows for k in r if not isinstance(r[k], (dict, list))))
            with (out_dir / "trials.csv").open("w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
                w.writeheader()
                w.writerows(rows)
        if summary:
            s_fields = list(summary[0].keys())
            with (out_dir / "summary.csv").open("w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=s_fields)
                w.writeheader()
                w.writerows(summary)

    try:
        for trial in range(1, repeats + 1):
            for method in methods:
                row = {
                    "n_as": n_as,
                    "trial": trial,
                    "method": method,
                    "model": model,
                    "status": "failed",
                }
                attachment = None
                try:
                    lab.announce_hijack(False)
                    lab.measure_convergence(False)
                    base_traf = lab.run_udp_traffic(100, TARGET_IP, seconds, 5201)
                    row["baseline_traffic"] = base_traf
                    row["baseline_mbps"] = base_traf["received_mbps"]
                    row["baseline_lost_percent"] = base_traf.get("lost_percent")

                    if method == "xdp_bgp_ctrl":
                        # Control-plane BGP guard attaches on attacker-facing ingress (AS200 <- AS666)
                        obj, pre_compile_s = precompiled[method]
                        pin_dir = Path(f"/sys/fs/bpf/bgp_scale_{n_as}_{method}_{trial}")
                        attachment = bpf_mgr.BpfAttachment(method, lab.pids[200], spec["attacker_iface"], pin_dir, obj)
                        attach_s = attachment.load_and_attach()

                        lab.announce_hijack(True)
                        conv = lab.measure_convergence(True)
                        row.update(conv)

                        atk_traf = lab.run_udp_traffic(666, TARGET_IP, seconds, 5201)
                        row["attacker_traffic"] = atk_traf
                        row["attacker_mbps"] = atk_traf["received_mbps"]
                        row["attacker_lost_percent"] = atk_traf.get("lost_percent")

                        evidence = json.dumps({
                            "authorized_origins": {"10.100.0.0/16": 100},
                            "unauthorized_announced_prefix": HIJACK_PREFIX,
                            "observed_origin": 666,
                            "n_as": n_as,
                        })
                        t0 = time.perf_counter()
                        decision = runner.prompt_qwen_bgp_triage(evidence)
                        row["synthesis_s"] = time.perf_counter() - t0
                        row["decision"] = decision
                        if decision.get("attack_detected") is not True:
                            raise RuntimeError("LLM failed to detect attack")

                        t0 = time.perf_counter()
                        map_s = attachment.set_rogue_bgp_peer(spec["attacker_peer_ip"], action=1)
                        row["compile_s"] = 0.0
                        row["precompile_s"] = pre_compile_s
                        row["attach_s"] = attach_s
                        row["map_update_s"] = map_s
                        row["deployment_s"] = map_s

                        # Clear poisoned route and re-trigger BGP session; XDP blocks rogue UPDATEs
                        # while preserving victim reachability (unlike data-plane quarantine).
                        lab.vty(200, f"clear ip bgp {spec['attacker_peer_ip']}")
                        time.sleep(3.0)
                        table = json.loads(lab.vty(200, "show bgp ipv4 unicast json"))
                        row["post_mitigation_origin"] = best_origin(table, HIJACK_PREFIX)
                        if row["post_mitigation_origin"] == 666:
                            raise RuntimeError("Rogue BGP UPDATE was not suppressed by xdp_bgp_ctrl")
                        if not lab.ping_from_source(TARGET_IP):
                            raise RuntimeError("Victim reachability did not restore after control-plane guard")
                        row["quarantined_target"] = False
                        row["victim_preserved"] = True
                    else:
                        lab.announce_hijack(True)
                        conv = lab.measure_convergence(True)
                        row.update(conv)

                        atk_traf = lab.run_udp_traffic(666, TARGET_IP, seconds, 5201)
                        row["attacker_traffic"] = atk_traf
                        row["attacker_mbps"] = atk_traf["received_mbps"]
                        row["attacker_lost_percent"] = atk_traf.get("lost_percent")

                        evidence = json.dumps({
                            "authorized_origins": {"10.100.0.0/16": 100},
                            "unauthorized_announced_prefix": HIJACK_PREFIX,
                            "observed_origin": 666,
                            "n_as": n_as,
                        })
                        t0 = time.perf_counter()
                        decision = runner.prompt_qwen_bgp_triage(evidence)
                        row["synthesis_s"] = time.perf_counter() - t0
                        row["decision"] = decision
                        if decision.get("attack_detected") is not True:
                            raise RuntimeError("LLM failed to detect attack")

                        if method == "iptables":
                            t0 = time.perf_counter()
                            lab.run(200, ["iptables", "-I", "FORWARD", "1", "-i", spec["transit_iface"],
                                          "-d", HIJACK_PREFIX, "-m", "comment", "--comment", "bgp-scale", "-j", "DROP"])
                            row["deployment_s"] = time.perf_counter() - t0
                        elif method == "xdp_recompile":
                            net, mask, _ = runner.parse_cidr_to_hex(HIJACK_PREFIX)
                            src = (ROOT / "ebpf_template.c").read_text()
                            src = src.replace("__TARGET_NET__", net).replace("__TARGET_MASK__", mask).replace("__FILTER_MODE__", "1")
                            c_file = out_dir / f"{trial}_recompile.c"
                            o_file = out_dir / f"{trial}_recompile.o"
                            c_file.write_text(src)
                            t0 = time.perf_counter()
                            arch = _run(["gcc", "-dumpmachine"]).strip()
                            _run(["clang", "-O2", "-g", f"-I/usr/include/{arch}", "-target", "bpf", "-c", c_file, "-o", o_file])
                            t1 = time.perf_counter()
                            lab.run(200, ["ip", "-force", "link", "set", "dev", spec["transit_iface"], "xdpgeneric", "obj", o_file, "sec", "xdp"])
                            t2 = time.perf_counter()
                            row["compile_s"] = t1 - t0
                            row["attach_s"] = t2 - t1
                            row["deployment_s"] = t2 - t0
                        else:
                            obj, pre_compile_s = precompiled[method]
                            pin_dir = Path(f"/sys/fs/bpf/bgp_scale_{n_as}_{method}_{trial}")
                            attachment = bpf_mgr.BpfAttachment(method, lab.pids[200], spec["transit_iface"], pin_dir, obj)
                            attach_s = attachment.load_and_attach()
                            map_s = attachment.set_lpm_prefix(HIJACK_PREFIX, mode=1)
                            row["compile_s"] = 0.0
                            row["precompile_s"] = pre_compile_s
                            row["attach_s"] = attach_s
                            row["map_update_s"] = map_s
                            row["deployment_s"] = map_s

                        if lab.ping_from_source(TARGET_IP):
                            raise RuntimeError("Target remained reachable after quarantine")
                        row["quarantined_target"] = True
                        row["victim_preserved"] = False

                    unaff_traf = lab.run_udp_traffic(100, CLEAN_IP, seconds, 5202)
                    row["unaffected_traffic"] = unaff_traf
                    row["unaffected_mbps"] = unaff_traf["received_mbps"]
                    row["unaffected_lost_percent"] = unaff_traf.get("lost_percent")
                    if attachment is not None:
                        stats = attachment.read_stats()
                        row["kernel_stats"] = stats
                        for k, v in stats.items():
                            row[f"stat_{k}"] = v
                    row["status"] = "passed"
                except Exception as exc:
                    row["error"] = str(exc)
                finally:
                    if attachment is not None:
                        attachment.detach()
                    elif method == "iptables":
                        subprocess.run(
                            lab.ns_args(200, ["iptables", "-D", "FORWARD", "-i", spec["transit_iface"],
                                              "-d", HIJACK_PREFIX, "-m", "comment", "--comment", "bgp-scale", "-j", "DROP"]),
                            capture_output=True, text=True,
                        )
                    elif method == "xdp_recompile":
                        subprocess.run(
                            lab.ns_args(200, ["ip", "link", "set", "dev", spec["transit_iface"], "xdpgeneric", "off"]),
                            capture_output=True, text=True,
                        )
                    try:
                        lab.announce_hijack(False)
                        lab.measure_convergence(False)
                    except Exception as exc:
                        row["cleanup_error"] = str(exc)
                        row["status"] = "failed"
                    rows.append(row)
                    _save_all()
                    print(f"[AS={n_as}] trial {trial}/{repeats} {method}: {row['status']}", flush=True)
    except KeyboardInterrupt:
        metadata["interrupted"] = True
    finally:
        metadata["finished_utc"] = datetime.now(timezone.utc).isoformat()
        _save_all()
        print(f"Results saved to {out_dir}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--prepare", action="store_true", help="Generate N-AS Containerlab topologies")
    p.add_argument("--as-counts", type=int, nargs="+", default=[3, 4, 6, 8, 12])
    p.add_argument("--run", action="store_true", help="Run live scaling experiment against a deployed topology")
    p.add_argument("--n-as", type=int, default=4, help="AS count of deployed topology to test with --run")
    p.add_argument("--methods", nargs="+", choices=list(METHODS), default=list(METHODS))
    p.add_argument("--repeats", type=int, default=5)
    p.add_argument("--seconds", type=int, default=5)
    p.add_argument("--model", default=runner.OLLAMA_MODEL)
    args = p.parse_args()

    if args.prepare:
        for n in args.as_counts:
            topo_path, spec = prepare_lab(n)
            print(f"Prepared N={n} ({spec['lab_name']}): {topo_path}")
        return 0
    if args.run:
        run_scaling_experiment(args.n_as, args.methods, args.repeats, args.seconds, args.model)
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
