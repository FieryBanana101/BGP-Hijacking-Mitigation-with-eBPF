#!/usr/bin/env python3
"""Lifecycle and runtime map manager for eBPF BGP handling variants.

Supports four kernel/netfilter handling modes:
  - xdp_lpm:      Pre-compiled XDP with BPF_MAP_TYPE_LPM_TRIE + per-CPU drop counters
  - xdp_bgp_ctrl: Pre-compiled XDP TCP/179 BGP header parser + rogue-peer UPDATE guard
  - tc_lpm:       Pre-compiled TC clsact ingress LPM Trie + per-CPU drop counters
  - xdp_recompile: Legacy template macro substitution + clang recompile per event
"""

import ipaddress
import json
import shutil
import struct
import subprocess
import time
from pathlib import Path

EBPF_DIR = Path(__file__).resolve().parent
ROOT_DIR = EBPF_DIR.parent

VARIANTS = {
    "xdp_lpm": {
        "source": EBPF_DIR / "xdp_lpm_filter.c",
        "section": "xdp",
        "prog_type": "xdp",
        "hook": "xdp",
        "stats_map": "xdp_stats",
        "stat_names": ["total_ipv4", "dropped", "passed", "dropped_bytes"],
    },
    "xdp_bgp_ctrl": {
        "source": EBPF_DIR / "xdp_bgp_parser.c",
        "section": "xdp",
        "prog_type": "xdp",
        "hook": "xdp",
        "stats_map": "bgp_msg_stats",
        "stat_names": [
            "total_tcp179",
            "open",
            "update",
            "notification",
            "keepalive",
            "route_refresh",
            "malformed_or_frag",
            "dropped_ctrl",
            "dropped_data",
        ],
    },
    "tc_lpm": {
        "source": EBPF_DIR / "tc_lpm_filter.c",
        "section": "tc",
        "prog_type": "classifier",
        "hook": "tc",
        "stats_map": "tc_stats",
        "stat_names": ["total_ipv4", "dropped", "passed", "dropped_bytes"],
    },
}


def _run(args, timeout=30):
    res = subprocess.run([str(a) for a in args], text=True, capture_output=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(map(str, args))}\n{res.stderr.strip()}")
    return res.stdout


def lpm_key_hex(cidr_str):
    """Encode IPv4 CIDR into hex bytes matching struct lpm_v4_key { __u32 prefixlen; __u8 data[4]; }."""
    net = ipaddress.IPv4Network(cidr_str, strict=False)
    raw = struct.pack("<I", net.prefixlen) + net.network_address.packed
    return [f"{b:02x}" for b in raw]


def lpm_rule_hex(mode=1):
    """Encode struct lpm_rule { __u8 mode; __u8 pad[3]; }."""
    raw = struct.pack("<BBBB", int(mode), 0, 0, 0)
    return [f"{b:02x}" for b in raw]


def ipv4_key_hex(ip_str):
    """Encode IPv4 address in network byte order for hash map key."""
    addr = ipaddress.IPv4Address(ip_str)
    return [f"{b:02x}" for b in addr.packed]


def peer_rule_hex(action=1):
    """Encode struct peer_rule { __u8 action; __u8 pad[3]; } (1=drop UPDATE only, 2=drop all TCP/179)."""
    raw = struct.pack("<BBBB", int(action), 0, 0, 0)
    return [f"{b:02x}" for b in raw]


def _arch_include():
    machine = _run(["gcc", "-dumpmachine"]).strip()
    return f"/usr/include/{machine}"


def compile_variant(variant, out_obj):
    """Compile a named eBPF C source file to an ELF BPF object."""
    if variant not in VARIANTS:
        raise ValueError(f"Unknown eBPF variant '{variant}'. Valid: {sorted(VARIANTS)}")
    src = VARIANTS[variant]["source"]
    out_obj = Path(out_obj)
    out_obj.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    _run(["clang", "-O2", "-g", f"-I{_arch_include()}", "-target", "bpf", "-c", src, "-o", out_obj])
    return time.perf_counter() - t0


def _decode_bpftool_value(val):
    if isinstance(val, int):
        return val
    if isinstance(val, list):
        return int.from_bytes(bytes(int(x, 16) if isinstance(x, str) else int(x) for x in val), "little")
    if isinstance(val, dict) and "value" in val:
        return _decode_bpftool_value(val["value"])
    return 0


def parse_percpu_dump(dump_json, names):
    """Sum per-CPU bpftool JSON map dump into {stat_name: total_int}."""
    entries = json.loads(dump_json) if isinstance(dump_json, str) else dump_json
    totals = {name: 0 for name in names}
    for idx, entry in enumerate(entries):
        if idx >= len(names):
            break
        if "formatted" in entry and isinstance(entry["formatted"], dict) and "values" in entry["formatted"]:
            per_cpu = entry["formatted"]["values"]
        else:
            per_cpu = entry.get("values", [])
        totals[names[idx]] = sum(_decode_bpftool_value(v) for v in per_cpu)
    return totals


class BpfAttachment:
    """Manages a pre-compiled, map-pinned eBPF attachment inside a network namespace."""

    def __init__(self, variant, pid, iface, pin_dir, obj_path):
        if variant not in VARIANTS:
            raise ValueError(f"Unknown eBPF variant: {variant}")
        self.variant = variant
        self.meta = VARIANTS[variant]
        self.pid = int(pid)
        self.iface = iface
        self.pin_dir = Path(pin_dir)
        self.obj_path = Path(obj_path)

    def _ns(self, cmd):
        return ["nsenter", "-t", str(self.pid), "-n", *map(str, cmd)]

    def load_and_attach(self):
        """Load BPF object into bpffs (pinning program + maps) and attach to target iface."""
        self.cleanup_pins()
        self.pin_dir.mkdir(parents=True, exist_ok=True)
        t0 = time.perf_counter()
        _run([
            "bpftool", "prog", "load", self.obj_path, self.pin_dir / "prog",
            "type", self.meta["prog_type"], "pinmaps", self.pin_dir,
        ])
        if self.meta["hook"] == "xdp":
            _run(self._ns([
                "ip", "-force", "link", "set", "dev", self.iface,
                "xdpgeneric", "pinned", self.pin_dir / "prog",
            ]))
        else:
            _run(self._ns(["tc", "qdisc", "replace", "dev", self.iface, "clsact"]))
            _run(self._ns([
                "tc", "filter", "replace", "dev", self.iface, "ingress",
                "bpf", "direct-action", "object-pinned", self.pin_dir / "prog",
            ]))
        return time.perf_counter() - t0

    def set_lpm_prefix(self, cidr_str, mode=1):
        """Insert or update a prefix in the pinned hijack_lpm trie map."""
        t0 = time.perf_counter()
        _run([
            "bpftool", "map", "update", "pinned", self.pin_dir / "hijack_lpm",
            "key", "hex", *lpm_key_hex(cidr_str),
            "value", "hex", *lpm_rule_hex(mode),
        ])
        return time.perf_counter() - t0

    def delete_lpm_prefix(self, cidr_str):
        _run([
            "bpftool", "map", "delete", "pinned", self.pin_dir / "hijack_lpm",
            "key", "hex", *lpm_key_hex(cidr_str),
        ])

    def set_rogue_bgp_peer(self, peer_ip, action=1):
        """Insert or update a rogue BGP peer IP in rogue_bgp_peers (xdp_bgp_ctrl only)."""
        if self.variant != "xdp_bgp_ctrl":
            raise ValueError("rogue_bgp_peers map is only present in xdp_bgp_ctrl")
        t0 = time.perf_counter()
        _run([
            "bpftool", "map", "update", "pinned", self.pin_dir / "rogue_bgp_peers",
            "key", "hex", *ipv4_key_hex(peer_ip),
            "value", "hex", *peer_rule_hex(action),
        ])
        return time.perf_counter() - t0

    def read_stats(self):
        """Return aggregated per-CPU statistics from the pinned stats map."""
        stats_path = self.pin_dir / self.meta["stats_map"]
        raw = _run(["bpftool", "-j", "map", "dump", "pinned", stats_path])
        return parse_percpu_dump(raw, self.meta["stat_names"])

    def detach(self):
        """Detach hook from interface and remove pinned bpffs entries."""
        if self.meta["hook"] == "xdp":
            subprocess.run(
                self._ns(["ip", "link", "set", "dev", self.iface, "xdpgeneric", "off"]),
                capture_output=True, text=True, timeout=15,
            )
        else:
            subprocess.run(
                self._ns(["tc", "filter", "del", "dev", self.iface, "ingress"]),
                capture_output=True, text=True, timeout=15,
            )
        self.cleanup_pins()

    def cleanup_pins(self):
        if self.pin_dir.exists():
            shutil.rmtree(self.pin_dir, ignore_errors=True)
