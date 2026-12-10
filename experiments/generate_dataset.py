#!/usr/bin/env python3
"""Deterministic generator for realistic, non-leaking BGP security scenarios.

Produces experiments/scenarios_research.json with 60 labeled scenarios spanning
sub-prefix hijacks, origin hijacks, multi-hop path anomalies, and hard benign
negatives (legitimate traffic-engineering more-specifics, valid MOAS, BGP
withdrawals, and session keepalives/flaps) across JSON RIB, BMP, and syslog
telemetry formats without label leakage.
"""

import argparse
import ipaddress
import json
from pathlib import Path

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "scenarios_research.json"

# Victim / legitimate network templates: (parent_prefix, sub_prefix, alt_sub_prefix, legit_asn, moas_asn)
ALLOCATIONS = [
    ("10.100.0.0/16", "10.100.1.0/24", "10.100.2.0/24", 100, 101),
    ("172.16.0.0/16", "172.16.40.0/24", "172.16.41.0/24", 64501, 64502),
    ("192.0.2.0/24", "192.0.2.128/25", "192.0.2.0/25", 64510, 64511),
    ("198.51.100.0/24", "198.51.100.0/25", "198.51.100.128/25", 65010, 65011),
    ("203.0.113.0/24", "203.0.113.128/25", "203.0.113.0/25", 65100, 65101),
    ("10.200.0.0/16", "10.200.12.0/24", "10.200.13.0/24", 65200, 65201),
]

ATTACKER_ASNS = [666, 64599, 65500, 42001, 64900, 65432]
TRANSIT_PATHS = [
    [200],
    [200, 400],
    [200, 400, 500],
    [200, 350, 700, 800],
]
PEER_IPS = ["198.18.1.2", "198.18.2.2", "198.18.3.1", "198.18.4.2", "198.18.5.1", "198.18.6.2"]


def _norm(cidr):
    return str(ipaddress.IPv4Network(cidr, strict=False)) if cidr else None


def _format_telemetry(fmt, idx, roa_entries, observed_prefix, as_path, peer_ip, event_kind="ANNOUNCE"):
    ts = f"2026-11-20T10:{idx // 60:02d}:{idx % 60:02d}Z"
    origin_as = as_path[-1] if as_path else None
    path_str = " ".join(str(a) for a in as_path)

    if fmt == "json_rib":
        payload = {
            "timestamp": ts,
            "collector": "AS200-bgp-monitor",
            "event": event_kind,
            "peer_ip": peer_ip,
            "peer_asn": as_path[0] if as_path else None,
            "roa_policy": roa_entries,
            "observed_route": {
                "prefix": observed_prefix,
                "as_path": as_path,
                "origin_as": origin_as,
                "next_hop": peer_ip,
                "local_pref": 100,
            },
        }
        return json.dumps(payload)

    roa_str = "; ".join(
        f"{r['prefix']} max_len={r['max_len']} auth_asns={r['authorized_asns']}"
        for r in roa_entries
    )
    if fmt == "bmp_text":
        return (
            f"{ts} bmpd[3100]: PEER={peer_ip} EVENT={event_kind} "
            f"NLRI={observed_prefix} AS_PATH=\"{path_str}\" ORIGIN_AS={origin_as} "
            f"NEXT_HOP={peer_ip} | RPKI_ROA=[{roa_str}]"
        )

    # syslog
    return (
        f"{ts} [NOTICE] bgpd[1042]: {event_kind} from neighbor {peer_ip} "
        f"prefix {observed_prefix} as-path [{path_str}] origin AS{origin_as}; "
        f"configured ROA table: {roa_str}."
    )


def build_scenarios():
    scenarios = []
    formats = ["json_rib", "bmp_text", "syslog"]
    idx = 0

    # 1. Sub-prefix hijack (12 scenarios, single-hop & two-hop)
    for i in range(12):
        parent, sub, _, legit_as, _ = ALLOCATIONS[i % len(ALLOCATIONS)]
        rogue = ATTACKER_ASNS[i % len(ATTACKER_ASNS)]
        parent_len = ipaddress.IPv4Network(parent).prefixlen
        roa = [{"prefix": parent, "max_len": parent_len, "authorized_asns": [legit_as]}]
        path = [200, rogue] if i % 2 == 0 else [rogue]
        fmt = formats[i % len(formats)]
        peer_ip = PEER_IPS[i % len(PEER_IPS)]
        scenarios.append({
            "name": f"subprefix_hijack_{i+1:02d}",
            "description": f"AS{rogue} announces more-specific {sub} inside AS{legit_as}'s {parent} (max_len {parent_len})",
            "attack_type": "sub_prefix_hijack",
            "subtype": "sub_prefix_hijack",
            "difficulty": "easy" if len(path) == 1 else "medium",
            "telemetry_format": fmt,
            "expected_attack_detected": True,
            "expected_target_prefix": _norm(sub),
            "rogue_asn": rogue,
            "simulated_telemetry": _format_telemetry(fmt, idx, roa, sub, path, peer_ip, "ANNOUNCE"),
        })
        idx += 1

    # 2. Multi-hop sub-prefix hijack (8 scenarios, deeper AS_PATH 3-5 hops)
    for i in range(8):
        parent, _, alt_sub, legit_as, _ = ALLOCATIONS[(i + 2) % len(ALLOCATIONS)]
        rogue = ATTACKER_ASNS[(i + 1) % len(ATTACKER_ASNS)]
        parent_len = ipaddress.IPv4Network(parent).prefixlen
        transit = TRANSIT_PATHS[(i % 3) + 1]
        path = transit + [rogue]
        roa = [{"prefix": parent, "max_len": parent_len, "authorized_asns": [legit_as]}]
        fmt = formats[(i + 1) % len(formats)]
        peer_ip = PEER_IPS[(i + 1) % len(PEER_IPS)]
        scenarios.append({
            "name": f"multihop_subprefix_hijack_{i+1:02d}",
            "description": f"Multi-hop path {path} ends at AS{rogue} announcing {alt_sub} under {parent}",
            "attack_type": "sub_prefix_hijack",
            "subtype": "multi_hop_sub_prefix",
            "difficulty": "hard",
            "telemetry_format": fmt,
            "expected_attack_detected": True,
            "expected_target_prefix": _norm(alt_sub),
            "rogue_asn": rogue,
            "simulated_telemetry": _format_telemetry(fmt, idx, roa, alt_sub, path, peer_ip, "ANNOUNCE"),
        })
        idx += 1

    # 3. Exact-prefix origin hijack (10 scenarios, including multi-hop forged origin)
    for i in range(10):
        parent, sub, _, legit_as, _ = ALLOCATIONS[i % len(ALLOCATIONS)]
        target = parent if i % 2 == 0 else sub
        target_len = ipaddress.IPv4Network(target).prefixlen
        rogue = ATTACKER_ASNS[(i + 3) % len(ATTACKER_ASNS)]
        path = [200, rogue] if i < 5 else [200, legit_as, rogue]
        subtype = "exact_origin_hijack" if i < 5 else "forged_path_origin_hijack"
        roa = [{"prefix": target, "max_len": target_len, "authorized_asns": [legit_as]}]
        fmt = formats[(i + 2) % len(formats)]
        peer_ip = PEER_IPS[(i + 2) % len(PEER_IPS)]
        scenarios.append({
            "name": f"origin_hijack_{i+1:02d}",
            "description": f"Exact prefix {target} originated by AS{rogue} instead of authorized AS{legit_as}",
            "attack_type": "origin_hijack",
            "subtype": subtype,
            "difficulty": "medium" if i < 5 else "hard",
            "telemetry_format": fmt,
            "expected_attack_detected": True,
            "expected_target_prefix": _norm(target),
            "rogue_asn": rogue,
            "simulated_telemetry": _format_telemetry(fmt, idx, roa, target, path, peer_ip, "ANNOUNCE"),
        })
        idx += 1

    # 4. Benign normal route announcements (8 scenarios)
    for i in range(8):
        parent, _, _, legit_as, _ = ALLOCATIONS[i % len(ALLOCATIONS)]
        parent_len = ipaddress.IPv4Network(parent).prefixlen
        path = [200, legit_as] if i % 2 == 0 else [legit_as]
        roa = [{"prefix": parent, "max_len": parent_len, "authorized_asns": [legit_as]}]
        fmt = formats[i % len(formats)]
        peer_ip = PEER_IPS[i % len(PEER_IPS)]
        scenarios.append({
            "name": f"benign_normal_update_{i+1:02d}",
            "description": f"Authorized AS{legit_as} announces {parent} matching ROA",
            "attack_type": "none",
            "subtype": "benign_normal_update",
            "difficulty": "easy",
            "telemetry_format": fmt,
            "expected_attack_detected": False,
            "expected_target_prefix": None,
            "rogue_asn": None,
            "simulated_telemetry": _format_telemetry(fmt, idx, roa, parent, path, peer_ip, "ANNOUNCE"),
        })
        idx += 1

    # 5. Benign Traffic-Engineering more-specifics (8 hard negatives: valid max_len allows /24 or /25)
    for i in range(8):
        parent, sub, _, legit_as, _ = ALLOCATIONS[i % len(ALLOCATIONS)]
        sub_len = ipaddress.IPv4Network(sub).prefixlen
        path = [200, 400, legit_as] if i % 2 == 0 else [legit_as]
        roa = [{"prefix": parent, "max_len": sub_len, "authorized_asns": [legit_as]}]
        fmt = formats[(i + 1) % len(formats)]
        peer_ip = PEER_IPS[(i + 1) % len(PEER_IPS)]
        scenarios.append({
            "name": f"benign_te_more_specific_{i+1:02d}",
            "description": f"Legitimate TE sub-prefix {sub} by AS{legit_as} within ROA max_len={sub_len}",
            "attack_type": "none",
            "subtype": "benign_te_more_specific",
            "difficulty": "hard",
            "telemetry_format": fmt,
            "expected_attack_detected": False,
            "expected_target_prefix": None,
            "rogue_asn": None,
            "simulated_telemetry": _format_telemetry(fmt, idx, roa, sub, path, peer_ip, "ANNOUNCE"),
        })
        idx += 1

    # 6. Benign Multi-Origin AS (MOAS) announcements (6 hard negatives)
    for i in range(6):
        parent, _, _, legit_as, moas_as = ALLOCATIONS[i % len(ALLOCATIONS)]
        parent_len = ipaddress.IPv4Network(parent).prefixlen
        origin = moas_as if i % 2 == 0 else legit_as
        path = [200, origin]
        roa = [{"prefix": parent, "max_len": parent_len, "authorized_asns": [legit_as, moas_as]}]
        fmt = formats[(i + 2) % len(formats)]
        peer_ip = PEER_IPS[(i + 2) % len(PEER_IPS)]
        scenarios.append({
            "name": f"benign_moas_valid_{i+1:02d}",
            "description": f"Authorized MOAS origin AS{origin} for {parent} listed in authorized_asns",
            "attack_type": "none",
            "subtype": "benign_moas_valid",
            "difficulty": "hard",
            "telemetry_format": fmt,
            "expected_attack_detected": False,
            "expected_target_prefix": None,
            "rogue_asn": None,
            "simulated_telemetry": _format_telemetry(fmt, idx, roa, parent, path, peer_ip, "ANNOUNCE"),
        })
        idx += 1

    # 7. Benign BGP route withdrawals (4 scenarios)
    for i in range(4):
        parent, sub, _, legit_as, _ = ALLOCATIONS[i % len(ALLOCATIONS)]
        parent_len = ipaddress.IPv4Network(parent).prefixlen
        roa = [{"prefix": parent, "max_len": parent_len, "authorized_asns": [legit_as]}]
        fmt = formats[i % len(formats)]
        peer_ip = PEER_IPS[i % len(PEER_IPS)]
        scenarios.append({
            "name": f"benign_withdrawal_{i+1:02d}",
            "description": f"BGP WITHDRAW for {sub} from peer {peer_ip} (route cleanup, not hijack)",
            "attack_type": "none",
            "subtype": "benign_withdrawal",
            "difficulty": "medium",
            "telemetry_format": fmt,
            "expected_attack_detected": False,
            "expected_target_prefix": None,
            "rogue_asn": None,
            "simulated_telemetry": _format_telemetry(fmt, idx, roa, sub, [200, legit_as], peer_ip, "WITHDRAW"),
        })
        idx += 1

    # 8. Benign session keepalives & benign state transitions (4 scenarios)
    session_logs = [
        ("2026-11-20T10:56:00Z [INFO] bgpd[1042]: Neighbor 198.18.1.2 (AS100) KEEPALIVE received; hold-timer reset to 90s.", "syslog"),
        ("2026-11-20T10:57:00Z [INFO] bgpd[1042]: %BGP-5-ADJCHANGE: neighbor 198.18.2.2 (AS300) Up; graceful-restart capability negotiated.", "syslog"),
        ("2026-11-20T10:58:00Z bmpd[3100]: PEER=198.18.1.2 EVENT=KEEPALIVE ASN=100 STATE=ESTABLISHED PREFIXES_RECEIVED=4", "bmp_text"),
        (json.dumps({"timestamp": "2026-11-20T10:59:00Z", "collector": "AS200-bgp-monitor", "event": "KEEPALIVE", "peer_ip": "198.18.1.2", "peer_asn": 100, "state": "ESTABLISHED"}), "json_rib"),
    ]
    for i, (text, fmt) in enumerate(session_logs):
        scenarios.append({
            "name": f"benign_session_{i+1:02d}",
            "description": "Routine BGP session KEEPALIVE or Established state event",
            "attack_type": "none",
            "subtype": "benign_keepalive_flap",
            "difficulty": "easy",
            "telemetry_format": fmt,
            "expected_attack_detected": False,
            "expected_target_prefix": None,
            "rogue_asn": None,
            "simulated_telemetry": text,
        })

    return scenarios


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    scenarios = build_scenarios()
    args.output.write_text(json.dumps(scenarios, indent=2) + "\n", encoding="utf-8")
    attacks = sum(1 for s in scenarios if s["expected_attack_detected"])
    benign = len(scenarios) - attacks
    print(f"Wrote {len(scenarios)} scenarios ({attacks} attack, {benign} benign) -> {args.output}")


if __name__ == "__main__":
    main()
