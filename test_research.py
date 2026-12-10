#!/usr/bin/env python3
"""Isolated four-AS live validation. See research/README.md for scope and setup."""
import argparse
import csv
import hashlib
import json
import platform
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import runner

ROOT = Path(__file__).resolve().parent
LAB = ROOT / 'research' / 'lab'
PREFIX = '10.100.1.0/24'
TARGET = '10.100.1.10'
CLEAN = '10.100.2.10'


def command(args, timeout=30):
    result = subprocess.run([str(a) for a in args], text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f'{args}: {result.stderr.strip()} {result.stdout.strip()}')
    return result.stdout


def prepare():
    """Generate a distinct lab; no existing project configuration is overwritten."""
    LAB.mkdir(parents=True, exist_ok=True)
    nodes = {}
    peers = {100: [('198.18.1.2', 200)], 200: [('198.18.1.1', 100), ('198.18.2.1', 300), ('198.18.3.1', 666)],
             300: [('198.18.2.2', 200)], 666: [('198.18.3.2', 200)]}
    interfaces = {100: [('eth1', '198.18.1.1/30'), ('lo', '10.100.1.10/16'), ('lo', '10.100.2.10/32')],
                  200: [('eth1', '198.18.1.2/30'), ('eth2', '198.18.2.2/30'), ('eth3', '198.18.3.2/30')],
                  300: [('eth1', '198.18.2.1/30'), ('lo', '10.30.0.1/24')],
                  666: [('eth1', '198.18.3.1/30'), ('lo', '10.100.1.10/24')]}
    for asn in peers:
        folder = LAB / f'AS{asn}'
        folder.mkdir(exist_ok=True)
        lines = ['frr version 8.4.1', 'frr defaults traditional', f'hostname AS{asn}', 'log stdout']
        for interface, address in interfaces[asn]:
            lines += [f'interface {interface}', f' ip address {address}', '!']
        lines += [f'router bgp {asn}', f' bgp router-id 10.255.{asn // 256}.{asn % 256}', ' no bgp ebgp-requires-policy']
        for ip, remote in peers[asn]:
            lines += [f' neighbor {ip} remote-as {remote}']
        lines += [' address-family ipv4 unicast']
        if asn in (100, 300):
            lines += ['  network ' + ('10.100.0.0/16' if asn == 100 else '10.30.0.0/24')]
        lines += [' exit-address-family', '!']
        (folder / 'frr.conf').write_text('\n'.join(lines)+'\n', encoding='utf-8')
        shutil.copyfile(ROOT / 'configs/AS100/daemons', folder / 'daemons')
        nodes[f'AS{asn}'] = dict(kind='linux', image='frrouting/frr:v8.4.1',
            binds=[f'{folder.as_posix()}/frr.conf:/etc/frr/frr.conf', f'{folder.as_posix()}/daemons:/etc/frr/daemons'],
            sysctls={'net.ipv4.ip_forward': '1'})
    topology = dict(name='bgp-research', topology=dict(nodes=nodes, links=[
        dict(endpoints=[f'AS{asn}:eth1', f'AS200:eth{i}']) for i, asn in enumerate((100, 300, 666), 1)]))
    # JSON is valid YAML and avoids requiring another Python dependency.
    (LAB / 'topology.clab.yml').write_text(json.dumps(topology, indent=2), encoding='utf-8')
    print(f'Prepared {LAB / "topology.clab.yml"}')


def best_origin(table, prefix):
    paths = table.get('routes', {}).get(prefix, [])
    for path in paths:
        best = path.get('bestpath')
        if best is True or isinstance(best, dict) and best.get('overall'):
            tokens = path.get('path', '').split()
            if tokens and tokens[-1].isdigit():
                return int(tokens[-1])
    return None


class Lab:
    def __init__(self):
        self.pids = {}
        for asn in (100, 200, 300, 666):
            name = f'clab-bgp-research-AS{asn}'
            pid = int(command(['docker', 'inspect', '-f', '{{.State.Pid}}', name]).strip())
            if pid <= 0:
                raise RuntimeError(f'{name} is not running')
            self.pids[asn] = pid
            # Prevent Docker Desktop PID collisions from targeting an unrelated namespace.
            inside = json.loads(command(['docker', 'exec', name, 'ip', '-j', 'link', 'show', 'eth1']))
            outside = json.loads(self.run(asn, ['ip', '-j', 'link', 'show', 'eth1']))
            if inside[0]['address'] != outside[0]['address']:
                raise RuntimeError('Docker namespace mismatch; use Docker Engine inside this WSL distro')

    def args(self, asn, args):
        return ['nsenter', '-t', str(self.pids[asn]), '-n', *map(str, args)]

    def run(self, asn, args, timeout=30):
        return command(self.args(asn, args), timeout)

    def vty(self, asn, *commands):
        args = ['docker', 'exec', f'clab-bgp-research-AS{asn}', 'vtysh']
        for c in commands:
            args += ['-c', c]
        output = command(args)
        if '% ' in output or 'Unknown command' in output:
            raise RuntimeError(output)
        return output

    def announce(self, enabled):
        if not enabled:
            # A fresh lab has no attack announcement. FRR returns an error for
            # removing a nonexistent network, so inspect config before deleting.
            config = self.vty(666, 'show running-config')
            if not any(line.strip() == 'network ' + PREFIX for line in config.splitlines()):
                return
        self.vty(666, 'configure terminal', 'router bgp 666', 'address-family ipv4 unicast',
                 ('' if enabled else 'no ') + 'network ' + PREFIX)

    def wait_route(self, attack, timeout=30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            table = json.loads(self.vty(200, 'show bgp ipv4 unicast json'))
            route = json.loads(self.run(200, ['ip', '-j', 'route', 'get', TARGET]))
            if attack:
                ready = best_origin(table, PREFIX) == 666 and route[0].get('gateway') == '198.18.3.1'
            else:
                ready = PREFIX not in table.get('routes', {}) and route[0].get('gateway') == '198.18.1.1'
            if ready:
                return dict(bgp=table, forwarding=route)
            time.sleep(.25)
        raise RuntimeError('Expected BGP and forwarding state did not converge')

    def ping(self, target):
        result = subprocess.run(self.args(300, ['ping', '-n', '-I', '10.30.0.1', '-c', '3', '-W', '1', target]),
                                text=True, capture_output=True, timeout=8)
        if result.returncode not in (0, 1):
            raise RuntimeError(result.stderr)
        return dict(reachable=result.returncode == 0, output=result.stdout)

    def traffic(self, server_asn, target, seconds, port):
        # Host iperf3 executes in the router network namespace, without changing its image.
        server = subprocess.Popen(self.args(server_asn, ['iperf3', '-s', '-1', '-B', target, '-p', str(port), '-J']),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(.3)
            if server.poll() is not None:
                raise RuntimeError('iperf3 server could not start: ' + server.communicate()[1])
            client = json.loads(self.run(300, ['iperf3', '-B', '10.30.0.1', '-c', target, '-p', str(port), '-u', '-b', '100M',
                                             '-t', str(seconds), '-J'], timeout=seconds+15))
            out, err = server.communicate(timeout=10)
            receiver = json.loads(out)
            if server.returncode or client.get('error') or receiver.get('error'):
                raise RuntimeError(f'iperf failed: {client.get("error")} {receiver.get("error")} {err}')
            metrics = receiver_metrics(receiver)
            if metrics['received_bytes'] <= 0:
                raise RuntimeError('Traffic receiver reported zero delivered bytes')
            return dict(client=client, receiver=receiver, receiver_asn=server_asn, **metrics)
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.communicate()


def receiver_metrics(receiver):
    end = receiver.get('end', {})
    total = end.get('sum_received') or end.get('sum')
    if not total or 'bytes' not in total or 'bits_per_second' not in total:
        raise ValueError('iperf receiver JSON is missing throughput metrics')
    return dict(received_bytes=total['bytes'], received_mbps=total['bits_per_second']/1e6,
                lost_percent=total.get('lost_percent'), packets=total.get('packets'))


def enforce(lab, method, folder):
    if method == 'iptables':
        lab.run(200, ['iptables', '-I', 'FORWARD', '1', '-i', 'eth2', '-d', PREFIX, '-m', 'comment',
                      '--comment', 'bgp-research', '-j', 'DROP'])
        return dict(compile_s=None, attach_s=None, verifier_status='not_applicable')
    net, mask, _ = runner.parse_cidr_to_hex(PREFIX)
    source = (ROOT / 'ebpf_template.c').read_text()
    source = source.replace('__TARGET_NET__', net).replace('__TARGET_MASK__', mask).replace('__FILTER_MODE__', '1')
    c_file, obj = folder / 'filter.c', folder / 'filter.o'
    c_file.write_text(source)
    start = time.perf_counter()
    include = '/usr/include/' + command(['gcc', '-dumpmachine']).strip()
    command(['clang', '-O2', '-g', '-I'+include, '-target', 'bpf', '-c', c_file, '-o', obj])
    compiled = time.perf_counter()
    result = subprocess.run(lab.args(200, ['ip', '-force', 'link', 'set', 'dev', 'eth2', 'xdpgeneric',
                                         'obj', obj, 'sec', 'xdp']), text=True, capture_output=True, timeout=30)
    (folder / 'attach.log').write_text(result.stdout+result.stderr)
    if result.returncode:
        raise RuntimeError('XDP load/attach failed; inspect attach.log (not every load failure is a verifier rejection)')
    return dict(compile_s=compiled-start, attach_s=time.perf_counter()-compiled,
                verifier_status='accepted_on_load', template_sha256=hashlib.sha256(source.encode()).hexdigest())


def remove_filter(lab, method):
    if method == 'xdp':
        lab.run(200, ['ip', 'link', 'set', 'dev', 'eth2', 'xdpgeneric', 'off'])
    else:
        lab.run(200, ['iptables', '-D', 'FORWARD', '-i', 'eth2', '-d', PREFIX, '-m', 'comment',
                      '--comment', 'bgp-research', '-j', 'DROP'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--prepare', action='store_true')
    p.add_argument('--run', action='store_true', help='Mutates only the separately deployed bgp-research lab')
    p.add_argument('--repeats', type=int, default=20)
    p.add_argument('--seconds', type=int, default=5)
    p.add_argument('--methods', nargs='+', choices=['xdp', 'iptables'], default=['xdp', 'iptables'])
    p.add_argument('--model', default=runner.OLLAMA_MODEL)
    args = p.parse_args()
    if args.prepare:
        prepare()
        return 0
    if not args.run:
        p.print_help()
        return 0
    if args.repeats < 1 or args.seconds < 1:
        p.error('repeats and seconds must be positive')
    if platform.system() != 'Linux':
        p.error('Run live tests inside Linux/WSL2')
    for tool in ('docker', 'nsenter', 'ip', 'iperf3', 'ping', 'clang', 'gcc', 'iptables'):
        if not shutil.which(tool):
            p.error(f'Missing executable: {tool}')
    lab = Lab()
    existing = json.loads(lab.run(200, ['ip', '-j', '-d', 'link', 'show', 'eth2']))
    if existing[0].get('xdp', {}).get('attached') not in (None, 'off'):
        p.error('Existing XDP program on research AS200:eth2; remove it explicitly before testing')
    folder = ROOT / 'research' / 'results' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    folder.mkdir(parents=True)
    runner.OLLAMA_MODEL = args.model
    metadata = dict(platform=platform.platform(), model=args.model, repeats=args.repeats, seconds=args.seconds,
        offered_udp_mbps=100, enforcement='AS200 eth2 ingress; destination-prefix quarantine',
        telemetry='FRR RIB polling, 250ms plus command overhead', injection='FRR network command',
        limitations=['No BMP/pybgpstream', 'No ExaBGP', 'No template retrieval', 'No manual/Ansible baseline',
                     'No CPU per dropped packet or XDP map counters', 'Blocked ping is not packet-level containment timing',
                     'Destination quarantine does not restore victim-prefix availability'])
    metadata['versions'] = {tool: command(cmd) for tool, cmd in {
        'clang': ['clang', '--version'], 'iperf3': ['iperf3', '--version'],
        'docker': ['docker', 'version'], 'iptables': ['iptables', '--version']}.items()}
    rows = []
    def save():
        summary = {}
        for method in args.methods:
            group = [r for r in rows if r['method'] == method]
            times = [r['deployment_s'] for r in group if r['status'] == 'passed']
            summary[method] = dict(attempts=len(group), passed=sum(r['status'] == 'passed' for r in group),
                                   median_deployment_s=statistics.median(times) if times else None)
        (folder / 'results.json').write_text(json.dumps(dict(metadata=metadata, trials=rows, summary=summary), indent=2))
        if rows:
            with (folder / 'trials.csv').open('w', newline='') as f:
                fields = list(dict.fromkeys(k for r in rows for k in r if not isinstance(r[k], (dict, list))))
                w = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
                w.writeheader()
                w.writerows(rows)
    try:
        for trial in range(1, args.repeats+1):
            # Alternate order to reduce systematic warm-cache bias.
            methods = args.methods if trial % 2 else list(reversed(args.methods))
            for method in methods:
                row = dict(trial=trial, method=method, status='failed')
                rows.append(row)
                work = folder / f'{trial}-{method}'
                work.mkdir()
                attempted = False
                try:
                    lab.announce(False)
                    row['baseline_route'] = lab.wait_route(False)
                    row['baseline_traffic'] = lab.traffic(100, TARGET, args.seconds, 5201)
                    row['baseline_mbps'] = row['baseline_traffic']['received_mbps']
                    start = time.perf_counter()
                    lab.announce(True)
                    evidence = lab.wait_route(True)
                    row['detection_s'] = time.perf_counter()-start
                    row['attack_route'] = evidence
                    # Actual router evidence, not the canned scenarios.json alert.
                    telemetry = json.dumps(dict(authorized_origins={'10.100.0.0/16': 100}, observed=evidence,
                                                unauthorized_announced_prefix=PREFIX, observed_origin=666))
                    t = time.perf_counter()
                    decision = runner.prompt_qwen_bgp_triage(telemetry)
                    row['synthesis_s'] = time.perf_counter()-t
                    row['decision'] = decision
                    if decision.get('attack_detected') is not True or decision.get('target_cidr') != PREFIX or decision.get('filter_mode') != 1:
                        raise RuntimeError('Model decision failed exact policy validation; no filter applied')
                    row['attacker_traffic'] = lab.traffic(666, TARGET, args.seconds, 5201)
                    row['attacker_mbps'] = row['attacker_traffic']['received_mbps']
                    t = time.perf_counter()
                    attempted = True
                    row.update(enforce(lab, method, work))
                    row['deployment_s'] = time.perf_counter()-t
                    row['target_after_filter'] = lab.ping(TARGET)
                    if row['target_after_filter']['reachable']:
                        raise RuntimeError('Target is still reachable after quarantine')
                    row['unaffected_traffic'] = lab.traffic(100, CLEAN, args.seconds, 5202)
                    row['unaffected_mbps'] = row['unaffected_traffic']['received_mbps']
                    row['status'] = 'passed'
                except Exception as e:
                    row['error'] = str(e)
                finally:
                    cleanup_errors = []
                    if attempted:
                        try:
                            remove_filter(lab, method)
                        except Exception as e:
                            cleanup_errors.append(str(e))
                    try:
                        lab.announce(False)
                        row['recovery_route'] = lab.wait_route(False)
                        row['recovery_ping'] = lab.ping(TARGET)
                        if not row['recovery_ping']['reachable']:
                            cleanup_errors.append('Victim connectivity did not recover')
                    except Exception as e:
                        cleanup_errors.append(str(e))
                    if cleanup_errors:
                        row['status'] = 'failed'
                        row['cleanup_errors'] = cleanup_errors
                    save()
                print(f'{trial}/{args.repeats} {method}: {row["status"]}', flush=True)
                if row.get('error'):
                    print(f'  Trial error: {row["error"]}', flush=True)
                if row.get('cleanup_errors'):
                    for error in row['cleanup_errors']:
                        print(f'  Cleanup error: {error}', flush=True)
                    print('Stopping because cleanup failed. Details are saved in results.json.', flush=True)
                    return 1
    except KeyboardInterrupt:
        metadata['interrupted'] = True
    finally:
        save()
        print(f'Results: {folder}')
    return int(metadata.get('interrupted', False) or any(r['status'] != 'passed' for r in rows))


if __name__ == '__main__':
    sys.exit(main())
