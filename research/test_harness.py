"""Offline tests; these results are not live research measurements."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_research as research


class ResearchTests(unittest.TestCase):
    def test_withdrawal_on_fresh_lab_is_noop(self):
        lab = object.__new__(research.Lab)
        with patch.object(lab, 'vty', return_value='router bgp 666\n address-family ipv4 unicast\n') as vty:
            lab.announce(False)
            vty.assert_called_once_with(666, 'show running-config')

    def test_withdrawal_removes_existing_announcement(self):
        lab = object.__new__(research.Lab)
        with patch.object(lab, 'vty', side_effect=['router bgp 666\n  network 10.100.1.0/24\n', '']) as vty:
            lab.announce(False)
            self.assertEqual(vty.call_count, 2)
            self.assertEqual(vty.call_args.args[-1], 'no network 10.100.1.0/24')

    def test_config_read_failure_is_not_ignored(self):
        lab = object.__new__(research.Lab)
        with patch.object(lab, 'vty', side_effect=RuntimeError('bgpd unavailable')):
            with self.assertRaisesRegex(RuntimeError, 'bgpd unavailable'):
                lab.announce(False)

    def test_best_origin_ignores_unselected_attack(self):
        table = {'routes': {research.PREFIX: [
            {'path': '666', 'bestpath': False}, {'path': '200 100', 'bestpath': True}]}}
        self.assertEqual(research.best_origin(table, research.PREFIX), 100)
        self.assertIsNone(research.best_origin(table, '192.0.2.0/24'))

    def test_as_set_not_misread_as_origin(self):
        table = {'routes': {research.PREFIX: [{'path': '200 {100,666}', 'bestpath': {'overall': True}}]}}
        self.assertIsNone(research.best_origin(table, research.PREFIX))

    def test_missing_receiver_statistics_is_error(self):
        with self.assertRaises(ValueError):
            research.receiver_metrics({'end': {}})

    def test_receiver_throughput_units(self):
        metrics = research.receiver_metrics({'end': {'sum': {'bytes': 12500000, 'bits_per_second': 100000000}}})
        self.assertEqual(metrics['received_mbps'], 100)

    def test_isolated_topology(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(research, 'LAB', Path(directory)):
            research.prepare()
            topo = json.loads((Path(directory)/'topology.clab.yml').read_text())
            self.assertEqual(topo['name'], 'bgp-research')
            self.assertEqual(set(topo['topology']['nodes']), {'AS100', 'AS200', 'AS300', 'AS666'})
            self.assertEqual(len(topo['topology']['links']), 3)
            config = (Path(directory)/'AS666/frr.conf').read_text()
            self.assertNotIn('network 10.100.1.0/24', config)
            self.assertIn('ip address 10.100.1.10/24', config)

    def test_cleanup_iptables_matches_inserted_rule(self):
        class FakeLab:
            def __init__(self):
                self.calls = []
            def run(self, asn, args):
                self.calls.append((asn, args))
        lab = FakeLab()
        research.enforce(lab, 'iptables', Path('.'))
        research.remove_filter(lab, 'iptables')
        insert = lab.calls[0][1]
        delete = lab.calls[1][1]
        self.assertEqual(insert[4:], delete[3:])


if __name__ == '__main__':
    unittest.main()
