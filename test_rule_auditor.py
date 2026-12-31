import csv
import random
import unittest
from ipaddress import ip_address
from pathlib import Path

from rule_auditor import COLUMNS, audit, covers, read_rule

SAMPLES = Path(__file__).parent / "samples"


def rule(text):
    return read_rule(dict(zip(COLUMNS, text.split())))


def load(name):
    with open(SAMPLES / name, newline="") as file:
        return [read_rule(row) for row in csv.DictReader(file)]


class Tests(unittest.TestCase):
    def test_sample(self):
        self.assertEqual([(s, i) for s, i, _ in audit(load("rules.csv"))],
                         [("HIGH", "20"), ("HIGH", "40"), ("LOW", "60"), ("MEDIUM", "70"), ("MEDIUM", "end")])

    def test_clean_sample(self):
        self.assertEqual(audit(load("clean-rules.csv")), [])

    def test_wide_open_rules(self):
        self.assertIn("anywhere", audit([rule("1 allow any any any any")])[0][2])
        self.assertIn("every port", audit([rule("1 allow tcp any 10.0.0.1/32 any")])[0][2])
        self.assertIn("SMB", audit([rule("1 allow tcp any 10.0.0.1/32 400-500")])[0][2])

    def test_udp_on_a_tcp_service_port_is_not_flagged(self):
        self.assertEqual([i for _, i, _ in audit([rule("1 allow udp any 10.0.0.1/32 445")])], ["end"])

    def test_covers_agrees_with_real_packets(self):
        rng = random.Random(5)
        nets = ["any", "10.0.0.0/30", "10.0.0.0/31", "10.0.0.2/31", "10.0.0.1/32"]
        ports = ["any", "1-3", "2", "2-4"]
        protocols = ["any", "tcp", "udp"]
        hosts = [ip_address(f"10.0.0.{n}") for n in range(5)]
        packets = [(p, s, d, n) for p in ("tcp", "udp", "icmp") for s in hosts for d in hosts for n in range(6)]

        def matches(r, packet):
            protocol, source, destination, port = packet
            return (r["protocol"] in ("any", protocol) and source in r["source"]
                    and destination in r["destination"] and r["port"][0] <= port <= r["port"][1])

        for _ in range(300):
            a, b = (rule(f"1 allow {rng.choice(protocols)} {rng.choice(nets)} {rng.choice(nets)} {rng.choice(ports)}")
                    for _ in range(2))
            self.assertEqual(covers(a, b), all(matches(a, p) for p in packets if matches(b, p)), (a, b))

    def test_bad_input(self):
        for text in ("1 permit tcp any any 80", "1 allow gre any any 80", "1 allow tcp 10.0.0.1/24 any 80",
                     "1 allow tcp any any 90-80", "1 allow tcp any any 70000", "1 allow tcp any any"):
            with self.assertRaises(ValueError):
                rule(text)


if __name__ == "__main__":
    unittest.main()
