"""Find risky, useless and conflicting rules in a firewall rule list.

Usage: python rule_auditor.py samples/rules.csv
Columns: id, action, protocol, source, destination, port. Rules are read top to bottom and the first match wins.
"""
import csv
import sys
from ipaddress import ip_network

ANY = ip_network("0.0.0.0/0")
RISKY_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 3306: "MySQL", 3389: "Remote Desktop",
               5432: "PostgreSQL", 5900: "VNC"}
COLUMNS = ("id", "action", "protocol", "source", "destination", "port")


def read_rule(row):
    if any(not (row.get(c) or "").strip() for c in COLUMNS):
        raise ValueError(f"rule {row.get('id') or '?'}: every column needs a value")
    row = {c: row[c].strip().lower() for c in COLUMNS}
    if row["action"] not in ("allow", "deny"):
        raise ValueError(f"rule {row['id']}: action must be allow or deny")
    if row["protocol"] not in ("any", "tcp", "udp", "icmp"):
        raise ValueError(f"rule {row['id']}: protocol must be tcp, udp, icmp or any")
    try:
        for side in ("source", "destination"):
            row[side] = ANY if row[side] == "any" else ip_network(row[side])
        first, _, last = row["port"].partition("-")
        row["port"] = (0, 65535) if row["port"] == "any" else (int(first), int(last or first))
    except ValueError as error:
        raise ValueError(f"rule {row['id']}: {error}") from None
    if not 0 <= row["port"][0] <= row["port"][1] <= 65535:
        raise ValueError(f"rule {row['id']}: bad port range")
    if row["source"].version != 4 or row["destination"].version != 4:
        raise ValueError(f"rule {row['id']}: only IPv4 is supported")
    return row


def covers(first, second):
    """True if every packet that matches `second` also matches `first`."""
    return (first["protocol"] in ("any", second["protocol"])
            and second["source"].subnet_of(first["source"])
            and second["destination"].subnet_of(first["destination"])
            and first["port"][0] <= second["port"][0] and second["port"][1] <= first["port"][1])


def audit(rules):
    """Return (severity, rule id, problem) in rule order.

    shortcut: a rule is compared with one earlier rule at a time, so a rule hidden by several together is missed
    """
    found = []
    for number, rule in enumerate(rules):
        hidden_by = next((r for r in rules[:number] if covers(r, rule)), None)
        if hidden_by:
            if hidden_by["action"] == rule["action"]:
                found.append(("LOW", rule["id"], f"never used: rule {hidden_by['id']} already does the same"))
            else:
                found.append(("HIGH", rule["id"], f"never works: rule {hidden_by['id']} above it does the opposite"))
            continue
        if rule["action"] == "deny":
            continue
        low, high = rule["port"]
        if rule["source"] == ANY and rule["destination"] == ANY and (low, high) == (0, 65535):
            found.append(("HIGH", rule["id"], "allows everything from anywhere to anywhere"))
        elif rule["source"] == ANY:
            open_ports = [name for port, name in RISKY_PORTS.items()
                          if low <= port <= high and rule["protocol"] in ("tcp", "any")]
            if (low, high) == (0, 65535) and rule["protocol"] != "icmp":
                found.append(("HIGH", rule["id"], f"opens every port on {rule['destination']} to any source"))
            elif open_ports:
                found.append(("HIGH", rule["id"], f"opens {', '.join(open_ports)} to any source"))
        elif rule["destination"] == ANY and (low, high) == (0, 65535) and rule["protocol"] == "any":
            found.append(("MEDIUM", rule["id"], f"lets {rule['source']} reach anything on any port"))
    everything = {"protocol": "any", "source": ANY, "destination": ANY, "port": (0, 65535)}
    if not any(r["action"] == "deny" and covers(r, everything) for r in rules):
        found.append(("MEDIUM", "end", "no final 'deny any any' rule, so check what the firewall does by default"))
    return found


def main(path):
    try:
        with open(path, newline="", encoding="utf-8-sig") as file:
            rules = [read_rule(row) for row in csv.DictReader(file)]
    except (OSError, ValueError) as error:
        sys.exit(f"Cannot use {path}: {error}")
    found = audit(rules)
    print(f"{len(rules)} rules, {len(found)} findings\n")
    for severity, rule_id, problem in found:
        print(f"  [{severity}] rule {rule_id}: {problem}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
