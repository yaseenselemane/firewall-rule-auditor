# Firewall Rule Auditor

[![tests](https://github.com/yaseenselemane/firewall-rule-auditor/actions/workflows/tests.yml/badge.svg)](https://github.com/yaseenselemane/firewall-rule-auditor/actions/workflows/tests.yml)

A Python script that reads a list of firewall rules and finds the ones that are risky, never used, or cancelled out by a rule above them. No packages to install.

## Run it

```
python rule_auditor.py samples/rules.csv
```

```
8 rules, 5 findings

  [HIGH] rule 20: opens Remote Desktop to any source
  [HIGH] rule 40: never works: rule 30 above it does the opposite
  [LOW] rule 60: never used: rule 50 already does the same
  [MEDIUM] rule 70: lets 192.168.20.0/24 reach anything on any port
  [MEDIUM] rule end: no final 'deny any any' rule, so check what the firewall does by default
```

Rule 40 shows why order matters. It allows guests to use a printer, but rule 30 above it already blocks guests from the whole office, so printing never works.

## Input

A CSV with the columns `id, action, protocol, source, destination, port`. Rules are read from top to bottom and the first match wins, as on Cisco ACLs, pfSense and most firewalls.

## Limits

- It compares rules two at a time. A rule hidden by several rules together is not found.
- "Any source" is treated as the internet. On an internal firewall that may be fine.
- IPv4 only, and no address groups or port lists. Write one rule per line.

One test compares 300 random rule pairs against every possible packet in a small network, to prove the "never used" logic is right.

## Tests

```
python -m unittest -v
```

GitHub Actions runs them on every push.
