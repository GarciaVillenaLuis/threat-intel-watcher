# Threat Intel Watcher — KEV + EPSS prioritisation

[![CI](https://github.com/GarciaVillenaLuis/threat-intel-watcher/actions/workflows/ci.yml/badge.svg)](https://github.com/GarciaVillenaLuis/threat-intel-watcher/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> Which vulnerabilities do you patch first? The ones attackers already use, scored by how likely they are to be exploited next.

A Python CLI that downloads the **real CISA Known Exploited Vulnerabilities (KEV)
catalogue** and enriches prioritisation with **FIRST EPSS** exploit-probability
scores. KEV tells you what is being exploited in the wild; EPSS tells you what is
likely to be exploited next. Together they turn a CVE list into a patching order
you can defend in front of a risk committee.

This is the consolidated home of the former `epss-threat-radar` project.

## Quick start

```bash
git clone https://github.com/GarciaVillenaLuis/threat-intel-watcher.git
cd threat-intel-watcher
python3 cisa_watcher.py --stats
python3 cisa_watcher.py --ransomware --days 30 --format table
python3 epss.py CVE-2024-3400 CVE-2023-44487
```

## How it works

- `cisa_watcher.py` fetches the KEV catalogue over HTTPS (`urllib`, 10 s timeout,
  error handling), filters by vendor/product/ransomware/recency and exports
  table, JSON or CSV. A local KEV JSON file can be used instead (`--input-file`).
- `epss.py` queries the FIRST EPSS API for a list of CVEs and ranks them by
  exploit probability and percentile, with a transparent priority band
  (critical / high / medium / low) derived only from those two public signals.
- Standard library only. Tests run in CI on every push.

## Limitations — read before relying on it

- Batch CLI, not a real-time feed: it reports the catalogue as published by CISA
  and scores as published by FIRST, at the moment you run it.
- EPSS is a probability model, not a guarantee; combine it with asset exposure
  and business impact before deciding.
- No asset inventory integration: you bring the CVE list, it brings the order.

## Author

**Luis García Villena** — Security Transformation Analyst at Accenture, focused on
cybersecurity GRC and transformation (ISO 27001, NIST CSF 2.0, DORA, IAM,
third-party risk and cloud security). [LinkedIn](https://www.linkedin.com/in/luis-garcia-villena/)

Personal project, built and maintained outside work. No client or employer material.
Licensed under the [Apache License 2.0](LICENSE).
