# Asset Intelligence Tool

A lightweight Python tool demonstrating core **asset visibility and data governance** concepts used in enterprise cybersecurity — specifically the discipline of reconciling fragmented asset data from multiple sources into a single trusted, governed inventory.

---

## What it does

This tool simulates the data reconciliation problem at the heart of enterprise asset intelligence:

| Source | What it represents |
|---|---|
| `cmdb_export.csv` | The organisation's Configuration Management Database — the intended source of truth |
| `endpoint_scan.csv` | Output from an endpoint security agent (e.g. CrowdStrike, Defender) — what is actually visible |
| `vuln_scanner.csv` | Output from a vulnerability scanner (e.g. Qualys, Tenable) — what is exposed |

The tool reconciles all three, identifies gaps, scores data quality, and exports a governance report.

---

## Gap types detected

| Gap | Why it matters |
|---|---|
| **Unknown assets** | Seen by scanners, not in CMDB — unowned, unclassified, invisible to security controls |
| **CRITICAL: Unknown + critical vulns** | Unknown asset with active critical vulnerabilities — highest priority |
| **Unscanned assets** | In CMDB but missing from vulnerability scanner — blind spot for patching |
| **Missing owner** | No accountable party assigned — cannot escalate or remediate |
| **Missing classification** | No data sensitivity label — cannot apply correct security controls |
| **Stale records** | Not updated in 90+ days — may not reflect current state |

---

## Data quality scoring

The tool scores CMDB quality across three dimensions:

- **Owner assigned** — % of active assets with a named owner
- **Classification assigned** — % with a data/security classification
- **Recently updated** — % updated within the last 90 days

These map directly to the governance KPIs used in enterprise asset management programmes.

---

## How to run

```bash
# Clone the repo
git clone https://github.com/thilakarathnemadumali-spe/asset-intelligence-tool.git
cd asset-intelligence-tool

# Install dependencies
pip install -r requirements.txt

# Run the tool
python main.py
```

---

## Example output

```
==============================================================
              ASSET INTELLIGENCE REPORT
              Generated: 2025-07-05 14:30
==============================================================

  DATA QUALITY SCORE (Active CMDB records)
  --------------------------------------------
  Total active assets       : 9
  Owner assigned            : 88.9%
  Classification assigned   : 77.8%
  Updated within 90 days    : 66.7%
  ── OVERALL QUALITY SCORE  : 77.8% ──

  GAP SUMMARY
  --------------------------------------------
  🔴 CRITICAL — Unknown + critical vulns         2  ← ACTION REQUIRED
  🟠 Unknown assets (not in CMDB)                2
  🟡 Assets not in vulnerability scanner         4
  🟡 Active assets with no owner                 1
  🟡 Active assets with no classification        1
  🔵 Stale CMDB records (>90 days)               2
==============================================================

  Gap report exported → reports/gap_report_20250705.csv
```

---

## Project structure

```
asset-intelligence-tool/
├── main.py                  # Entry point — runs the full pipeline
├── requirements.txt
├── data/
│   ├── cmdb_export.csv      # Simulated CMDB data
│   ├── endpoint_scan.csv    # Simulated endpoint agent scan
│   └── vuln_scanner.csv     # Simulated vulnerability scanner output
├── src/
│   ├── reconcile.py         # Core reconciliation and quality scoring logic
│   └── report.py            # Console and CSV report generation
└── reports/                 # Generated gap reports (git-ignored)
```

---

## Concepts demonstrated

This project is a practical implementation of the data governance principles behind enterprise asset visibility programmes:

- **Multi-source reconciliation** — the same discipline as reconciling CMDB vs endpoint vs security tooling data in a real enterprise
- **Ownership and accountability** — every gap record needs an owner before it can be remediated
- **Data quality KPIs** — completeness, accuracy, and timeliness as measurable governance metrics
- **Exposure identification** — connecting unknown assets to vulnerability data to prioritise risk
- **Audit-ready output** — CSV export designed for stakeholder follow-up and tracking

---

## Background

This project was built to deepen practical understanding of IT asset management and CMDB reconciliation concepts, alongside formal study of information security management (MSc, Örebro University 2026) and governance frameworks including ISO/IEC 27001 and NIS2.

---

*This is a conceptual/educational project using simulated data. No real asset or organisational data is included.*
