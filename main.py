"""
Asset Intelligence Tool
========================
A lightweight Python tool that demonstrates core asset visibility
and data governance concepts used in enterprise cybersecurity:

  - Multi-source data reconciliation (CMDB + endpoint scan + vuln scanner)
  - Unknown asset detection
  - Data quality scoring (ownership, classification, staleness)
  - Vulnerability blind spot identification
  - Governance gap reporting

Built as a conceptual project to demonstrate the data governance
discipline behind enterprise asset intelligence programmes.

Author : Madumali Thilakarathne
GitHub : github.com/thilakarathnemadumali-spe
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from reconcile import load_data, reconcile, data_quality_score
from report import print_summary, export_gaps


def main():
    DATA_DIR    = os.path.join(os.path.dirname(__file__), "data")
    REPORT_DIR  = os.path.join(os.path.dirname(__file__), "reports")

    print("\n  Loading asset data from three sources...")
    cmdb, endpoint, vuln = load_data(DATA_DIR)
    print(f"  CMDB records        : {len(cmdb)}")
    print(f"  Endpoint scan hosts : {len(endpoint)}")
    print(f"  Vulnerability hosts : {len(vuln)}")

    print("\n  Running reconciliation...")
    findings = reconcile(cmdb, endpoint, vuln, stale_days=90)

    print("\n  Calculating data quality score...")
    quality = data_quality_score(cmdb)

    print_summary(findings, quality)
    export_gaps(findings, REPORT_DIR)


if __name__ == "__main__":
    main()
