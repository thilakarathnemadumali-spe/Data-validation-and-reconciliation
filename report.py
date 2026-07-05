"""
Report Generator
-----------------
Produces a plain-text governance summary report and a CSV export
of all identified gaps, suitable for stakeholder review.
"""

import os
import pandas as pd
from datetime import datetime


def print_summary(findings: dict, quality: dict):
    """Prints a console summary report."""

    width = 62
    print("\n" + "=" * width)
    print(" ASSET INTELLIGENCE REPORT".center(width))
    print(f" Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}".center(width))
    print("=" * width)

    # Data Quality Score
    print("\n  DATA QUALITY SCORE (Active CMDB records)")
    print("  " + "-" * 44)
    print(f"  Total active assets       : {quality['total_active_assets']}")
    print(f"  Owner assigned            : {quality['has_owner_pct']}%")
    print(f"  Classification assigned   : {quality['has_classification_pct']}%")
    print(f"  Updated within 90 days    : {quality['updated_90days_pct']}%")
    print(f"  ── OVERALL QUALITY SCORE  : {quality['overall_quality_pct']}% ──")

    # Gap Summary
    print("\n  GAP SUMMARY")
    print("  " + "-" * 44)

    gap_map = {
        "high_risk_unknowns":       ("🔴 CRITICAL — Unknown + critical vulns", True),
        "unknown_assets":           ("🟠 Unknown assets (not in CMDB)", False),
        "unscanned_assets":         ("🟡 Assets not in vulnerability scanner", False),
        "missing_owners":           ("🟡 Active assets with no owner", False),
        "missing_classifications":  ("🟡 Active assets with no classification", False),
        "stale_records":            ("🔵 Stale CMDB records (>90 days)", False),
    }

    for key, (label, is_critical) in gap_map.items():
        count = len(findings.get(key, []))
        flag = " ← ACTION REQUIRED" if is_critical and count > 0 else ""
        print(f"  {label:<46} {count:>3}{flag}")

    print("\n" + "=" * width + "\n")


def export_gaps(findings: dict, output_dir: str):
    """Exports all gap findings to a single CSV for stakeholder follow-up."""
    os.makedirs(output_dir, exist_ok=True)

    all_gaps = []
    for key, df in findings.items():
        if not df.empty:
            subset = df.copy()
            subset["finding_category"] = key
            all_gaps.append(subset)

    if all_gaps:
        combined = pd.concat(all_gaps, ignore_index=True)
        path = os.path.join(output_dir, f"gap_report_{datetime.now().strftime('%Y%m%d')}.csv")
        combined.to_csv(path, index=False)
        print(f"  Gap report exported → {path}\n")
    else:
        print("  No gaps found.\n")
