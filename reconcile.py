"""
Asset Reconciliation Engine
----------------------------
Reconciles asset data across three sources:
  1. CMDB export        (source of truth for ownership/classification)
  2. Endpoint scan      (what security agents can actually see)
  3. Vulnerability scan (what is exposed and at risk)

Identifies:
  - Unknown assets (seen by scanners, not in CMDB)
  - Stale records (in CMDB but not seen recently)
  - Missing owners (in CMDB with no assigned owner)
  - Missing classifications (no data classification label)
  - Unscanned assets (in CMDB but not in vulnerability scanner)
  - High-risk unknowns (unknown + has critical vulnerabilities)
"""

import pandas as pd
from datetime import datetime, timedelta


def load_data(data_dir: str) -> tuple:
    cmdb = pd.read_csv(f"{data_dir}/cmdb_export.csv")
    endpoint = pd.read_csv(f"{data_dir}/endpoint_scan.csv")
    vuln = pd.read_csv(f"{data_dir}/vuln_scanner.csv")
    return cmdb, endpoint, vuln


def reconcile(cmdb: pd.DataFrame,
              endpoint: pd.DataFrame,
              vuln: pd.DataFrame,
              stale_days: int = 90) -> dict:
    """
    Core reconciliation function.
    Returns a dict of findings organised by gap type.
    """
    results = {}

    # ── 1. UNKNOWN ASSETS ──────────────────────────────────────────────────
    # Assets seen by endpoint scanner but NOT in CMDB (by IP)
    cmdb_ips = set(cmdb["ip_address"].dropna())
    endpoint_ips = set(endpoint["ip_address"].dropna())

    unknown_ips = endpoint_ips - cmdb_ips
    unknown_assets = endpoint[endpoint["ip_address"].isin(unknown_ips)].copy()
    unknown_assets["gap_type"] = "Unknown — not in CMDB"
    results["unknown_assets"] = unknown_assets

    # ── 2. STALE CMDB RECORDS ──────────────────────────────────────────────
    # Active CMDB records not updated in > stale_days
    cmdb["last_updated"] = pd.to_datetime(cmdb["last_updated"])
    cutoff = datetime.now() - timedelta(days=stale_days)
    stale = cmdb[
        (cmdb["status"] == "Active") &
        (cmdb["last_updated"] < cutoff)
    ].copy()
    stale["days_stale"] = (datetime.now() - stale["last_updated"]).dt.days
    stale["gap_type"] = "Stale record"
    results["stale_records"] = stale

    # ── 3. MISSING OWNERS ──────────────────────────────────────────────────
    # Active CMDB records with no owner assigned
    no_owner = cmdb[
        (cmdb["status"] == "Active") &
        (cmdb["owner"].isna() | (cmdb["owner"] == ""))
    ].copy()
    no_owner["gap_type"] = "Missing owner"
    results["missing_owners"] = no_owner

    # ── 4. MISSING CLASSIFICATIONS ─────────────────────────────────────────
    # Active CMDB records with no data classification
    no_class = cmdb[
        (cmdb["status"] == "Active") &
        (cmdb["classification"].isna() | (cmdb["classification"] == ""))
    ].copy()
    no_class["gap_type"] = "Missing classification"
    results["missing_classifications"] = no_class

    # ── 5. UNSCANNED ASSETS (VULNERABILITY BLIND SPOTS) ───────────────────
    # Active CMDB records that do NOT appear in the vulnerability scanner
    vuln_ips = set(vuln["ip_address"].dropna())
    unscanned = cmdb[
        (cmdb["status"] == "Active") &
        (~cmdb["ip_address"].isin(vuln_ips))
    ].copy()
    unscanned["gap_type"] = "Not in vulnerability scanner"
    results["unscanned_assets"] = unscanned

    # ── 6. HIGH-RISK UNKNOWNS ──────────────────────────────────────────────
    # Unknown assets that ALSO have critical vulnerabilities
    vuln_unknown = vuln[vuln["ip_address"].isin(unknown_ips)].copy()
    high_risk = vuln_unknown[vuln_unknown["critical_vulns"] > 0].copy()
    high_risk["gap_type"] = "CRITICAL: Unknown asset with critical vulnerabilities"
    results["high_risk_unknowns"] = high_risk

    return results


def data_quality_score(cmdb: pd.DataFrame) -> dict:
    """
    Calculates a data quality score for the CMDB (active records only).
    Returns scores per dimension and an overall percentage.
    """
    active = cmdb[cmdb["status"] == "Active"]
    total = len(active)

    if total == 0:
        return {"total": 0, "overall_pct": 0}

    scores = {
        "total_active_assets": total,
        "has_owner_pct":           round(active["owner"].notna().sum() / total * 100, 1),
        "has_classification_pct":  round(active["classification"].notna().sum() / total * 100, 1),
        "updated_90days_pct":      round(
            (active["last_updated"] >= (datetime.now() - timedelta(days=90))).sum() / total * 100, 1
        ),
    }
    scores["overall_quality_pct"] = round(
        (scores["has_owner_pct"] +
         scores["has_classification_pct"] +
         scores["updated_90days_pct"]) / 3, 1
    )
    return scores
