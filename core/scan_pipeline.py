"""
Shared scan post-processing: CVE enrichment, local intel matching, metadata extraction.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from config import OSV_LIVE_ENRICHMENT_ENABLED
from core.models import Finding, ScanResult, ScanStatus, Severity
from core.risk_engine import compute_risk_score
from core.wordpress_version import (
    collect_detected_plugins,
    collect_detected_themes,
    normalize_wp_version_label,
    is_untracked_legacy_branch,
    is_version_less_than,
    latest_wordpress_release,
    recommended_security_release,
)

logger = logging.getLogger(__name__)


def _severity_from_cvss(cvss: float, match_status: str) -> Severity:
    if match_status == "version_unknown":
        return Severity.MEDIUM
    if cvss >= 9.0:
        return Severity.CRITICAL
    if cvss >= 7.0:
        return Severity.HIGH
    if cvss >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def apply_vulnerability_intelligence(all_findings: List[Finding], scan_id: str, wp_version: Optional[str]) -> List[Finding]:
    if OSV_LIVE_ENRICHMENT_ENABLED:
        try:
            from scanners.vuln_intel import enrich_findings_with_cves
            all_findings = enrich_findings_with_cves(all_findings)
        except Exception as exc:
            logger.debug("OSV enrichment skipped: %s", exc)

    # CVEs already reported as vulnerabilities (by OSV enrichment). Only real
    # vulnerability findings count: other findings may mention a CVE in
    # raw_data (e.g. a theme precondition) without reporting it, and must not
    # suppress the CVE finding itself.
    existing_cves = set()
    for f in all_findings:
        raw = f.raw_data or {}
        if f.category == "vulnerability_intelligence" and raw.get("cve"):
            existing_cves.add(raw["cve"])
        for m in raw.get("cve_matches") or []:
            cve_id = m.get("cve_id")
            if cve_id:
                existing_cves.add(cve_id)

    detected_plugins = collect_detected_plugins(all_findings) + collect_detected_themes(all_findings)

    try:
        from core.vulnerability_intelligence.service import match_scan_findings

        vuln_matches = match_scan_findings(wp_version, detected_plugins)
        # Consolidate version_unknown floods into one advisory per component (FP vector 11)
        unknown_by_slug: dict = {}
        confirmed_matches = []
        for vm in vuln_matches:
            cve = vm.get("cve")
            if cve and cve in existing_cves:
                continue
            match_status = vm.get("match_status", "affected")
            slug = vm.get("plugin_slug") or vm.get("slug") or "unknown"
            if vm.get("software_type") == "core":
                slug = "wordpress"
            if match_status in ("version_unknown", "range_unknown"):
                unknown_by_slug.setdefault(slug, []).append(vm)
            else:
                confirmed_matches.append(vm)

        for slug, cve_list in unknown_by_slug.items():
            kev_any = any(m.get("kev_listed") for m in cve_list)
            sample_cves = [m.get("cve") for m in cve_list if m.get("cve")][:8]
            title = f"Potential Exposure: Component Version Unverified — {slug} ({len(cve_list)} Potential CVEs)"
            if kev_any:
                title += " [Includes CISA KEV]"
            desc = (
                f"Component '{slug}' could not be matched reliably (version or affected range unknown). "
                f"{len(cve_list)} historical CVE record(s) exist for this component"
                + (f" (examples: {', '.join(sample_cves)})" if sample_cves else "")
                + ". These are informational until the installed version is confirmed."
            )
            all_findings.append(
                Finding(
                    scan_id=scan_id,
                    category="vulnerability_intelligence",
                    title=title,
                    description=desc,
                    severity=Severity.LOW,
                    confidence=0.4,
                    remediation=f"Identify the installed version of '{slug}' and re-scan, or update to the latest release.",
                    reference="",
                    raw_data={
                        "match_status": "version_unknown",
                        # Stable identity: the title carries a count that changes between scans.
                        "vulnerability_id": f"unverified-component:{slug}",
                        "location": f"component:{slug}",
                        "slug": slug,
                        "potential_cve_count": len(cve_list),
                        "sample_cves": sample_cves,
                        "kev_listed": kev_any,
                    },
                )
            )

        for vm in confirmed_matches:
            cve = vm.get("cve")
            cvss = float(vm.get("cvss_score") or 0)
            match_status = vm.get("match_status", "affected")
            sev = _severity_from_cvss(cvss, match_status)

            slug = vm.get("plugin_slug") or vm.get("slug") or "unknown"
            software_type = vm.get("software_type") or "plugin"
            if software_type == "core":
                slug = "wordpress"

            # A version guessed from e.g. a ?ver= asset query string may be the
            # WordPress core version or a cache-buster: report the match, but
            # do not present it as confirmed.
            low_confidence_version = (
                software_type != "core"
                and str(vm.get("version_confidence") or "").lower() != "high"
            )

            title = f"Vulnerability: {cve or 'Unknown CVE'} — {slug} {vm.get('detected_version', '')}"
            desc = (
                f"{cve or ''} affects {slug} version {vm.get('detected_version', 'unknown')} "
                f"(range: {vm.get('affected_range', 'N/A')}). "
                f"Patched in: {vm.get('patched_version', 'N/A')}."
            )
            if low_confidence_version:
                desc += (
                    " The installed version was inferred with low confidence; "
                    "confirm it before treating this as exploitable."
                )

            if vm.get("kev_listed"):
                title += " [Listed in CISA KEV]"

            refs = vm.get("references") or []
            reference = refs[0] if isinstance(refs, list) and refs else ""

            vuln_ref = cve or vm.get("vuln_record_id") or "unknown"
            raw = dict(vm)
            # Stable identity across scans: titles embed the detected version.
            raw["vulnerability_id"] = f"{software_type}:{slug}:{vuln_ref}"
            raw["location"] = f"{software_type}:{slug}"

            confidence = 0.95 if match_status == "affected" else 0.6
            if low_confidence_version:
                confidence = min(confidence, 0.5)

            all_findings.append(
                Finding(
                    scan_id=scan_id,
                    category="vulnerability_intelligence",
                    title=title,
                    description=desc,
                    severity=sev,
                    confidence=confidence,
                    remediation=f"Update to patched version: {vm.get('patched_version', 'N/A')}.",
                    reference=reference,
                    raw_data=raw,
                    cve_id=cve or None,
                )
            )
    except Exception as exc:
        logger.warning("Local vulnerability intelligence matching failed: %s", exc)

    return all_findings


def _add_legacy_branch_finding(all_findings: List[Finding], scan_id: str, wp_version: str) -> List[Finding]:
    latest = latest_wordpress_release()
    all_findings.append(
        Finding(
            scan_id=scan_id,
            category="configuration",
            title=f"WordPress Core Branch Outdated ({wp_version} → {latest})",
            description=(
                f"Detected WordPress {wp_version}, on a branch older than every branch "
                f"SentinelWP tracks for security releases. Old branches may no longer receive "
                f"security fixes; the current release is {latest}."
            ),
            severity=Severity.MEDIUM,
            confidence=0.9,
            remediation=f"Upgrade WordPress to the current release ({latest}).",
            reference="https://wordpress.org/news/category/releases/",
            raw_data={
                "detected_version": wp_version,
                "recommended_version": latest,
                "legacy_branch": True,
                # Same identity as the per-branch update finding: one lifecycle item.
                "vulnerability_id": "wordpress-core-security-update",
                "location": "core:wordpress",
            },
        )
    )
    return all_findings


def add_core_maintenance_findings(all_findings: List[Finding], scan_id: str, wp_version: Optional[str]) -> List[Finding]:
    if not wp_version:
        return all_findings
    latest = recommended_security_release(wp_version)
    if not latest and is_untracked_legacy_branch(wp_version):
        return _add_legacy_branch_finding(all_findings, scan_id, wp_version)
    if not latest or not is_version_less_than(wp_version, latest):
        return all_findings

    all_findings.append(
        Finding(
            scan_id=scan_id,
            category="configuration",
            title=f"WordPress Core Update Available ({wp_version} → {latest})",
            description=(
                f"Detected WordPress {wp_version}. The latest security release for this branch is {latest}. "
                "Apply updates promptly, especially after critical core advisories."
            ),
            severity=Severity.MEDIUM,
            confidence=0.9,
            remediation=f"Upgrade WordPress to {latest} or newer on this branch.",
            reference="https://wordpress.org/news/category/releases/",
            raw_data={
                "detected_version": wp_version,
                "recommended_version": latest,
                # Stable identity: the title embeds both versions.
                "vulnerability_id": "wordpress-core-security-update",
                "location": "core:wordpress",
            },
        )
    )
    return all_findings


_NO_VERSION_LABELS = ("none", "null", "unknown")


def _is_detector_finding(f: Finding) -> bool:
    raw = f.raw_data or {}
    return f.title == "WordPress CMS Detected" or (
        raw.get("is_wordpress") is True and raw.get("wp_confidence") is not None
    )


def resolve_wordpress_metadata(all_findings: List[Finding]) -> dict:
    """WordPress status of a scan, decided once for every runner.

    WordPressDetector is authoritative: its version, source and confidence
    travel together. Other findings only say *whether* the site is WordPress;
    a plugin or theme version is never taken as the core version.
    """
    detector = next((f for f in all_findings if _is_detector_finding(f)), None)
    if detector is not None:
        raw = detector.raw_data or {}
        value = str(raw.get("version") or "").strip()
        version = None
        if value and value.lower() not in _NO_VERSION_LABELS:
            version = normalize_wp_version_label(value)
        if version:
            return {
                "is_wordpress": True,
                "version": version,
                "source": raw.get("version_source"),
                "confidence": raw.get("version_confidence"),
            }
        return {"is_wordpress": True, "version": "Unknown", "source": None, "confidence": None}

    if any((f.raw_data or {}).get("is_wordpress") is True for f in all_findings):
        return {"is_wordpress": True, "version": "Unknown", "source": None, "confidence": None}
    return {"is_wordpress": False, "version": "Not WordPress", "source": None, "confidence": None}


def apply_wordpress_metadata(scan: ScanResult, meta: dict) -> None:
    """Write the same values to the wordpress_* and wp_* field families."""
    scan.is_wordpress = scan.wordpress_detected = bool(meta["is_wordpress"])
    scan.wp_version = scan.wordpress_version = meta["version"]
    scan.wp_version_source = scan.wordpress_version_source = meta["source"]
    scan.wp_version_confidence = scan.wordpress_version_confidence = meta["confidence"]


def _whois_info(all_findings: List[Finding]):
    for f in all_findings:
        info = (f.raw_data or {}).get("whois_info")
        if info:
            return info
    return None


def extract_scan_metadata(all_findings: List[Finding]) -> Tuple[bool, Optional[str], Optional[str]]:
    meta = resolve_wordpress_metadata(all_findings)
    return meta["is_wordpress"], meta["version"], _whois_info(all_findings)


def finalize_scan_findings(all_findings: List[Finding], scan: ScanResult) -> List[Finding]:
    meta = resolve_wordpress_metadata(all_findings)
    apply_wordpress_metadata(scan, meta)
    scan.whois_info = _whois_info(all_findings)

    wp_version = meta["version"]
    wp_for_intel = wp_version if meta["is_wordpress"] and wp_version not in ("Unknown", "Not WordPress") else None
    all_findings = apply_vulnerability_intelligence(all_findings, scan.id, wp_for_intel)
    all_findings = add_core_maintenance_findings(all_findings, scan.id, wp_for_intel)
    return all_findings


def finalize_and_score_scan(all_findings: List[Finding], scan: ScanResult) -> List[Finding]:
    """Single entry point: metadata, intel enrichment, risk score (sync + async)."""
    all_findings = finalize_scan_findings(all_findings, scan)
    score, grade = compute_risk_score(all_findings)
    scan.score = score
    scan.grade = grade
    scan.findings = all_findings
    return all_findings


def mark_scan_completed(scan: ScanResult) -> None:
    scan.status = ScanStatus.COMPLETED
    scan.completed_at = datetime.now(timezone.utc).isoformat()
