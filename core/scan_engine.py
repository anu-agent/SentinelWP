"""
Scan execution engine shared by every scan runner.

The synchronous orchestrator (run_scan), the in-process async runner and the
Celery worker all go through the same steps:

1. run_scanners       - run the profile's scanners (one step per scanner);
2. complete_scan      - WordPress metadata, vulnerability intelligence,
                        score and grade, status COMPLETED;
3. persist_completed_scan - save the scan, run finding lifecycle processing
                        (fingerprints, dedup, SLA, reopen), update the asset
                        posture and technology inventory, compute the
                        differential and send notifications;
4. record_scan_failure - the single way a scan ends up FAILED.

Runners only differ in how they report progress and handle job claims.
"""
from __future__ import annotations

import logging
import os
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import Callable, List, Optional

from core import repository
from core.models import Finding, ScanResult, ScanStatus, Severity

logger = logging.getLogger("sentinelwp.scan_engine")

try:  # Celery is optional for the local backend.
    from celery.exceptions import SoftTimeLimitExceeded as _SoftTimeLimitExceeded
except Exception:  # pragma: no cover - celery always installed in the image
    class _SoftTimeLimitExceeded(Exception):
        pass


class ScanCancelled(InterruptedError):
    """Raised between scanner steps when the scan job was cancelled.

    Subclasses InterruptedError so the Celery task's existing cancellation
    handler catches it.
    """


# Exceptions that must stop the scan instead of becoming a per-scanner
# "Scanner Error" finding.
_ABORTING_EXCEPTIONS = (ScanCancelled, _SoftTimeLimitExceeded, KeyboardInterrupt)

# Severities that trigger a "finding.created" notification.
NOTIFY_SEVERITIES = (Severity.CRITICAL, Severity.HIGH)
_NOTIFYING_INTEGRATION_TYPES = ("webhook", "slack", "teams")

StepCallback = Callable[[int, int, str], None]

# Upper bound for WSA_SCANNER_CONCURRENCY: polite to the target, and the
# per-scan request budget / rate limiting stay meaningful.
MAX_SCANNER_CONCURRENCY = 4


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# 1. Scanners
# ---------------------------------------------------------------------------

def scanner_concurrency() -> int:
    """Scanners run in parallel after WordPress detection (1 = sequential).

    WSA_SCANNER_CONCURRENCY, default 1, capped at MAX_SCANNER_CONCURRENCY so a
    scan never opens more than a handful of simultaneous connections to the
    target.
    """
    try:
        value = int(os.getenv("WSA_SCANNER_CONCURRENCY", "1"))
    except (TypeError, ValueError):
        value = 1
    return max(1, min(MAX_SCANNER_CONCURRENCY, value))


def _run_one(scan_id: str, scanner_cls, target_url: str, scan_mode: str,
             prior: List[Finding], context) -> List[Finding]:
    """Run one scanner; a failure becomes an INFO "Scanner Error" finding."""
    from scanners.orchestrator import prepare_scanner

    name = getattr(scanner_cls, "__name__", str(scanner_cls))
    scanner = None
    try:
        scanner = prepare_scanner(scanner_cls, target_url, scan_mode, prior, context=context)
        produced = list(scanner.scan() or [])
        for f in produced:
            f.scan_id = scan_id
        return produced
    except _ABORTING_EXCEPTIONS:
        raise
    except Exception as exc:
        logger.warning("[%s] Scanner %s failed: %s", scan_id, name, exc)
        return [
            Finding(
                scan_id=scan_id,
                category="error",
                title=f"Scanner Error: {name}",
                description=str(exc)[:500],
                severity=Severity.INFO,
                confidence=0.5,
            )
        ]
    finally:
        if scanner is not None:
            try:
                scanner.close()
            except Exception:
                logger.debug("[%s] Closing scanner %s failed", scan_id, name, exc_info=True)


def run_scanners(
    scan_id: str,
    target_url: str,
    scan_mode: str,
    *,
    scanner_classes: Optional[list] = None,
    on_step: Optional[StepCallback] = None,
    concurrency: Optional[int] = None,
) -> List[Finding]:
    """Run the scanners of a profile and return their findings.

    on_step(step_number, total_steps, scanner_name) is called before each
    scanner starts, always from the calling thread and in profile order; it
    may raise ScanCancelled to stop the scan. A scanner that fails yields an
    INFO "Scanner Error" finding and the scan goes on.

    All scanners share one ScanContext, so the homepage is downloaded once.
    The first scanner (WordPress detection) always runs alone; the scanners
    after it only depend on its findings, so with concurrency > 1 they run on
    a small thread pool. Findings are returned in profile order whatever the
    completion order, so results are deterministic.
    """
    from scanners.orchestrator import SCAN_PROFILES
    from scanners.scan_context import ScanContext

    if scanner_classes is None:
        scanner_classes = SCAN_PROFILES.get(scan_mode, SCAN_PROFILES["passive"])
    classes = list(scanner_classes)
    total = len(classes)
    workers = scanner_concurrency() if concurrency is None else max(1, min(MAX_SCANNER_CONCURRENCY, concurrency))
    context = ScanContext(target_url)
    findings: List[Finding] = []

    def _name(cls) -> str:
        return getattr(cls, "__name__", str(cls))

    if workers == 1 or total <= 2:
        for idx, scanner_cls in enumerate(classes, 1):
            if on_step is not None:
                on_step(idx, total, _name(scanner_cls))
            findings.extend(_run_one(scan_id, scanner_cls, target_url, scan_mode, findings, context))
        return findings

    # Step 1 alone: later scanners are prepared from its findings.
    if on_step is not None:
        on_step(1, total, _name(classes[0]))
    findings.extend(_run_one(scan_id, classes[0], target_url, scan_mode, findings, context))
    prior = list(findings)

    results: dict = {}
    pending = {}
    next_idx = 1
    aborted: Optional[BaseException] = None
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"scan-{scan_id[:8]}") as pool:
        try:
            while next_idx < total or pending:
                while next_idx < total and len(pending) < workers and aborted is None:
                    scanner_cls = classes[next_idx]
                    if on_step is not None:
                        on_step(next_idx + 1, total, _name(scanner_cls))
                    fut = pool.submit(_run_one, scan_id, scanner_cls, target_url, scan_mode, prior, context)
                    pending[fut] = next_idx
                    next_idx += 1
                if not pending:
                    break
                done, _ = wait(list(pending), return_when=FIRST_COMPLETED)
                for fut in done:
                    idx = pending.pop(fut)
                    try:
                        results[idx] = fut.result()
                    except _ABORTING_EXCEPTIONS as exc:
                        aborted = aborted or exc
                if aborted is not None:
                    next_idx = total  # submit nothing more; let running scanners finish
        except _ABORTING_EXCEPTIONS as exc:
            aborted = exc
            for fut in pending:
                fut.cancel()
    if aborted is not None:
        raise aborted

    for idx in range(1, total):
        findings.extend(results.get(idx, []))
    logger.debug("[%s] Scan context: %d fetch(es), %d reuse(s)", scan_id, context.fetches, context.hits)
    return findings


# ---------------------------------------------------------------------------
# 2. Completion
# ---------------------------------------------------------------------------

def complete_scan(scan: ScanResult, findings: List[Finding]) -> ScanResult:
    """Metadata, vulnerability intelligence, score; marks the scan COMPLETED."""
    from core.scan_pipeline import finalize_and_score_scan, mark_scan_completed

    finalize_and_score_scan(findings, scan)
    for f in scan.findings:
        f.scan_id = scan.id
        f.tenant_id = scan.tenant_id
        f.asset_id = scan.asset_id
    mark_scan_completed(scan)
    return scan


# ---------------------------------------------------------------------------
# 3. Persistence and side effects
# ---------------------------------------------------------------------------

def persist_completed_scan(scan: ScanResult) -> ScanResult:
    """Save a completed scan and run every post-scan step.

    Finding lifecycle processing is mandatory: without it findings get no
    fingerprint, SLA or priority and duplicate on every scan. The other
    steps are best effort and never fail the scan.
    """
    repository.save_scan(scan)
    processed = repository.process_scan_findings(
        scan_id=scan.id,
        tenant_id=scan.tenant_id,
        asset_id=scan.asset_id,
        raw_findings=list(scan.findings or []),
    )
    if isinstance(processed, list):
        scan.findings = processed

    _record_asset_success(scan)
    _sync_technology_inventory(scan)
    trigger_post_scan_differential(scan.id, scan.tenant_id, scan.asset_id, log_ref=scan.id)
    notify_scan_findings(scan)
    return scan


def _record_asset_success(scan: ScanResult) -> None:
    if not scan.asset_id:
        return
    try:
        asset = repository.get_asset(scan.asset_id, tenant_id=scan.tenant_id)
        if not asset:
            return
        now_iso = _now_iso()
        updates: dict = {
            "last_scan_id": scan.id,
            "last_scan_at": now_iso,
            "last_scan_status": "completed",
            "last_successful_scan_at": now_iso,
            "consecutive_scan_failures": 0,
        }
        if scan.wordpress_detected or scan.is_wordpress:
            tags = {t.strip() for t in (asset.tags or "").split(",") if t.strip()}
            tags.add("wordpress")
            version = scan.wordpress_version or scan.wp_version
            if version and version not in ("Unknown", "Not WordPress"):
                tags.add(f"wp-{version}")
                updates["wp_version"] = version
            updates["tags"] = ", ".join(sorted(tags))
        if scan.score is not None:
            updates["risk_score"] = scan.score
        repository.update_asset(asset.id, tenant_id=scan.tenant_id, **updates)
    except Exception:
        logger.exception("[%s] Asset posture update failed for asset %s", scan.id, scan.asset_id)


def _sync_technology_inventory(scan: ScanResult) -> None:
    if not scan.asset_id:
        return
    try:
        from core.technology_inventory import sync_asset_technology_inventory

        sync_asset_technology_inventory(
            scan.tenant_id,
            scan.asset_id,
            scan.findings or [],
            is_wordpress=bool(scan.wordpress_detected or scan.is_wordpress),
            wp_version=scan.wordpress_version or scan.wp_version,
            wp_version_source=scan.wordpress_version_source or scan.wp_version_source,
            wp_version_confidence=scan.wordpress_version_confidence or scan.wp_version_confidence,
        )
    except Exception:
        logger.exception("[%s] Technology inventory sync failed for asset %s", scan.id, scan.asset_id)


def trigger_post_scan_differential(
    new_scan_id: str,
    tenant_id: str,
    asset_id: Optional[str],
    log_ref: str = "",
) -> None:
    """Differential against the previous completed scan of the same asset.

    Never raises: a differential failure must not affect the scan.
    """
    try:
        from core.differential import compute_scan_differential
        from core.repository import list_scans

        if not asset_id:
            logger.debug("[%s] Skipping differential: no asset_id on scan %s", log_ref, new_scan_id[:8])
            return

        prior_scans = list_scans(
            limit=5,
            filters={
                "asset_id": asset_id,
                "tenant_id": tenant_id,
                "status": ScanStatus.COMPLETED.value,
            },
        )
        baseline_candidates = [s for s in prior_scans if s.id != new_scan_id]
        if not baseline_candidates:
            logger.info(
                "[%s] No prior completed scan for asset %s: differential skipped (first scan).",
                log_ref, asset_id[:8],
            )
            return

        baseline_scan = baseline_candidates[0]
        diff = compute_scan_differential(
            baseline_scan_id=baseline_scan.id,
            new_scan_id=new_scan_id,
            tenant_id=tenant_id,
            asset_id=asset_id,
        )
        logger.info(
            "[%s] Post-scan differential complete: NEW=%d PERSISTING=%d RESOLVED=%d REOPENED=%d "
            "(baseline=%s, new=%s, complete=%s)",
            log_ref,
            diff.new_count, diff.persisting_count, diff.resolved_count, diff.reopened_count,
            baseline_scan.id[:8], new_scan_id[:8], diff.is_complete,
        )
    except Exception as exc:
        logger.warning(
            "[%s] Post-scan differential failed for scan %s (non-fatal): %s",
            log_ref, new_scan_id[:8], exc,
        )


def notify_scan_findings(scan: ScanResult) -> int:
    """Send "finding.created" for HIGH/CRITICAL findings first seen in this scan.

    Uses the tenant's enabled webhook/Slack/Teams integrations. Returns the
    number of findings notified. Never raises.
    """
    try:
        integrations = [
            i for i in repository.list_integrations(scan.tenant_id)
            if i.enabled and str(i.type).lower() in _NOTIFYING_INTEGRATION_TYPES
        ]
        if not integrations:
            return 0

        from core.notifications import dispatch_finding_notification

        notified = 0
        for f in scan.findings or []:
            if f.first_scan_id != scan.id or f.severity not in NOTIFY_SEVERITIES:
                continue
            dispatch_finding_notification(
                "finding.created",
                f,
                integrations,
                extra_context={"scan_id": scan.id, "target_url": scan.target_url},
            )
            notified += 1
        return notified
    except Exception:
        logger.exception("[%s] Scan notifications failed", scan.id)
        return 0


# ---------------------------------------------------------------------------
# 4. Failure
# ---------------------------------------------------------------------------

def record_scan_failure(
    scan_id: str,
    note: str,
    *,
    tenant_id: Optional[str] = None,
    job_id: Optional[str] = None,
    job_status: str = "failed",
    error_code: Optional[str] = None,
) -> None:
    """Move a scan (and its job) to a terminal failed state.

    A scan that is already terminal (e.g. cancelled by a user) is left as is.
    Never raises.
    """
    try:
        scan = repository.get_scan(scan_id, tenant_id=tenant_id) if tenant_id else repository.get_scan(scan_id)
        if scan is not None and scan.status in (ScanStatus.RUNNING, ScanStatus.PENDING):
            scan.status = ScanStatus.FAILED
            scan.notes = note[:500]
            scan.completed_at = _now_iso()
            repository.save_scan(scan)
            _record_asset_failure(scan)
    except Exception:
        logger.exception("[%s] Could not mark scan as failed", scan_id)

    try:
        if job_id is None:
            job = repository.get_scan_job_by_scan_id(scan_id)
            job_id = job.id if job else None
        if job_id:
            repository.mark_scan_job_status(
                job_id, job_status, error_code=error_code, error_message=note[:500],
            )
    except Exception:
        logger.exception("[%s] Could not mark scan job as failed", scan_id)


def _record_asset_failure(scan: ScanResult) -> None:
    if not scan.asset_id:
        return
    try:
        asset = repository.get_asset(scan.asset_id, tenant_id=scan.tenant_id)
        if not asset:
            return
        repository.update_asset(
            scan.asset_id,
            tenant_id=scan.tenant_id,
            last_scan_id=scan.id,
            last_scan_at=_now_iso(),
            last_scan_status="failed",
            consecutive_scan_failures=(getattr(asset, "consecutive_scan_failures", 0) or 0) + 1,
        )
    except Exception:
        logger.exception("[%s] Asset failure tracking failed for asset %s", scan.id, scan.asset_id)


def scan_job_cancelled(scan_id: str) -> bool:
    """True when the scan's job was cancelled (checked between scanner steps)."""
    try:
        job = repository.get_scan_job_by_scan_id(scan_id)
    except Exception:
        return False
    return bool(job) and getattr(job, "status", None) == "cancelled"


def recover_stale_local_scans(stale_threshold_seconds: int = 1800) -> int:
    """Fail local-backend scans whose job stopped heartbeating.

    The in-process runner heartbeats before every scanner; a job silent for
    longer than the threshold belongs to a process that died (restart,
    crash, OOM). Without this the scan would stay RUNNING forever.
    """
    recovered = 0
    try:
        stale = repository.find_stale_scan_jobs(stale_threshold_seconds=stale_threshold_seconds)
    except Exception:
        logger.exception("Stale scan lookup failed")
        return 0
    for job in stale:
        record_scan_failure(
            job.scan_id,
            "Failed: scan process stopped unexpectedly",
            tenant_id=job.tenant_id,
            job_id=job.id,
            error_code="STALE_LOCAL_SCAN",
        )
        recovered += 1
    if recovered:
        logger.warning("Recovered %d stale local scan(s)", recovered)
    return recovered
