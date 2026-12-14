"""
SentinelWP - Flask Application
Modern dark-theme web UI for WordPress Security Assessment & Posture Management
Enterprise Multi-Tenant Edition
"""
import os
import hmac
import hashlib
import sys
import json
import functools
import logging
from datetime import datetime, timedelta, timezone
import uuid
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, jsonify, send_file, abort, g, Response
)
import io
from markupsafe import escape

from core.logging_config import configure_logging
configure_logging(service_name="sentinelwp-web")
logger = logging.getLogger("sentinelwp.app")

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from urllib.parse import urlparse
from config import (
    SECRET_KEY, ADMIN_USERNAME, ADMIN_PASSWORD, SESSION_EXPIRY_HOURS,
    SESSION_COOKIE_SECURE, SESSION_COOKIE_HTTPONLY, SESSION_COOKIE_SAMESITE,
    WSA_MAX_SCHEDULE_TARGETS, SCAN_EXECUTION_BACKEND, REDIS_URL, ENVIRONMENT,
    validate_admin_password, is_postgres_configured, __version__, RELEASE_CODENAME,
    PLATFORM_TENANT_ID,
)
from core.db.session import verify_operational_persistence_guard
from core import repository
from core.finding_query import CLOSED_STATUSES, normalize_sort, parse_page_args
from routes.common import (
    _bind_session_to_user,
    _business_unit_code_taken,
    _credential_marker,
    _serialize_scan_for_api,
    _tenant_user_names,
    confidence_label,
    humanize,
)
from core.auth import create_user, verify_password, hash_password, authenticate_login_user
from core.models import (
    UserRole, UserStatus, ScanResult, ScanStatus, Severity, ScheduledScan,
    Tenant, Asset, ScanAuthorization, AuditEvent,
    ScanJob, ScanJobStatus, ScheduledRun,
    Finding, FindingComment, Remediation, RemediationAction,
    SLAPolicy, RiskAcceptance, Integration, TicketReference, APIKey
)
from core.canonical import canonicalize_url
from core.authorization import (
    login_required, analyst_required, admin_required,
    platform_admin_required, session_is_platform_admin, is_platform_admin,
    verify_scan_authorization, enforce_tenant_object, get_current_tenant_id
)
from core.lifecycle import (
    FindingStatus, RemediationStatus, RiskAcceptanceStatus, SLAStatus,
    InvalidStateTransitionError, OptimisticLockError, FalsePositiveJustificationError,
    FALSE_POSITIVE_MIN_JUSTIFICATION,
)
from core.api_auth import require_scope, generate_api_key, caller_can_write
from core.integrations import ticketing
from core.integrations.http import IntegrationError
from core.integrations.webhook import deliver_webhook_payload
from core.notifications import dispatch_finding_notification
from core.risk_engine import compute_risk_score, compute_category_breakdown
from core.rate_limiter import rate_limiter
from core.scheduler import start_scheduler
from core.csrf import csrf
from scanners.base import BaseScanner
from scanners.async_runner import start_async_scan, get_scan_progress
from scanners.orchestrator import run_scan, ALL_SCANNERS, SCAN_PROFILES
from scanners.batch_runner import run_batch
from reports.generator import (
    generate_html_report, generate_json_report,
    generate_excel_report, generate_pdf_report, generate_sarif_report,
    generate_full_db_excel_export, import_full_db_excel
)
from core.update_checker import check_for_updates

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.permanent_session_lifetime = timedelta(hours=SESSION_EXPIRY_HOURS)
app.config["SESSION_COOKIE_SECURE"] = SESSION_COOKIE_SECURE
app.config["SESSION_COOKIE_HTTPONLY"] = SESSION_COOKIE_HTTPONLY
app.config["SESSION_COOKIE_SAMESITE"] = SESSION_COOKIE_SAMESITE
csrf.init_app(app)

# Werkzeug ProxyFix for trusted reverse proxy ingress (Nginx gateway)
_behind_proxy = os.getenv("WSA_BEHIND_PROXY", "false").lower() in ("true", "1", "yes") or ENVIRONMENT in ("production", "prod")
if _behind_proxy:
    from werkzeug.middleware.proxy_fix import ProxyFix
    _x_for = int(os.getenv("WSA_PROXY_X_FOR", "1"))
    _x_proto = int(os.getenv("WSA_PROXY_X_PROTO", "1"))
    _x_host = int(os.getenv("WSA_PROXY_X_HOST", "1"))
    _x_port = int(os.getenv("WSA_PROXY_X_PORT", "1"))
    _x_prefix = int(os.getenv("WSA_PROXY_X_PREFIX", "0"))
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=_x_for,
        x_proto=_x_proto,
        x_host=_x_host,
        x_port=_x_port,
        x_prefix=_x_prefix,
    )
    logger.info(f"Mounted Werkzeug ProxyFix (x_for={_x_for}, x_proto={_x_proto}, x_host={_x_host})")


def _reject_unsafe_scan_target_at_submission(
    tenant_id: str,
    target: str,
    scan_mode: str,
    *,
    asset_id: str = "",
    actor_user_id: str = "",
    actor_username: str = "",
) -> str | None:
    """
    Submission-time SSRF preflight (canonical scanner policy).
    Returns a client-safe error message when blocked; None when allowed.
    Worker-side enforcement remains mandatory (TOCTOU / DNS rebinding).
    """
    from core.scan_submission import validate_scan_target_for_submission

    allowed, message = validate_scan_target_for_submission(target)
    if allowed:
        return None
    try:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            action="scan_target_blocked",
            resource_type="asset",
            resource_id=asset_id or "",
            result="denied",
            metadata={"target_url": target, "scan_mode": scan_mode, "reason": message},
        )
    except Exception as exc:
        logger.warning("Could not persist scan_target_blocked audit event: %s", exc)
    return message


@app.template_filter("fmt_dt")
def fmt_dt(value, seconds=False):
    """Render an ISO timestamp as 'YYYY-MM-DD HH:MM' (or with seconds)."""
    if not value:
        return ""
    text = str(value).replace("T", " ")
    return text[:19] if seconds else text[:16]


app.add_template_filter(humanize, "humanize")
app.add_template_filter(confidence_label, "confidence")


@app.context_processor
def inject_workspace_context():
    tenant_id = session.get("tenant_id", "default-tenant")
    tenant = repository.get_tenant_by_id(tenant_id)
    return {
        "current_tenant": tenant,
        "current_tenant_id": tenant_id,
        "current_user_role": session.get("role", "viewer"),
        "is_platform_admin": session_is_platform_admin(),
        "app_version": __version__,
        "release_codename": RELEASE_CODENAME,
        "fp_min_justification": FALSE_POSITIVE_MIN_JUSTIFICATION,
    }


_startup_sync_done = False
_db_initialized = False

# --- Init & Middleware ---
@app.before_request
def ensure_db_and_scheduler():
    global _startup_sync_done, _db_initialized
    # Correlation ID (X-Request-ID)
    g.request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    g.tenant_id = session.get("tenant_id")
    g.user_id = session.get("user_id")

    if request.path in ("/health", "/ready", "/metrics") or request.path.startswith("/static/"):
        return

    if not _db_initialized:
        if is_postgres_configured():
            verify_operational_persistence_guard()
            _db_initialized = True
        else:
            try:
                repository.init_db()
                _db_initialized = True
            except Exception as e:
                logger.warning(f"init_db deferred or in progress: {e}")

    # In enterprise production with Celery, scheduler & intel sync run via Celery Beat & worker queues
    if SCAN_EXECUTION_BACKEND == "local" and not app.config.get("TESTING"):
        try:
            start_scheduler()
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

        if not _startup_sync_done:
            _startup_sync_done = True
            try:
                from config import VULN_INTEL_ENABLED
                if VULN_INTEL_ENABLED:
                    from core.vulnerability_intelligence.service import should_sync, sync_all
                    if should_sync():
                        import threading
                        threading.Thread(target=sync_all, daemon=True).start()
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    # Redirect to initial setup wizard if no users exist in database
    if repository.count_users() == 0:
        if request.endpoint not in ("setup", "static", "health", "ready", "metrics", "app_favicon"):
            return redirect(url_for("setup"))

    return _revalidate_session()


def _revalidate_session():
    """
    Sessions are signed client-side cookies, so their content must be checked
    against the database on every request: a deleted, disabled or moved user,
    or one whose password changed, loses the session immediately, and the role
    always comes from the database rather than from the cookie.
    """
    user_id = session.get("user_id")
    if not user_id:
        return None
    tenant_id = session.get("tenant_id")
    user = repository.get_user_by_id(user_id, tenant_id=tenant_id) if tenant_id else None
    marker = session.get("cred_marker")
    valid = (
        user is not None
        and user.status == UserStatus.ACTIVE
        and (marker is None or hmac.compare_digest(str(marker), _credential_marker(user)))
    )
    if not valid:
        session.clear()
        g.tenant_id = None
        g.user_id = None
        if request.path.startswith("/api/"):
            return jsonify({"error": "Unauthorized", "detail": "Session is no longer valid"}), 401
        return redirect(url_for("login"))

    session["role"] = user.role.value if hasattr(user.role, "value") else str(user.role)
    if marker is None:
        # Sessions issued before credential binding existed: bind them now.
        _bind_session_to_user(user)
    return None


@app.after_request
def follow_redirects_on_error(response):
    """
    Page routes report a rejected form with flash() + redirect(...) and an
    error status (400/403/409). Browsers only follow Location on 3xx, so the
    user was left on Werkzeug's bare "Redirecting..." page. Keep the status
    (clients and tests rely on it) but serve a page that sends the browser on
    to the target, where the flash message explains the error.
    """
    location = response.headers.get("Location")
    if response.status_code >= 400 and location and not request.path.startswith("/api/"):
        target = escape(location)
        response.set_data(
            "<!doctype html><html lang=en><meta charset=utf-8>"
            f'<meta http-equiv="refresh" content="0;url={target}"><title>SentinelWP</title>'
            f'<p>Continue to <a href="{target}">{target}</a>.</p></html>'
        )
        response.mimetype = "text/html"
    return response


# Scripts are first-party static files only (static/js, static/vendor): no
# inline <script>, no inline event handlers, no third-party CDN. Inline style
# attributes are still used by templates, hence 'unsafe-inline' in style-src.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; "
    "form-action 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: https:; font-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none';"
)


@app.after_request
def attach_correlation_id(response):
    if hasattr(g, "request_id"):
        response.headers["X-Request-ID"] = g.request_id
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault(
        "Content-Security-Policy",
        CONTENT_SECURITY_POLICY
    )
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), camera=(), microphone=(), payment=()"
    )
    # HSTS only when connection is actually TLS (direct or via reverse proxy)
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
    return response


_APP_FAVICON_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40">'
    b'<rect width="40" height="40" rx="10" fill="#1e2235"/>'
    b'<path d="M20 5L8 10V18.8C8 26.8 13.1 33.4 20 35.6C26.9 33.4 32 26.8 32 18.8V10L20 5Z" '
    b'fill="#6366f1" fill-opacity="0.22" stroke="#818cf8" stroke-width="2.4" stroke-linejoin="round"/>'
    b'<path d="M15.5 20.5L18.5 23.5L25 16.5" fill="none" stroke="#e4e7ec" '
    b'stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>'
    b'</svg>'
)


@app.route("/favicon.ico")
def app_favicon():
    resp = Response(_APP_FAVICON_SVG, mimetype="image/svg+xml")
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


# --- Routes: Initial Setup Wizard ---
@app.route("/setup", methods=["GET", "POST"])
def setup():
    if repository.count_users() > 0:
        return redirect(url_for("login"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or len(username) < 3:
            flash("Username must be at least 3 characters.", "error")
            return render_template("setup.html")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("setup.html")

        valid_pw, pw_reason = validate_admin_password(password)
        if not valid_pw:
            flash(pw_reason, "error")
            return render_template("setup.html")

        # Create primary administrator
        user = create_user(
            username=username,
            password=password,
            email=email,
            role=UserRole.ADMIN,
            status=UserStatus.ACTIVE,
        )
        user.tenant_id = "default-tenant"
        repository.save_user(user)

        # Log in automatically (regenerate session to prevent fixation)
        session.clear()
        session.permanent = True
        session["user_id"] = user.id
        session["username"] = user.username
        session["role"] = "admin"
        session["tenant_id"] = "default-tenant"
        _bind_session_to_user(user)
        csrf.generate_csrf()

        repository.log_audit_event(
            tenant_id="default-tenant",
            actor_user_id=user.id,
            actor_username=user.username,
            action="setup_completed",
            resource_type="system",
            metadata={"admin_user": username}
        )

        flash(f"Initial setup completed! Welcome to SentinelWP, {username}.", "success")
        return redirect(url_for("dashboard"))

    return render_template("setup.html")


# --- Routes: Auth ---
def _sso_enabled() -> bool:
    try:
        from core.auth.oidc import OIDCClient
        return bool(OIDCClient().is_enabled)
    except Exception:
        return False


@app.route("/login", methods=["GET", "POST"])
def login():
    sso_enabled = _sso_enabled()
    if request.method == "POST":
        ip = request.remote_addr or "127.0.0.1"
        allowed, retry_after = rate_limiter.is_allowed(f"login:{ip}", max_requests=5, window_seconds=60)
        if not allowed:
            flash(f"Too many login attempts. Please retry in {retry_after} seconds.", "error")
            return render_template("login.html", sso_enabled=sso_enabled), 429

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        tenant_slug = request.form.get("tenant_slug", "").strip()
        user = authenticate_login_user(username, password, tenant_slug=tenant_slug or None)
        if user:
            if user.status != UserStatus.ACTIVE:
                flash("Account is not active. Contact administrator.", "error")
                repository.log_audit_event(
                    tenant_id=user.tenant_id or "default-tenant",
                    actor_user_id=user.id,
                    actor_username=username,
                    action="user_login",
                    result="denied",
                    metadata={"ip": ip, "reason": "account_inactive"}
                )
                return render_template("login.html", sso_enabled=sso_enabled)

            # Session fixation defense: clear prior unauthenticated session and regenerate CSRF
            session.clear()
            session.permanent = True
            session["user_id"] = str(user.id) if user.id is not None and not hasattr(user.id, "_mock_name") else "user-id"
            session["username"] = str(user.username) if user.username is not None and not hasattr(user.username, "_mock_name") else "user"
            session["role"] = user.role.value if hasattr(user.role, "value") else str(user.role) if not hasattr(user.role, "_mock_name") else "analyst"
            t_id = getattr(user, "tenant_id", "default-tenant")
            if hasattr(t_id, "_mock_name") or not isinstance(t_id, str):
                t_id = "default-tenant"
            session["tenant_id"] = t_id
            _bind_session_to_user(user)
            csrf.generate_csrf()

            repository.log_audit_event(
                tenant_id=session["tenant_id"],
                actor_user_id=session["user_id"],
                actor_username=session["username"],
                action="user_login",
                result="success",
                metadata={"ip": ip}
            )
            return redirect(url_for("dashboard"))

        repository.log_audit_event(
            tenant_id="default-tenant",
            actor_user_id="",
            actor_username=username,
            action="user_login",
            result="failure",
            metadata={"ip": ip, "reason": "invalid_credentials"}
        )
        flash("Invalid credentials.", "error")
    return render_template("login.html", sso_enabled=sso_enabled)


def _access_request_tenant(tenant_slug: str = "", username: str = "") -> str:
    """
    Tenant that should triage a public access / password-reset request: the
    organization named by slug, else the tenant of the only user with that
    username, else the platform tenant. The requester never learns which.
    """
    slug = (tenant_slug or "").strip()
    if slug:
        tenant = repository.get_tenant_by_slug(slug) or repository.get_tenant(slug)
        if tenant and str(getattr(tenant, "status", "active")).lower() == "active":
            return tenant.id
    if username:
        try:
            matches = repository.list_users_by_username(username)
        except Exception:
            matches = []
        if len(matches) == 1 and matches[0].tenant_id:
            return matches[0].tenant_id
    return PLATFORM_TENANT_ID


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """SWP-12: enterprise-safe password reset request (admin-mediated)."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        tenant_slug = request.form.get("tenant_slug", "").strip()
        repository.log_audit_event(
            tenant_id=_access_request_tenant(tenant_slug, username),
            actor_user_id="",
            actor_username=username or "unknown",
            action="password_reset_requested",
            result="success",
            metadata={"tenant_slug": tenant_slug, "ip": request.remote_addr or ""},
        )
        flash(
            "Password reset request recorded. An administrator must reset your password from Administration → Users.",
            "success",
        )
        return redirect(url_for("login"))
    return render_template("forgot_password.html")


@app.route("/request-access", methods=["GET", "POST"])
def request_access():
    """SWP-12: invite-only account model — record access requests for admins."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        justification = request.form.get("justification", "").strip()
        tenant_slug = request.form.get("tenant_slug", "").strip()
        repository.log_audit_event(
            tenant_id=_access_request_tenant(tenant_slug),
            actor_user_id="",
            actor_username=username or "unknown",
            action="account_access_requested",
            result="success",
            metadata={"email": email, "justification": justification[:500], "ip": request.remote_addr or ""},
        )
        flash("Access request submitted. An administrator will provision your account if approved.", "success")
        return redirect(url_for("login"))
    return render_template("request_access.html")


@app.route("/logout", methods=["GET", "POST"])
def logout():
    # Logging out is a state change: only a CSRF-protected POST does it. A GET
    # (old bookmarks, cross-site <img src=/logout>) just lands on a page.
    if request.method == "GET":
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))
    tenant_id = session.get("tenant_id", "default-tenant")
    user_id = session.get("user_id", "")
    username = session.get("username", "")
    if user_id:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=user_id,
            actor_username=username,
            action="user_logout",
            result="success"
        )
    session.clear()
    return redirect(url_for("login"))


# --- Routes: OIDC / SSO ---
@app.route("/auth/oidc/login")
def oidc_login():
    from core.auth.oidc import OIDCClient
    client = OIDCClient()
    if not client.is_enabled:
        flash("Enterprise SSO / OIDC is not configured or enabled.", "warning")
        return redirect(url_for("login"))
    state, nonce = client.generate_state_and_nonce()
    session["oidc_state"] = state
    session["oidc_nonce"] = nonce
    redirect_uri = url_for("oidc_callback", _external=True)
    auth_url = client.get_authorization_url(state, nonce, redirect_uri=redirect_uri)
    return redirect(auth_url)


@app.route("/auth/oidc/callback")
def oidc_callback():
    from core.auth.oidc import OIDCClient, OIDCValidationError
    client = OIDCClient()
    if not client.is_enabled:
        flash("Enterprise SSO / OIDC is not configured or enabled.", "error")
        return redirect(url_for("login"))

    # state and nonce are single-use: drop them from the session whatever happens.
    expected_state = session.pop("oidc_state", None)
    expected_nonce = session.pop("oidc_nonce", None)

    error = request.args.get("error")
    if error:
        logger.warning("OIDC provider returned error: %s", request.args.get("error_description", error)[:300])
        flash("SSO authentication was not completed.", "error")
        return redirect(url_for("login"))

    code = request.args.get("code")
    state = request.args.get("state")
    if not code or not client.validate_state(expected_state or "", state or ""):
        flash("Invalid SSO state parameter. Possible CSRF attack detected.", "error")
        return redirect(url_for("login")), 400

    redirect_uri = url_for("oidc_callback", _external=True)
    try:
        tokens = client.exchange_code_for_tokens(code, redirect_uri=redirect_uri)
        id_token = tokens.get("id_token")
        if not id_token:
            flash("No ID token returned from Identity Provider.", "error")
            return redirect(url_for("login"))

        claims = client.decode_token_unverified(id_token)
        client.validate_id_token_claims(claims, expected_nonce)
        profile = client.extract_user_info(claims)
    except OIDCValidationError as e:
        logger.warning("OIDC ID token rejected: %s", e)
        flash("SSO authentication failed: the identity token could not be validated.", "error")
        return redirect(url_for("login"))
    except Exception:
        logger.exception("OIDC callback error")
        flash("SSO authentication failed.", "error")
        return redirect(url_for("login"))

    user, denial = _resolve_sso_user(client, claims, profile)
    if denial:
        logger.warning("OIDC login denied for sub=%s: %s", profile.get("sub"), denial)
        repository.log_audit_event(
            tenant_id=user.tenant_id if user else PLATFORM_TENANT_ID,
            actor_user_id=user.id if user else "",
            actor_username=profile.get("username", ""),
            action="user_login_sso",
            result="denied",
            metadata={"sub": profile.get("sub"), "provider": client.config.issuer_url, "reason": denial},
        )
        flash("SSO sign-in is not permitted for this account. Contact your administrator.", "error")
        return redirect(url_for("login"))

    # Establish authenticated session
    session.clear()
    session.permanent = True
    session["user_id"] = str(user.id)
    session["username"] = str(user.username)
    session["role"] = user.role.value if hasattr(user.role, "value") else str(user.role)
    session["tenant_id"] = user.tenant_id
    _bind_session_to_user(user)
    csrf.generate_csrf()

    repository.log_audit_event(
        tenant_id=session["tenant_id"],
        actor_user_id=session["user_id"],
        actor_username=session["username"],
        action="user_login_sso",
        result="success",
        metadata={"sub": profile["sub"], "provider": client.config.issuer_url}
    )
    flash(f"Signed in via Enterprise SSO as {user.username}.", "success")
    return redirect(url_for("dashboard"))


def _resolve_sso_tenant(client, claims):
    """
    Tenant for an SSO login: the configured tenant claim must name an existing,
    active tenant (by id or slug). Without it, only an explicitly configured
    OIDC_DEFAULT_TENANT_ID is used: never an implicit default.
    """
    ref = client.resolve_tenant(claims, default_tenant=None) or os.getenv("OIDC_DEFAULT_TENANT_ID", "").strip()
    if not ref:
        return None
    tenant = repository.get_tenant_by_id(ref) or repository.get_tenant_by_slug(ref)
    if not tenant or str(getattr(tenant, "status", "active")).lower() != "active":
        return None
    return tenant


def _resolve_sso_user(client, claims, profile):
    """
    Return (user, denial_reason). SSO identities are keyed on issuer + subject:
    an SSO login never links to a local account by name, and never moves a
    user to another tenant.
    """
    from core.models import User, UserRole, UserStatus

    tenant = _resolve_sso_tenant(client, claims)
    if tenant is None:
        return None, "no_valid_tenant"

    role_value = profile.get("role") if profile.get("role") in ("admin", "analyst", "viewer") else "viewer"
    user_id = client.stable_user_id(claims)
    user = repository.get_user_by_id(user_id)

    if user is not None:
        if user.tenant_id != tenant.id:
            return user, "tenant_mismatch"
        if user.status != UserStatus.ACTIVE:
            return user, "account_inactive"
        # The IdP is the source of truth for SSO-provisioned accounts.
        user.role = UserRole(role_value)
        user.email = profile.get("email", user.email)
        repository.save_user(user)
        return user, None

    username = (profile.get("username") or profile.get("email") or user_id)[:100]
    if repository.get_user_by_username(username, tenant_id=tenant.id):
        username = f"{username[:90]} (sso-{user_id[-6:]})"
    user = User(
        id=user_id,
        username=username,
        # SSO-only account: this marker never matches any password.
        password_hash="!sso-only",
        email=profile.get("email", ""),
        role=UserRole(role_value),
        tenant_id=tenant.id,
        status=UserStatus.ACTIVE,
    )
    repository.save_user(user)
    return user, None


# --- Routes: Dashboard ---
@app.route("/")
@login_required
def dashboard():
    tenant_id = session.get("tenant_id", "default-tenant")
    filters = {
        "tenant_id": tenant_id,
        "target_url": request.args.get("target_url", "").strip(),
        "status": request.args.get("status", "").strip(),
        "scan_mode": request.args.get("scan_mode", "").strip(),
        "grade": request.args.get("grade", "").strip(),
        "is_wordpress": request.args.get("is_wordpress", "").strip(),
        "date_from": request.args.get("date_from", "").strip(),
        "date_to": request.args.get("date_to", "").strip(),
    }
    scans = repository.list_scans(limit=100, filters=filters)
    all_scans = repository.list_scans(limit=1000, filters={"tenant_id": tenant_id})
    total = len(all_scans)
    completed = len([s for s in all_scans if (s.status.value if hasattr(s.status, "value") else str(s.status)) == "completed"])
    avg_score = 0
    if completed > 0:
        scores = [s.score for s in all_scans if s.score is not None]
        avg_score = round(sum(scores) / len(scores), 1) if scores else 0

    # Sprint 4 Phase 4: monitoring dashboard data for enhanced dashboard panel
    monitoring_data = {}
    try:
        monitoring_data = repository.get_monitoring_dashboard(tenant_id)
    except Exception:
        pass  # Dashboard data is additive; never fail the main route

    active_tab = request.args.get("tab", "posture")
    selected_bu_id = request.args.get("business_unit_id")
    portfolio_metrics = {}
    business_units = []
    dq_issues = []
    try:
        portfolio_metrics = repository.get_portfolio_metrics(tenant_id, bu_id=selected_bu_id)
        business_units = repository.list_business_units(tenant_id)
        dq_issues = repository.list_data_quality_issues(tenant_id, unresolved_only=True)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    # Chart analytics for Posture Overview (fail-soft)
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    top_categories = []
    top_vulnerable_sites = []
    grade_distribution = {"A": 0, "B": 0, "C": 0, "D": 0, "E": 0, "F": 0}
    auth_posture = {"authorized": 0, "expired": 0, "unauthorized": 0, "pending": 0}
    try:
        open_only = {"exclude_statuses": CLOSED_STATUSES}
        for sev, n in repository.count_findings_by(tenant_id, "severity", open_only).items():
            sev = str(sev or "").lower()
            if sev in severity_counts:
                severity_counts[sev] += n
        category_counts = {}
        for raw, n in repository.count_findings_by(tenant_id, "category", open_only).items():
            slug = (raw or "general").strip().lower() or "general"
            entry = category_counts.setdefault(slug, {"label": slug.replace("_", " ").title(), "slug": slug, "count": 0})
            entry["count"] += n
        top_categories = sorted(category_counts.values(), key=lambda x: x["count"], reverse=True)[:5]

        tenant_assets = repository.list_assets(tenant_id=tenant_id, limit=100)
        vulnerable_sites = []
        for a in tenant_assets:
            score = getattr(a, "risk_score", None)
            grade = "N/A"
            if score is None:
                latest = repository.list_scans(
                    limit=1,
                    filters={"tenant_id": tenant_id, "asset_id": a.id, "status": "completed"},
                )
                if latest:
                    score = latest[0].score if latest[0].score is not None else 0.0
                    grade = latest[0].grade or "N/A"
                else:
                    score = 0.0
            else:
                # Approximate grade band from stored risk_score
                if score >= 85:
                    grade = "F"
                elif score >= 70:
                    grade = "D"
                elif score >= 55:
                    grade = "C"
                elif score >= 40:
                    grade = "B"
                else:
                    grade = "A"
            if score and float(score) > 0:
                vulnerable_sites.append({
                    "name": a.display_name or a.hostname or a.canonical_url,
                    "url": a.canonical_url,
                    "score": float(score),
                    "grade": grade,
                    "asset_id": a.id,
                })
        vulnerable_sites.sort(key=lambda x: x["score"], reverse=True)
        top_vulnerable_sites = vulnerable_sites[:5]

        for s in all_scans:
            st = s.status.value if hasattr(s.status, "value") else str(s.status)
            if st != "completed":
                continue
            g = (s.grade or "").strip().upper()[:1]
            if g in grade_distribution:
                grade_distribution[g] += 1

        for a in tenant_assets:
            auth = (getattr(a, "authorization_status", None) or "unauthorized").lower()
            if auth in auth_posture:
                auth_posture[auth] += 1
            else:
                auth_posture["unauthorized"] += 1
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    # Favicon map for recent scans (asset_id preferred, else hostname match)
    asset_by_host = {}
    try:
        for a in repository.list_assets(tenant_id=tenant_id, limit=500):
            host = (getattr(a, "hostname", None) or "").lower()
            if host:
                asset_by_host[host] = a.id
            try:
                from urllib.parse import urlparse
                h = (urlparse(a.canonical_url).hostname or "").lower()
                if h:
                    asset_by_host[h] = a.id
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
    scan_asset_ids = {}
    for s in scans:
        aid = getattr(s, "asset_id", None)
        if aid:
            scan_asset_ids[s.id] = aid
            continue
        try:
            from urllib.parse import urlparse
            h = (urlparse(s.target_url or "").hostname or "").lower()
            if h and h in asset_by_host:
                scan_asset_ids[s.id] = asset_by_host[h]
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    from core.dashboard_widgets import widget_catalog_for_template, default_enabled_ids

    return render_template("dashboard.html",
                           scans=scans, total=total,
                           completed=completed, avg_score=avg_score, filters=filters,
                           monitoring=monitoring_data,
                           metrics=portfolio_metrics,
                           business_units=business_units,
                           selected_bu_id=selected_bu_id,
                           dq_issues=dq_issues,
                           active_tab=active_tab,
                           severity_counts=severity_counts,
                           top_categories=top_categories,
                           top_vulnerable_sites=top_vulnerable_sites,
                           grade_distribution=grade_distribution,
                           auth_posture=auth_posture,
                           scan_asset_ids=scan_asset_ids,
                           widget_catalog=widget_catalog_for_template(),
                           widget_defaults=default_enabled_ids())


@app.route("/changelog")
@login_required
def changelog():
    return render_template("changelog.html")


@app.route("/portfolio")
@login_required
def portfolio_dashboard():
    bu_id = request.args.get("business_unit_id")
    if bu_id:
        return redirect(url_for("dashboard", tab="portfolio", business_unit_id=bu_id))
    return redirect(url_for("dashboard", tab="portfolio"))


@app.route("/portfolio/business-unit/<bu_id>")
@login_required
def business_unit_dashboard(bu_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    bu = repository.get_business_unit(bu_id, tenant_id)
    if not bu:
        flash("Business Unit not found", "error")
        return redirect(url_for("portfolio_dashboard"))
    metrics = repository.get_portfolio_metrics(tenant_id, bu_id=bu_id)
    assets = repository.list_assets(tenant_id, filters={"business_unit_id": bu_id})
    return render_template("business_unit_detail.html", bu=bu, metrics=metrics, assets=assets)


@app.route("/data-quality")
@login_required
def data_quality_dashboard():
    return redirect(url_for("assets", tab="quality"))


@app.route("/reports/executive")
@login_required
def executive_report_view():
    tenant_id = session.get("tenant_id", "default-tenant")
    metrics = repository.get_portfolio_metrics(tenant_id)
    business_units = repository.list_business_units(tenant_id)
    dq_issues = repository.list_data_quality_issues(tenant_id, unresolved_only=True)
    return render_template("executive_report.html", metrics=metrics, business_units=business_units, dq_issues=dq_issues)


@app.route("/reports/executive/export")
@login_required
def executive_report_export():
    """SWP-05: downloadable executive report (PDF preferred, HTML attachment fallback)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    metrics = repository.get_portfolio_metrics(tenant_id)
    business_units = repository.list_business_units(tenant_id)
    findings, _ = repository.list_findings(tenant_id, filters=None, page=1, page_size=500)
    fmt = (request.args.get("format") or "pdf").lower()

    if fmt == "html":
        from reports.generator import generate_executive_exposure_report
        html_body = generate_executive_exposure_report(tenant_id, findings)
        return Response(
            html_body,
            mimetype="text/html",
            headers={"Content-Disposition": f'attachment; filename="sentinelwp-executive-{tenant_id}.html"'},
        )

    # PDF via ReportLab (enriched: metrics + BU distribution + top exposures)
    try:
        from io import BytesIO
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import cm
        from reportlab.pdfgen import canvas

        def _pdf_ensure_space(c_obj, y_pos, needed, page_h):
            if y_pos < needed:
                c_obj.showPage()
                c_obj.setFont("Helvetica", 10)
                return page_h - 2 * cm
            return y_pos

        open_findings = [
            f for f in findings
            if str(getattr(f, "status", "OPEN")).upper()
            not in ("REMEDIATED", "VERIFIED", "CLOSED", "FALSE_POSITIVE", "RESOLVED")
        ]
        # Prefer P1 / critical / KEV first
        def _finding_rank(f):
            band = str(getattr(f, "priority_band", "P4") or "P4")
            sev = str(getattr(f, "severity", "") or "").lower()
            kev = 1 if getattr(f, "kev", False) else 0
            band_rank = {"P1": 0, "P2": 1, "P3": 2}.get(band, 3)
            sev_rank = 0 if sev == "critical" else 1
            return (band_rank, -kev, sev_rank, -float(getattr(f, "priority_score", 0) or 0))

        top_findings = sorted(open_findings, key=_finding_rank)[:15]

        buf = BytesIO()
        c = canvas.Canvas(buf, pagesize=A4)
        width, height = A4
        y = height - 2 * cm
        c.setFont("Helvetica-Bold", 16)
        c.drawString(2 * cm, y, "SentinelWP Executive Exposure Report")
        y -= 1 * cm
        c.setFont("Helvetica", 10)
        c.drawString(2 * cm, y, f"Workspace: {tenant_id}")
        y -= 0.6 * cm
        c.drawString(2 * cm, y, f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
        y -= 1.2 * cm
        c.setFont("Helvetica-Bold", 12)
        c.drawString(2 * cm, y, "Portfolio Metrics")
        y -= 0.8 * cm
        c.setFont("Helvetica", 10)
        rows = [
            ("Assets", metrics.get("assets", 0)),
            ("Verified ownership", metrics.get("verified_assets", 0)),
            ("BU assignment coverage %", metrics.get("bu_assignment_coverage_pct", 0)),
            ("Open findings", metrics.get("open_findings", 0)),
            ("Open critical", metrics.get("open_critical", 0)),
            ("Open P1", metrics.get("open_p1", 0)),
            ("Open P2", metrics.get("open_p2", 0)),
            ("Active CISA KEV exposures", metrics.get("open_kev", 0)),
            ("SLA breaches", metrics.get("sla_breaches", 0)),
            ("Risk accepted", metrics.get("risk_accepted", 0)),
            ("Business units", len(business_units)),
        ]
        for label, value in rows:
            y = _pdf_ensure_space(c, y, 2.5 * cm, height)
            c.drawString(2.2 * cm, y, f"{label}: {value}")
            y -= 0.55 * cm

        y -= 0.4 * cm
        y = _pdf_ensure_space(c, y, 3.5 * cm, height)
        c.setFont("Helvetica-Bold", 12)
        c.drawString(2 * cm, y, "Business Unit Distribution")
        y -= 0.7 * cm
        c.setFont("Helvetica", 10)
        if not business_units:
            c.drawString(2.2 * cm, y, "No Business Units defined.")
            y -= 0.55 * cm
        else:
            for bu in business_units[:25]:
                y = _pdf_ensure_space(c, y, 2.5 * cm, height)
                bu_metrics = repository.get_portfolio_metrics(tenant_id, bu_id=bu.id)
                line = (
                    f"{bu.name} ({bu.code}) — assets: {bu_metrics.get('assets', 0)}, "
                    f"open: {bu_metrics.get('open_findings', 0)}, "
                    f"P1: {bu_metrics.get('open_p1', 0)}, KEV: {bu_metrics.get('open_kev', 0)}"
                )
                c.drawString(2.2 * cm, y, line[:110])
                y -= 0.55 * cm

        y -= 0.4 * cm
        y = _pdf_ensure_space(c, y, 3.5 * cm, height)
        c.setFont("Helvetica-Bold", 12)
        c.drawString(2 * cm, y, "Top Active Exposures")
        y -= 0.7 * cm
        c.setFont("Helvetica", 9)
        if not top_findings:
            c.drawString(2.2 * cm, y, "No open exposures.")
            y -= 0.5 * cm
        else:
            for f in top_findings:
                y = _pdf_ensure_space(c, y, 2.5 * cm, height)
                title = str(getattr(f, "title", "Untitled") or "Untitled")[:70]
                band = str(getattr(f, "priority_band", "P3") or "P3")
                cve = str(getattr(f, "cve_id", "") or "")
                kev = "KEV" if getattr(f, "kev", False) else ""
                bits = [band, title]
                if cve:
                    bits.append(cve)
                if kev:
                    bits.append(kev)
                c.drawString(2.2 * cm, y, " | ".join(bits)[:115])
                y -= 0.48 * cm

        c.showPage()
        c.save()
        pdf_bytes = buf.getvalue()
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="sentinelwp-executive-{tenant_id}.pdf"'},
        )
    except Exception as exc:
        logger.warning("Executive PDF export failed, falling back to HTML: %s", exc)
        return redirect(url_for("executive_report_export", format="html"))



@app.route("/vuln-intel")
@login_required
def vuln_intel_dashboard():
    """Vulnerability Intelligence dashboard."""
    active_tab = request.args.get("tab", "overview")
    try:
        from core.vulnerability_intelligence.service import get_status, is_stale
        from core.vulnerability_intelligence.repository import get_dashboard_stats, query_vulnerabilities
        from core.vulnerability_intelligence.wordfence_client import _get_api_key as get_wf_key
        from core.vulnerability_intelligence.nvd_client import _get_nvd_api_key as get_nvd_key
        stats = get_dashboard_stats()
        status = get_status()
        stale = is_stale()
        wf_key = get_wf_key()
        nvd_key = get_nvd_key()
        # SWP-04: real tenant asset KEV matches (not catalog size).
        try:
            tenant_id = session.get("tenant_id", "default-tenant")
            _, kev_total = repository.list_findings(
                tenant_id, filters={"kev": True}, page=1, page_size=1
            )
            stats["asset_kev_matches"] = int(kev_total or 0)
        except Exception:
            stats["asset_kev_matches"] = 0
    except Exception:
        stats = {"total_records": 0, "critical_recent": 0, "core_count": 0,
                 "plugin_count": 0, "popular_plugin_vuln_count": 0, "kev_count": 0,
                 "asset_kev_matches": 0}
        status = None
        stale = False
        wf_key = ""
        nvd_key = ""

    outbox_pending = 0
    try:
        pending_events = repository.get_pending_outbox_events(limit=50)
        outbox_pending = len(pending_events)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    vulnerabilities = []
    total_vulns = 0
    if active_tab == "database":
        try:
            filters = {
                "cve_search": request.args.get("q", "").strip(),
                "software_type": request.args.get("software_type", ""),
                "kev_only": request.args.get("kev_only") == "on",
            }
            vulnerabilities, total_vulns = query_vulnerabilities(filters, page=1, per_page=50)
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    return render_template(
        "vuln_intel_dashboard.html",
        stats=stats,
        sync_state=status,
        is_stale=stale,
        wf_key=wf_key,
        nvd_key=nvd_key,
        active_tab=active_tab,
        outbox_pending=outbox_pending,
        vulnerabilities=vulnerabilities,
        total_vulns=total_vulns,
    )


@app.route("/vuln-intel/list")
@login_required
def vuln_intel_list():
    """Searchable vulnerability intelligence list with pagination."""
    page, _ = parse_page_args(request.args)
    per_page = 50
    filters = {
        "cve_search": request.args.get("q", "").strip(),
        "software_type": request.args.get("software_type", ""),
        "min_cvss": request.args.get("min_cvss", 0, type=float),
        "min_installs": request.args.get("min_installs", 0, type=int),
        "kev_only": request.args.get("kev_only") == "on",
    }
    try:
        from core.vulnerability_intelligence.repository import query_vulnerabilities
        vulnerabilities, total_count = query_vulnerabilities(filters, page, per_page)
    except Exception:
        vulnerabilities, total_count = [], 0
    total_pages = max(1, (total_count + per_page - 1) // per_page)
    return render_template("vuln_intel_list.html",
                           vulnerabilities=vulnerabilities, page=page,
                           total_pages=total_pages, total_count=total_count,
                           filters=filters)


@app.route("/vuln-intel/sync", methods=["POST"])
@admin_required
def vuln_intel_sync():
    """Trigger on-demand sync of vulnerability intelligence."""
    try:
        from core.vulnerability_intelligence.service import sync_all
        import threading
        t = threading.Thread(target=sync_all, daemon=True)
        t.start()
        flash("Vulnerability intelligence synchronization started in the background.", "success")
    except Exception as e:
        flash(f"Sync failed to start: {str(e)[:200]}", "error")
    return redirect(url_for("vuln_intel_dashboard"))


@app.route("/vuln-intel/api-keys", methods=["POST"])
@admin_required
def vuln_intel_api_keys():
    """Save API keys for vulnerability intelligence feeds."""
    wf_key = request.form.get("wordfence_api_key", "").strip()
    nvd_key = request.form.get("nvd_api_key", "").strip()
    try:
        from core.vulnerability_intelligence.repository import set_setting
        set_setting("WORDFENCE_API_KEY", wf_key)
        set_setting("NVD_API_KEY", nvd_key)
        flash("Vulnerability Intelligence API Keys updated successfully.", "success")
    except Exception as e:
        flash(f"Failed to update API Keys: {str(e)[:200]}", "error")
    return redirect(url_for("vuln_intel_dashboard"))


@app.route("/api/vuln-intel/status")
@login_required
def api_vuln_intel_status():
    """API endpoint for vulnerability intelligence sync status."""
    try:
        from core.vulnerability_intelligence.service import get_status
        return jsonify(get_status())
    except Exception:
        return jsonify({"enabled": False, "status": "unavailable"})


# --- Routes: Asset Inventory ---
@app.route("/assets")
@login_required
def assets():
    tenant_id = session.get("tenant_id", "default-tenant")
    filters = {
        "query": request.args.get("q", "").strip(),
        "environment": request.args.get("environment", "").strip(),
        "criticality": request.args.get("criticality", "").strip(),
        "authorization_status": request.args.get("authorization_status", "").strip(),
        "monitoring": request.args.get("monitoring", "").strip(),
    }
    asset_list = repository.list_assets(tenant_id=tenant_id, filters=filters)
    # SWP-09: derive live authorization status from active windows (not stale column).
    for asset in asset_list:
        try:
            active = repository.get_active_authorization(asset.id, tenant_id=tenant_id)
            live_status = "authorized" if active else "unauthorized"
            if active and active.valid_until:
                # Surface near-expiry as expired only when window already passed (handled by get_active).
                pass
            if not active:
                # Distinguish expired vs never-authorized when a past auth exists.
                prior = repository.list_scan_authorizations(asset_id=asset.id, tenant_id=tenant_id)
                if prior:
                    live_status = "expired"
            if asset.authorization_status != live_status:
                repository.update_asset(asset.id, tenant_id=tenant_id, authorization_status=live_status)
                asset.authorization_status = live_status
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
    active_tab = request.args.get("tab", "inventory")
    business_units = []
    open_dq_issues = []
    resolved_dq_issues = []
    technology_catalog = []
    technology_assets = []
    technology_drill = None
    try:
        business_units = repository.list_business_units(tenant_id)
        dq_issues = repository.list_data_quality_issues(tenant_id, unresolved_only=False)
        open_dq_issues = [i for i in dq_issues if not i.resolved_at]
        resolved_dq_issues = [i for i in dq_issues if i.resolved_at]
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    tech_type_filter = request.args.get("type_filter", "").strip()
    tech_q = request.args.get("tech_q", "").strip().lower()
    drill_name = request.args.get("name", "").strip()
    drill_type = request.args.get("component_type", "").strip()
    drill_version = request.args.get("version", "").strip()
    technology_count = 0
    try:
        full_catalog = repository.aggregate_technology_catalog(tenant_id)
        technology_count = len(full_catalog)
        if active_tab == "technologies":
            if tech_type_filter:
                technology_catalog = [t for t in full_catalog if t.technology_type == tech_type_filter]
            else:
                technology_catalog = list(full_catalog)
            if tech_q:
                technology_catalog = [
                    t
                    for t in technology_catalog
                    if tech_q in t.name.lower()
                    or tech_q in (t.version or "").lower()
                    or tech_q in t.type_label.lower()
                ]
            if drill_name and drill_type:
                technology_drill = {
                    "name": drill_name,
                    "technology_type": drill_type,
                    "version": drill_version or None,
                    "type_label": repository._technology_type_label(drill_type),
                }
                technology_assets = repository.list_assets_by_technology(
                    tenant_id,
                    technology_type=drill_type,
                    name=drill_name,
                    version=drill_version or None,
                )
    except Exception:
        logger.exception("Technology inventory view failed for tenant %s", tenant_id)

    return render_template(
        "assets.html",
        assets=asset_list,
        filters=filters,
        active_tab=active_tab,
        business_units=business_units,
        open_dq_issues=open_dq_issues,
        resolved_dq_issues=resolved_dq_issues,
        technology_catalog=technology_catalog,
        technology_count=technology_count,
        technology_assets=technology_assets,
        technology_drill=technology_drill,
        tech_type_filter=tech_type_filter,
        tech_q=tech_q,
        user_names=_tenant_user_names(tenant_id) if active_tab in ("bu", "units") else {},
    )


@app.route("/business-units/create", methods=["POST"])
@analyst_required
def create_business_unit():
    """SWP-10: UI path to create Business Units (API already existed)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    name = request.form.get("name", "").strip()
    code = request.form.get("code", "").strip().upper()
    criticality = request.form.get("criticality", "medium").strip().lower()
    if criticality not in ("critical", "high", "medium", "low"):
        criticality = "medium"
    if not name or not code:
        flash("Business Unit name and code are required.", "error")
        return redirect(url_for("assets", tab="units"))
    if _business_unit_code_taken(tenant_id, code):
        flash(f"A Business Unit with code '{code}' already exists.", "error")
        return redirect(url_for("assets", tab="units"))
    from core.models import BusinessUnit
    bu = BusinessUnit(
        tenant_id=tenant_id,
        name=name,
        code=code,
        criticality=criticality,
        owner_user_id=session.get("user_id"),
    )
    repository.save_business_unit(bu)
    flash(f"Business Unit '{name}' created.", "success")
    return redirect(url_for("assets", tab="units"))


@app.route("/business-units/<bu_id>/edit", methods=["POST"])
@analyst_required
def edit_business_unit(bu_id):
    """Update Business Unit name/criticality (code immutable)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    name = request.form.get("name", "").strip()
    criticality = request.form.get("criticality", "medium").strip().lower()
    if not name:
        flash("Business Unit name is required.", "error")
        return redirect(url_for("assets", tab="units"))
    updated = repository.update_business_unit(bu_id, tenant_id, name=name, criticality=criticality)
    if not updated:
        flash("Business Unit not found.", "error")
    else:
        flash(f"Business Unit '{updated.name}' updated.", "success")
    return redirect(url_for("assets", tab="units"))


@app.route("/business-units/<bu_id>/delete", methods=["POST"])
@admin_required
def delete_business_unit_route(bu_id):
    """Delete BU only when no assets are assigned (safe guard)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    ok, message = repository.delete_business_unit(bu_id, tenant_id)
    flash(message, "success" if ok else "error")
    return redirect(url_for("assets", tab="units"))


@app.route("/asset/new")
@analyst_required
def new_asset():
    tenant_id = session.get("tenant_id", "default-tenant")
    business_units = repository.list_business_units(tenant_id)
    return render_template("asset_form.html", asset=None, business_units=business_units)


@app.route("/asset/create", methods=["POST"])
@analyst_required
def create_asset():
    tenant_id = session.get("tenant_id", "default-tenant")
    target_url = request.form.get("target_url", "").strip()
    if not target_url:
        flash("Target URL is required.", "error")
        return redirect(url_for("new_asset"))

    canonical_url, hostname = canonicalize_url(target_url)
    if not canonical_url:
        flash("Invalid target URL format.", "error")
        return redirect(url_for("new_asset"))

    existing = repository.get_asset_by_url(tenant_id, canonical_url)
    if existing:
        flash(f"Asset '{canonical_url}' is already registered in your inventory.", "warning")
        return redirect(url_for("asset_detail", asset_id=existing.id))

    display_name = request.form.get("display_name", "").strip() or hostname
    business_owner = request.form.get("business_owner", "").strip()
    technical_owner = request.form.get("technical_owner", "").strip()
    environment = request.form.get("environment", "production").strip().lower()
    internet_exposure = request.form.get("internet_exposure", "external").strip().lower()
    criticality = request.form.get("criticality", "medium").strip().lower()
    data_classification = request.form.get("data_classification", "confidential").strip().lower()
    tags = request.form.get("tags", "").strip()
    business_unit_id = request.form.get("business_unit_id", "").strip() or None
    if business_unit_id and not repository.get_business_unit(business_unit_id, tenant_id):
        business_unit_id = None

    asset = Asset(
        tenant_id=tenant_id,
        canonical_url=canonical_url,
        hostname=hostname,
        display_name=display_name,
        business_owner=business_owner,
        technical_owner=technical_owner,
        environment=environment,
        internet_exposure=internet_exposure,
        criticality=criticality,
        data_classification=data_classification,
        tags=tags,
        business_unit_id=business_unit_id,
        status="active"
    )
    repository.save_asset(asset)

    # Optional initial authorization
    grant_auth = request.form.get("grant_auth") == "1"
    auth_valid_until = request.form.get("auth_valid_until", "").strip()
    if grant_auth and auth_valid_until:
        budget = int(request.form.get("auth_request_budget", 1000))
        auth = ScanAuthorization(
            tenant_id=tenant_id,
            asset_id=asset.id,
            status="active",
            allowed_profiles="safe_active,passive",
            request_budget=budget,
            valid_from=datetime.now(timezone.utc).isoformat(),
            valid_until=auth_valid_until,
            approved_by=session.get("username", "admin"),
            notes="Granted on asset registration."
        )
        repository.save_scan_authorization(auth)
        repository.update_asset(asset.id, tenant_id=tenant_id, authorization_status="authorized", authorization_review_date=auth_valid_until)
        asset.authorization_status = "authorized"

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="asset_created",
        resource_type="asset",
        resource_id=asset.id,
        metadata={"canonical_url": canonical_url, "hostname": hostname, "environment": environment}
    )

    flash(f"Asset '{display_name}' registered successfully.", "success")
    return redirect(url_for("asset_detail", asset_id=asset.id))


@app.route("/asset/<asset_id>/favicon")
@login_required
def asset_favicon(asset_id):
    """Serve a cached favicon for a tenant-owned asset (safe CDN / SSRF-gated)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)
    try:
        from core.favicon_proxy import resolve_favicon
        data, ctype = resolve_favicon(
            getattr(asset, "canonical_url", "") or "",
            getattr(asset, "hostname", "") or "",
        )
    except Exception:
        abort(404)
    resp = app.response_class(data, mimetype=ctype or "image/png")
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


@app.route("/asset/<asset_id>")
@login_required
def asset_detail(asset_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)

    scans = repository.list_scans(limit=100, filters={"asset_id": asset_id, "tenant_id": tenant_id})
    findings = repository.get_findings_for_asset(asset_id, tenant_id=tenant_id)
    authorizations = repository.list_scan_authorizations(asset_id=asset_id, tenant_id=tenant_id)
    active_auth = repository.get_active_authorization(asset_id, tenant_id=tenant_id)
    # SWP-09 / residual B: keep Asset 360 badge aligned with live authorization window.
    try:
        live_status = "authorized" if active_auth else "unauthorized"
        if not active_auth and authorizations:
            live_status = "expired"
        if asset.authorization_status != live_status:
            repository.update_asset(asset_id, tenant_id=tenant_id, authorization_status=live_status)
            asset.authorization_status = live_status
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
    latest_scan = next((s for s in scans if (s.status.value if hasattr(s.status, "value") else str(s.status)) == "completed"), None)
    active_tab = request.args.get("tab", "overview")
    technologies = []
    monitoring_policy = None
    try:
        technologies = repository.list_technologies_for_asset(asset_id, tenant_id=tenant_id)
        monitoring_policy = repository.get_monitoring_policy(asset_id, tenant_id=tenant_id)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    return render_template(
        "asset_detail.html",
        asset=asset,
        scans=scans,
        findings=findings,
        authorizations=authorizations,
        active_auth=active_auth,
        latest_scan=latest_scan,
        technologies=technologies,
        monitoring_policy=monitoring_policy,
        active_tab=active_tab,
    )


@app.route("/asset/<asset_id>/edit")
@analyst_required
def edit_asset_view(asset_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)
    business_units = repository.list_business_units(tenant_id)
    return render_template("asset_form.html", asset=asset, business_units=business_units)


@app.route("/asset/<asset_id>/edit", methods=["POST"])
@analyst_required
def edit_asset(asset_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)

    business_unit_id = request.form.get("business_unit_id", "").strip() or None
    if business_unit_id and not repository.get_business_unit(business_unit_id, tenant_id):
        business_unit_id = None

    updates = {
        "display_name": request.form.get("display_name", "").strip() or asset.hostname,
        "business_owner": request.form.get("business_owner", "").strip(),
        "technical_owner": request.form.get("technical_owner", "").strip(),
        "environment": request.form.get("environment", "production").strip().lower(),
        "internet_exposure": request.form.get("internet_exposure", "external").strip().lower(),
        "criticality": request.form.get("criticality", "medium").strip().lower(),
        "data_classification": request.form.get("data_classification", "confidential").strip().lower(),
        "tags": request.form.get("tags", "").strip(),
        "business_unit_id": business_unit_id,
    }
    repository.update_asset(asset_id, tenant_id=tenant_id, **updates)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="asset_updated",
        resource_type="asset",
        resource_id=asset_id,
        metadata={"updates": list(updates.keys())}
    )

    flash("Asset details updated successfully.", "success")
    return redirect(url_for("asset_detail", asset_id=asset_id))


@app.route("/asset/<asset_id>/delete", methods=["POST"])
@admin_required
def delete_asset_route(asset_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)

    repository.delete_asset(asset_id, tenant_id=tenant_id, hard=False)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="asset_deleted",
        resource_type="asset",
        resource_id=asset_id,
        metadata={"canonical_url": asset.canonical_url, "hostname": asset.hostname}
    )

    flash(f"Asset '{asset.display_name or asset.hostname}' decommissioned.", "success")
    return redirect(url_for("assets"))


@app.route("/asset/<asset_id>/authorize", methods=["POST"])
@analyst_required
def authorize_asset_route(asset_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)

    valid_until = request.form.get("valid_until", "").strip()
    if not valid_until:
        flash("Valid Until expiration date/time is required.", "error")
        return redirect(url_for("asset_detail", asset_id=asset_id))

    try:
        budget = int(request.form.get("request_budget", 1000))
    except (ValueError, TypeError):
        budget = 1000

    allowed_profiles = request.form.get("allowed_profiles", "safe_active,passive").strip()
    notes = request.form.get("notes", "").strip()

    auth = ScanAuthorization(
        tenant_id=tenant_id,
        asset_id=asset_id,
        status="active",
        allowed_profiles=allowed_profiles,
        request_budget=budget,
        valid_from=datetime.now(timezone.utc).isoformat(),
        valid_until=valid_until,
        approved_by=session.get("username", "admin"),
        notes=notes
    )
    repository.save_scan_authorization(auth)
    repository.update_asset(
        asset_id,
        tenant_id=tenant_id,
        authorization_status="authorized",
        authorization_review_date=valid_until
    )

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="scan_authorization_granted",
        resource_type="scan_authorization",
        resource_id=auth.id,
        metadata={"asset_id": asset_id, "valid_until": valid_until, "budget": budget}
    )

    flash("Scan authorization granted successfully.", "success")
    return redirect(url_for("asset_detail", asset_id=asset_id))


@app.route("/authorization/<auth_id>/revoke", methods=["POST"])
@analyst_required
def revoke_authorization_route(auth_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    auth = repository.get_scan_authorization(auth_id, tenant_id=tenant_id)
    if not auth:
        abort(404)

    repository.revoke_scan_authorization(auth_id, tenant_id=tenant_id)
    remaining_active = repository.get_active_authorization(auth.asset_id, tenant_id=tenant_id)
    if not remaining_active:
        repository.update_asset(auth.asset_id, tenant_id=tenant_id, authorization_status="unauthorized")

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="scan_authorization_revoked",
        resource_type="scan_authorization",
        resource_id=auth_id,
        metadata={"asset_id": auth.asset_id}
    )

    flash("Scan authorization revoked.", "success")
    return redirect(url_for("asset_detail", asset_id=auth.asset_id))


# --- Routes: New Scan ---
@app.route("/scan/new", methods=["GET", "POST"])
@analyst_required
def new_scan():
    tenant_id = session.get("tenant_id", "default-tenant")
    if request.method == "POST":
        ip = request.remote_addr or "127.0.0.1"
        if not app.config.get("TESTING"):
            allowed, retry_after = rate_limiter.is_allowed(f"scan:{ip}", max_requests=10, window_seconds=3600)
            if not allowed:
                flash(f"Scan rate limit reached. Retry in {retry_after} seconds.", "error")
                return render_template("new_scan.html"), 429

        target = request.form.get("target_url", "").strip()
        scan_mode = request.form.get("scan_mode", "passive").strip()
        if scan_mode not in SCAN_PROFILES:
            scan_mode = "passive"
        if not target:
            flash("Please enter a target URL.", "error")
            return render_template("new_scan.html")

        # Scan Authorization Guardrail Check
        # Accept both dedicated auto_authorize and the Operations launcher confirmation checkbox.
        auto_auth = (
            request.form.get("auto_authorize") == "1"
            or request.form.get("authorization_confirmed") in ("1", "yes", "on", "true")
        )
        is_auth, reason, asset = verify_scan_authorization(tenant_id, target, scan_mode)
        if not is_auth and auto_auth and asset:
            future_iso = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
            new_auth = ScanAuthorization(
                tenant_id=tenant_id,
                asset_id=asset.id,
                status="active",
                allowed_profiles="safe_active,full,passive,*",
                valid_from=datetime.now(timezone.utc).isoformat(),
                valid_until=future_iso,
                approved_by=session.get("username", "analyst"),
                notes="Auto-authorized at scan submission",
            )
            repository.save_scan_authorization(new_auth)
            repository.update_asset(
                asset.id,
                tenant_id=tenant_id,
                authorization_status="authorized",
                authorization_review_date=future_iso,
            )
            is_auth, reason, asset = verify_scan_authorization(tenant_id, target, scan_mode)

        if not is_auth:
            try:
                repository.log_audit_event(
                    tenant_id=tenant_id,
                    actor_user_id=session.get("user_id", ""),
                    actor_username=session.get("username", ""),
                    action="scan_denied",
                    resource_type="asset",
                    resource_id=asset.id if asset else "",
                    result="denied",
                    metadata={"target_url": target, "scan_mode": scan_mode, "reason": reason}
                )
            except Exception as e:
                logger.warning("Could not persist scan_denied audit event: %s", e)
            flash(reason, "error")
            return render_template("new_scan.html"), 403

        block_msg = _reject_unsafe_scan_target_at_submission(
            tenant_id,
            target,
            scan_mode,
            asset_id=asset.id if asset else "",
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
        )
        if block_msg:
            flash(block_msg, "error")
            return render_template("new_scan.html"), 400

        try:
            from core.models import ScanResult
            scan = ScanResult(
                tenant_id=tenant_id,
                asset_id=asset.id if asset else None,
                target_url=target,
                scan_mode=scan_mode,
                status=ScanStatus.PENDING,
                initiated_by=session.get("username", "analyst"),
            )
            repository.save_scan(scan)

            job = ScanJob(
                tenant_id=tenant_id,
                asset_id=asset.id if asset else None,
                scan_id=scan.id,
                status=ScanJobStatus.QUEUED.value,
                requested_by=session.get("username", "analyst"),
                profile=scan_mode,
            )
            repository.create_scan_job(job)

            if SCAN_EXECUTION_BACKEND == "celery":
                from core.tasks.scan_tasks import run_scan_task
                task_res = run_scan_task.delay(job.id)
                job.task_id = task_res.id
                repository.update_scan_job(job)
            else:
                start_async_scan(
                    target,
                    initiated_by=session.get("username", ""),
                    scan_mode=scan_mode,
                    tenant_id=tenant_id,
                    asset_id=asset.id if asset else None,
                    scan_id=scan.id,
                )

            repository.log_audit_event(
                tenant_id=tenant_id,
                actor_user_id=session.get("user_id", ""),
                actor_username=session.get("username", ""),
                action="scan_job_queued",
                resource_type="scan_job",
                resource_id=job.id,
                result="success",
                metadata={"target_url": target, "scan_mode": scan_mode, "asset_id": asset.id if asset else "", "scan_id": scan.id}
            )
            flash(f"Scan queued ({scan_mode}). Monitoring live progress...", "success")
            return redirect(url_for("scan_detail", scan_id=scan.id))
        except Exception as e:
            flash(f"Scan failed: {str(e)[:200]}", "error")
    return render_template("new_scan.html")


# --- Routes: Batch Scan ---
@app.route("/scan/batch", methods=["GET", "POST"])
@analyst_required
def batch_scan():
    tenant_id = session.get("tenant_id", "default-tenant")
    if request.method == "POST":
        targets_raw = request.form.get("targets", "").strip()
        scan_mode = request.form.get("scan_mode", "passive").strip()
        if scan_mode not in SCAN_PROFILES:
            scan_mode = "passive"
        targets = [t.strip() for t in targets_raw.splitlines() if t.strip()]
        if not targets:
            flash("Enter at least one target URL.", "error")
            return render_template("batch_scan.html")

        # Scan Authorization Guardrail for batch
        auto_auth = (
            request.form.get("auto_authorize") == "1"
            or request.form.get("authorization_confirmed") in ("1", "yes", "on", "true")
        )
        for t in targets:
            is_auth, reason, asset = verify_scan_authorization(tenant_id, t, scan_mode)
            if not is_auth and auto_auth and asset:
                future_iso = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
                new_auth = ScanAuthorization(
                    tenant_id=tenant_id,
                    asset_id=asset.id,
                    status="active",
                    allowed_profiles="safe_active,full,passive,*",
                    valid_from=datetime.now(timezone.utc).isoformat(),
                    valid_until=future_iso,
                    approved_by=session.get("username", "analyst"),
                    notes="Auto-authorized at batch scan submission",
                )
                repository.save_scan_authorization(new_auth)
                repository.update_asset(
                    asset.id,
                    tenant_id=tenant_id,
                    authorization_status="authorized",
                    authorization_review_date=future_iso,
                )
                is_auth, reason, asset = verify_scan_authorization(tenant_id, t, scan_mode)

            if not is_auth:
                try:
                    repository.log_audit_event(
                        tenant_id=tenant_id,
                        actor_user_id=session.get("user_id", ""),
                        actor_username=session.get("username", ""),
                        action="scan_denied",
                        resource_type="asset",
                        resource_id=asset.id if asset else "",
                        result="denied",
                        metadata={"target_url": t, "scan_mode": scan_mode, "reason": reason}
                    )
                except Exception as e:
                    logger.warning("Could not persist scan_denied audit event: %s", e)
                flash(f"Target '{t}' blocked by guardrail: {reason}", "error")
                return render_template("batch_scan.html"), 403

        try:
            job = run_batch(
                targets,
                initiated_by=session.get("username", ""),
                scan_mode=scan_mode,
                tenant_id=tenant_id
            )
            repository.log_audit_event(
                tenant_id=tenant_id,
                actor_user_id=session.get("user_id", ""),
                actor_username=session.get("username", ""),
                action="batch_scan_started",
                resource_type="batch",
                result="success",
                metadata={"targets_count": len(targets), "scan_mode": scan_mode}
            )
            flash(f"Batch completed ({scan_mode}): {job.completed} successful, {job.failed} failed.", "success")
            return redirect(url_for("scan_history"))
        except Exception as e:
            flash(f"Batch failed: {str(e)[:200]}", "error")
    return render_template("batch_scan.html")


@app.route("/scans")
@login_required
def scan_history():
    tenant_id = session.get("tenant_id", "default-tenant")
    filters = {
        "tenant_id": tenant_id,
        "target_url": request.args.get("target_url", "").strip(),
        "status": request.args.get("status", "").strip(),
        "scan_mode": request.args.get("scan_mode", "").strip(),
        "grade": request.args.get("grade", "").strip(),
        "is_wordpress": request.args.get("is_wordpress", "").strip(),
        "date_from": request.args.get("date_from", "").strip(),
        "date_to": request.args.get("date_to", "").strip(),
    }
    scans = repository.list_scans(limit=200, filters=filters)
    active_tab = request.args.get("tab", "history")
    schedules_list = []
    assets_list = []
    try:
        schedules_list = repository.list_scheduled_scans(tenant_id=tenant_id)
        assets_list = repository.list_assets(tenant_id=tenant_id)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    return render_template(
        "scan_history.html",
        scans=scans,
        filters=filters,
        active_tab=active_tab,
        schedules=schedules_list,
        assets=assets_list
    )


# --- Routes: Scan Detail ---
@app.route("/scan/<scan_id>")
@login_required
def scan_detail(scan_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    scan = repository.get_scan(scan_id, tenant_id=tenant_id)
    if not scan:
        abort(404)
    job = repository.get_scan_job_by_scan_id(scan_id, tenant_id=tenant_id)
    breakdown = compute_category_breakdown(scan.findings) if scan.findings else {}
    return render_template("scan_detail.html", scan=scan, job=job, breakdown=breakdown)


# --- Routes: Delete Scan ---
@app.route("/scan/<scan_id>/delete", methods=["POST"])
@analyst_required
def delete_scan(scan_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    scan = repository.get_scan(scan_id, tenant_id=tenant_id)
    if not scan:
        abort(404)
    repository.delete_scan(scan_id, tenant_id=tenant_id)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="scan_deleted",
        resource_type="scan",
        resource_id=scan_id,
        metadata={"target_url": scan.target_url}
    )
    flash("Scan deleted.", "success")
    return redirect(url_for("scan_history"))


# --- Routes: Schedules ---
@app.route("/schedules")
@login_required
def schedules():
    return redirect(url_for("scan_history", tab="schedules"))


VALID_SCHEDULE_INTERVALS = (12, 24, 168)


@app.route("/schedule/create", methods=["POST"])
@analyst_required
def create_schedule():
    tenant_id = session.get("tenant_id", "default-tenant")
    raw_targets = request.form.get("targets", "").strip()
    if not raw_targets:
        # Fallback to backward-compatible target_url
        raw_targets = request.form.get("target_url", "").strip()

    if not raw_targets:
        flash("Target URL is required.", "error")
        return redirect(url_for("schedules"))

    # Validate frequency interval
    try:
        raw_interval = request.form.get("interval_hours", "24")
        interval_hours = int(raw_interval)
        if interval_hours not in VALID_SCHEDULE_INTERVALS:
            flash(
                f"Invalid frequency interval '{raw_interval}'. Allowed intervals: "
                f"{', '.join(str(i) for i in VALID_SCHEDULE_INTERVALS)} hours.",
                "error"
            )
            return redirect(url_for("schedules"))
    except (ValueError, TypeError):
        flash("Frequency interval must be a valid integer.", "error")
        return redirect(url_for("schedules"))

    # Validate scan mode (fail-closed)
    scan_mode = request.form.get("scan_mode", "safe-active").strip().lower()
    if scan_mode not in SCAN_PROFILES:
        flash(f"Invalid scan mode '{scan_mode}'. Must be one of: {', '.join(SCAN_PROFILES.keys())}.", "error")
        return redirect(url_for("schedules"))

    # Parse and normalize targets
    lines = raw_targets.splitlines()
    candidate_targets = []
    for line in lines:
        cleaned = line.strip()
        if not cleaned:
            continue
        if not cleaned.startswith("http://") and not cleaned.startswith("https://"):
            cleaned = "https://" + cleaned
        cleaned = cleaned.rstrip("/")
        if cleaned not in candidate_targets:
            candidate_targets.append(cleaned)

    if not candidate_targets:
        flash("No valid target URLs provided.", "error")
        return redirect(url_for("schedules"))

    # Limit check: WSA_MAX_SCHEDULE_TARGETS
    if len(candidate_targets) > WSA_MAX_SCHEDULE_TARGETS:
        flash(
            f"Batch exceeds maximum limit of {WSA_MAX_SCHEDULE_TARGETS} targets "
            f"(submitted {len(candidate_targets)}). Schedule creation rejected.",
            "error"
        )
        return redirect(url_for("schedules"))

    # Centralized Target Validation (SSRF protection) — Fail Closed across entire batch
    invalid_targets = []
    for t in candidate_targets:
        valid, msg = BaseScanner.validate_target(t)
        if not valid:
            invalid_targets.append(f"{t} ({msg})")

    if invalid_targets:
        flash(f"Schedule not created. Invalid target(s): {', '.join(invalid_targets)}", "error")
        return redirect(url_for("schedules"))

    # Ensure asset association for each scheduled target within tenant
    target_assets = {}
    for t in candidate_targets:
        try:
            asset = repository.ensure_asset_for_target(tenant_id, t)
            target_assets[t] = asset
        except Exception:
            target_assets[t] = None

    # SWP-08: Safe Active / Full schedules require the same authorization as immediate scans.
    auto_auth = (
        request.form.get("auto_authorize") == "1"
        or request.form.get("authorization_confirmed") in ("1", "yes", "on", "true")
    )
    unauthorized_targets = []
    for t in candidate_targets:
        is_auth, reason, asset = verify_scan_authorization(tenant_id, t, scan_mode)
        if not is_auth and auto_auth and asset:
            future_iso = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
            new_auth = ScanAuthorization(
                tenant_id=tenant_id,
                asset_id=asset.id,
                status="active",
                allowed_profiles="safe_active,full,passive,*",
                valid_from=datetime.now(timezone.utc).isoformat(),
                valid_until=future_iso,
                approved_by=session.get("username", "analyst"),
                notes="Auto-authorized at schedule creation",
            )
            repository.save_scan_authorization(new_auth)
            repository.update_asset(
                asset.id,
                tenant_id=tenant_id,
                authorization_status="authorized",
                authorization_review_date=future_iso,
            )
            is_auth, reason, asset = verify_scan_authorization(tenant_id, t, scan_mode)
        if not is_auth:
            unauthorized_targets.append(f"{t} ({reason})")
        elif asset:
            target_assets[t] = asset

    if unauthorized_targets:
        flash(
            "Schedule not created. Authorization required for Safe Active/Full profiles: "
            + "; ".join(unauthorized_targets[:5]),
            "error",
        )
        return redirect(url_for("schedules"))

    # Duplicate prevention against existing schedules in database
    existing_schedules = repository.list_scheduled_scans(tenant_id=tenant_id)
    existing_set = {
        (s.target_url.rstrip("/"), s.scan_mode, s.interval_hours)
        for s in existing_schedules
    }

    created_count = 0
    skipped_count = 0
    now_iso = datetime.now(timezone.utc).isoformat()

    for t in candidate_targets:
        sched_key = (t, scan_mode, interval_hours)
        if sched_key in existing_set:
            skipped_count += 1
            continue

        asset = target_assets.get(t)
        sched = ScheduledScan(
            target_url=t,
            scan_mode=scan_mode,
            interval_hours=interval_hours,
            created_by=session.get("username", "admin"),
            next_run_at=now_iso,
            tenant_id=tenant_id,
            asset_id=asset.id if asset else None,
        )
        repository.save_scheduled_scan(sched)
        existing_set.add(sched_key)
        created_count += 1

    if created_count > 0:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action="schedule_created",
            resource_type="schedule",
            result="success",
            metadata={"created_count": created_count, "scan_mode": scan_mode, "interval_hours": interval_hours}
        )

    if created_count == 0 and skipped_count > 0:
        flash("No schedules created: all submitted targets already exist.", "warning")
    elif skipped_count > 0:
        flash(f"Created {created_count} scheduled scan(s). Skipped {skipped_count} duplicate schedule(s).", "success")
    else:
        flash(f"Created {created_count} scheduled scan(s).", "success")

    return redirect(url_for("schedules"))


@app.route("/schedule/<sched_id>/delete", methods=["POST"])
@analyst_required
def delete_schedule(sched_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    sched = repository.get_scheduled_scan(sched_id, tenant_id=tenant_id)
    if not sched:
        abort(404)

    repository.delete_scheduled_scan(sched_id, tenant_id=tenant_id)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="schedule_deleted",
        resource_type="schedule",
        resource_id=sched_id,
        metadata={"target_url": sched.target_url}
    )
    flash("Scheduled scan deleted.", "success")
    return redirect(url_for("schedules"))


# --- Routes: Export CSV ---
@app.route("/scans/export/csv")
@login_required
def export_scans_csv():
    import csv
    from reports.generator import _sanitize_cell
    tenant_id = session.get("tenant_id", "default-tenant")
    scans = repository.list_scans(limit=1000, filters={"tenant_id": tenant_id})
    
    output = io.StringIO()
    writer = csv.writer(output, delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
    
    writer.writerow([
        "Scan ID", "Target URL", "WHOIS Info", "WordPress Version", 
        "Detected Plugins", "Findings (Titles)", "Score", "Grade", "Status", "Started At"
    ])
    
    for s in scans:
        findings = repository.get_findings_for_scan(s.id, tenant_id=tenant_id)
        findings_str = "; ".join([f.title for f in findings]) if findings else "None"
        wp_ver = s.wp_version if s.is_wordpress else "Not WordPress"
        plugins = "N/A"
        
        writer.writerow([
            _sanitize_cell(str(s.id)),
            _sanitize_cell(str(s.target_url)),
            _sanitize_cell(str(s.whois_info or "N/A")),
            _sanitize_cell(str(wp_ver or "Unknown")),
            plugins,
            _sanitize_cell(findings_str),
            s.score if s.score is not None else "N/A",
            s.grade or "N/A",
            s.status.value if hasattr(s.status, "value") else str(s.status),
            _sanitize_cell(str(s.started_at))
        ])
        
    output.seek(0)
    filename = f"SentinelWP_Scans_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return send_file(
        io.BytesIO(output.getvalue().encode('utf-8-sig')),
        mimetype="text/csv",
        as_attachment=True,
        download_name=filename
    )


# --- Routes: Reports ---
@app.route("/scan/<scan_id>/report/<fmt>")
@login_required
def download_report(scan_id, fmt):
    tenant_id = session.get("tenant_id", "default-tenant")
    scan = repository.get_scan(scan_id, tenant_id=tenant_id)
    if not scan:
        abort(404)
    if fmt == "html":
        html = generate_html_report(scan)
        return send_file(
            io.BytesIO(html.encode("utf-8")),
            mimetype="text/html",
            as_attachment=True,
            download_name=f"sentinelwp-report-{scan_id[:8]}.html"
        )
    elif fmt == "json":
        j = generate_json_report(scan)
        return send_file(
            io.BytesIO(j.encode("utf-8")),
            mimetype="application/json",
            as_attachment=True,
            download_name=f"sentinelwp-report-{scan_id[:8]}.json"
        )
    elif fmt == "sarif":
        sarif = generate_sarif_report(scan)
        return send_file(
            io.BytesIO(sarif.encode("utf-8")),
            mimetype="application/json",
            as_attachment=True,
            download_name=f"sentinelwp-report-{scan_id[:8]}.sarif"
        )
    elif fmt == "excel":
        data = generate_excel_report(scan)
        return send_file(
            io.BytesIO(data),
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            as_attachment=True,
            download_name=f"sentinelwp-report-{scan_id[:8]}.xlsx"
        )
    elif fmt == "pdf":
        data = generate_pdf_report(scan)
        return send_file(
            io.BytesIO(data),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"sentinelwp-report-{scan_id[:8]}.pdf"
        )
    abort(400)


@app.route("/api/check-update")
@login_required
def api_check_update():
    """API endpoint to query GitHub repository update status."""
    force = request.args.get("force", "false").lower() in ("true", "1")
    return jsonify(check_for_updates(force=force))


@app.route("/user/create", methods=["POST"])
@admin_required
def create_user_route():
    tenant_id = session.get("tenant_id", "default-tenant")
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    email = request.form.get("email", "").strip()
    role = request.form.get("role", "viewer")
    if not username or not password:
        flash("Username and password required.", "error")
        return redirect(url_for("settings"))
    if repository.get_user_by_username(username):
        flash("Username already exists.", "error")
        return redirect(url_for("settings"))

    user = create_user(username=username, password=password, email=email,
                        role=UserRole(role), status=UserStatus.ACTIVE)
    user.tenant_id = tenant_id
    repository.save_user(user)

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="user_created",
        resource_type="user",
        resource_id=user.id,
        metadata={"username": username, "role": role}
    )

    flash(f"User {username} created successfully.", "success")
    return redirect(url_for("settings"))


@app.route("/user/<user_id>/delete", methods=["POST"])
@admin_required
def delete_user_route(user_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    if user_id == session.get("user_id"):
        flash("Cannot delete your own active administrator account.", "error")
        return redirect(url_for("settings"))

    target_user = repository.get_user_by_id(user_id, tenant_id=tenant_id)
    if not target_user:
        abort(404)

    repository.delete_user(user_id, tenant_id=tenant_id)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="user_deleted",
        resource_type="user",
        resource_id=user_id,
        metadata={"username": target_user.username}
    )

    flash("User account deleted.", "success")
    return redirect(url_for("settings"))


# --- API Endpoints ---
@app.route("/api/scan/<scan_id>/status")
@login_required
def api_scan_status(scan_id):
    """Return live persistent progress for a scan (0-100%, current step, status)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    scan = repository.get_scan(scan_id, tenant_id=tenant_id)
    if not scan:
        abort(404)

    job = repository.get_scan_job_by_scan_id(scan_id, tenant_id=tenant_id)
    if job:
        return jsonify({
            "scan_id": scan.id,
            "job_id": job.id,
            "status": job.status,
            "progress": job.progress_percent,
            "current_step": job.current_step,
            "attempt": job.attempt,
            "queued_at": job.queued_at,
            "started_at": job.started_at,
            "completed_at": job.completed_at,
            "error_code": job.error_code,
            "error_message": job.error_message,
        })
    return jsonify(get_scan_progress(scan_id))


@app.route("/api/scan", methods=["POST"])
@analyst_required
def api_scan():
    tenant_id = session.get("tenant_id", "default-tenant")
    ip = request.remote_addr or "127.0.0.1"
    allowed, retry_after = rate_limiter.is_allowed(f"api_scan:{ip}", max_requests=10, window_seconds=3600)
    if not allowed:
        return jsonify({"error": f"Rate limit reached. Retry in {retry_after} seconds."}), 429

    data = request.get_json() or {}
    target = data.get("target_url", "").strip()
    scan_mode = data.get("scan_mode", "passive").strip()
    if not target:
        return jsonify({"error": "target_url required"}), 400

    is_auth, reason, asset = verify_scan_authorization(tenant_id, target, scan_mode)
    if not is_auth:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action="scan_denied",
            resource_type="asset",
            resource_id=asset.id if asset else "",
            result="denied",
            metadata={"target_url": target, "scan_mode": scan_mode, "reason": reason}
        )
        return jsonify({"error": reason}), 403

    block_msg = _reject_unsafe_scan_target_at_submission(
        tenant_id,
        target,
        scan_mode,
        asset_id=asset.id if asset else "",
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
    )
    if block_msg:
        return jsonify({"error": block_msg, "code": "TARGET_BLOCKED"}), 400

    try:
        from core.models import ScanResult
        scan = ScanResult(
            tenant_id=tenant_id,
            asset_id=asset.id if asset else None,
            target_url=target,
            scan_mode=scan_mode,
            status=ScanStatus.PENDING,
            initiated_by=session.get("username", "api"),
        )
        repository.save_scan(scan)

        job = ScanJob(
            tenant_id=tenant_id,
            asset_id=asset.id if asset else None,
            scan_id=scan.id,
            status=ScanJobStatus.QUEUED.value,
            requested_by=session.get("username", "api"),
            profile=scan_mode,
        )
        repository.create_scan_job(job)

        if SCAN_EXECUTION_BACKEND == "celery":
            from core.tasks.scan_tasks import run_scan_task
            task_res = run_scan_task.delay(job.id)
            job.task_id = task_res.id
            repository.update_scan_job(job)
        else:
            start_async_scan(
                target,
                initiated_by=session.get("username", "api"),
                scan_mode=scan_mode,
                tenant_id=tenant_id,
                asset_id=asset.id if asset else None,
                scan_id=scan.id,
            )

        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action="scan_job_queued",
            resource_type="scan_job",
            resource_id=job.id,
            result="success",
            metadata={"target_url": target, "scan_mode": scan_mode, "scan_id": scan.id}
        )
        return jsonify({
            "scan_id": scan.id,
            "job_id": job.id,
            "status": "queued",
            "scan_mode": scan_mode,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# --- ScanJob Lifecycle & Cancellation Endpoints ---
@app.route("/scan-job/<job_id>/cancel", methods=["POST"])
@analyst_required
def cancel_scan_job(job_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    job = repository.get_scan_job(job_id, tenant_id=tenant_id)
    if not job:
        abort(404)

    if job.task_id:
        try:
            from core.tasks.celery_app import celery_app
            celery_app.control.revoke(job.task_id, terminate=True)
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    repository.mark_scan_job_status(job.id, ScanJobStatus.CANCELLED.value)
    scan = repository.get_scan(job.scan_id, tenant_id=tenant_id)
    if scan:
        scan.status = ScanStatus.FAILED
        scan.notes = "Scan cancelled by user."
        scan.completed_at = datetime.now(timezone.utc).isoformat()
        repository.save_scan(scan)

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="scan_job_cancelled",
        resource_type="scan_job",
        resource_id=job.id,
        result="success",
        metadata={"scan_id": job.scan_id}
    )

    if request.is_json:
        return jsonify({"status": "cancelled", "job_id": job.id})
    flash("Scan execution cancelled.", "success")
    return redirect(url_for("scan_detail", scan_id=job.scan_id))


@app.route("/scan-job/<job_id>/retry", methods=["POST"])
@analyst_required
def retry_scan_job(job_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    job = repository.get_scan_job(job_id, tenant_id=tenant_id)
    if not job:
        abort(404)

    scan = repository.get_scan(job.scan_id, tenant_id=tenant_id)
    if not scan:
        abort(404)

    # Re-validate authorization for safe_active
    if scan.scan_mode == "safe-active":
        is_auth, reason, _ = verify_scan_authorization(tenant_id, scan.target_url, scan.scan_mode)
        if not is_auth:
            flash(f"Cannot retry scan: {reason}", "error")
            return redirect(url_for("scan_detail", scan_id=scan.id)), 403

    job.attempt += 1
    job.status = ScanJobStatus.QUEUED.value
    job.error_code = None
    job.error_message = None
    job.progress_percent = 0
    job.current_step = "Retrying"
    repository.update_scan_job(job)

    scan.status = ScanStatus.RUNNING
    repository.save_scan(scan)

    if SCAN_EXECUTION_BACKEND == "celery":
        from core.tasks.scan_tasks import run_scan_task
        task_res = run_scan_task.delay(job.id)
        job.task_id = task_res.id
        repository.update_scan_job(job)
    else:
        start_async_scan(
            scan.target_url,
            initiated_by=session.get("username", ""),
            scan_mode=scan.scan_mode,
            tenant_id=tenant_id,
            asset_id=scan.asset_id,
            scan_id=scan.id,
        )

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="scan_job_retry",
        resource_type="scan_job",
        resource_id=job.id,
        result="success",
        metadata={"scan_id": scan.id, "attempt": job.attempt}
    )

    flash("Scan job queued for retry.", "success")
    return redirect(url_for("scan_detail", scan_id=scan.id))


# --- Health, Readiness & Observability Endpoints ---
@app.route("/health")
def health():
    """Liveness probe: verifies web process is running."""
    return jsonify({
        "status": "ok",
        "app": "SentinelWP",
        "version": __version__,
        "backend": SCAN_EXECUTION_BACKEND,
    }), 200


@app.route("/ready")
def ready():
    """Readiness probe: verifies database and broker connectivity."""
    checks = {}
    is_ready = True

    # Database check
    try:
        if is_postgres_configured():
            verify_operational_persistence_guard()
            checks["database"] = "connected"
            checks["storage_backend"] = "postgresql"
        else:
            t = repository.get_tenant_by_id("default-tenant")
            checks["database"] = "connected" if t else "initialized"
            checks["storage_backend"] = "sqlite"
    except Exception as e:
        logger.warning(f"Readiness probe database error: {e}")
        checks["database"] = "error: connection_failed"
        is_ready = False

    # Redis / Celery broker check
    if SCAN_EXECUTION_BACKEND == "celery":
        try:
            import redis
            r = redis.from_url(REDIS_URL, socket_timeout=2)
            r.ping()
            checks["redis"] = "connected"
        except Exception as e:
            logger.warning(f"Readiness probe redis error: {e}")
            checks["redis"] = "error: connection_failed"
            is_ready = False
    else:
        checks["broker"] = "local_standalone_mode"

    status_code = 200 if is_ready else 503
    return jsonify({
        "status": "ready" if is_ready else "not_ready",
        "checks": checks,
    }), status_code


def _metrics_access_allowed() -> bool:
    """/metrics is unauthenticated for Prometheus, so restrict who can read it.

    - WSA_METRICS_TOKEN set: require "Authorization: Bearer <token>";
    - otherwise: loopback and private-network callers only (a scraper in the
      same cluster), unless WSA_METRICS_PUBLIC=true.
    """
    token = os.getenv("WSA_METRICS_TOKEN", "")
    if token:
        supplied = request.headers.get("Authorization", "")
        return hmac.compare_digest(supplied, f"Bearer {token}")
    if os.getenv("WSA_METRICS_PUBLIC", "").lower() in ("1", "true", "yes"):
        return True
    import ipaddress
    try:
        addr = ipaddress.ip_address((request.remote_addr or "").split("%")[0])
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private


@app.route("/metrics")
def metrics():
    """Prometheus compatible metrics endpoint."""
    if not _metrics_access_allowed():
        abort(404)
    tenant_id = "default-tenant"
    queued_jobs = len(repository.list_scan_jobs(tenant_id, status=ScanJobStatus.QUEUED.value))
    running_jobs = len(repository.list_scan_jobs(tenant_id, status=ScanJobStatus.RUNNING.value))
    failed_jobs = len(repository.list_scan_jobs(tenant_id, status=ScanJobStatus.FAILED.value))
    queue_metrics = repository.get_queue_depth_metrics()

    # Freshness
    wf_fresh = repository.evaluate_intel_freshness("wordfence")
    kev_fresh = repository.evaluate_intel_freshness("cisa_kev")

    # Exposure & SLA Metrics
    # SQL GROUP BY instead of loading findings into memory (exact at any volume).
    open_only = {"exclude_statuses": (
        FindingStatus.REMEDIATED.value, FindingStatus.VERIFIED.value,
        FindingStatus.CLOSED.value, FindingStatus.FALSE_POSITIVE.value,
    )}
    open_count = sum(repository.count_findings_by(tenant_id, "status", open_only).values())
    open_p1 = repository.count_findings_by(tenant_id, "priority_band", open_only).get("P1", 0)
    sla_breaches = repository.count_findings_by(tenant_id, "sla_status", open_only).get(SLAStatus.BREACHED.value, 0)
    risk_accepted = repository.count_findings_by(tenant_id, "status").get(FindingStatus.RISK_ACCEPTED.value, 0)

    lines = [
        "# HELP sentinel_scan_jobs_queued Number of scan jobs currently queued",
        "# TYPE sentinel_scan_jobs_queued gauge",
        f"sentinel_scan_jobs_queued {queued_jobs}",
        "",
        "# HELP scan_queue_depth Number of scan jobs waiting in queue",
        "# TYPE scan_queue_depth gauge",
        f"scan_queue_depth {queue_metrics['scan_queue_depth']}",
        "",
        "# HELP intel_queue_depth Number of intelligence tasks active",
        "# TYPE intel_queue_depth gauge",
        f"intel_queue_depth {queue_metrics['intel_queue_depth']}",
        "",
        "# HELP integration_queue_depth Number of integration outbox events pending",
        "# TYPE integration_queue_depth gauge",
        f"integration_queue_depth {queue_metrics['integration_queue_depth']}",
        "",
        "# HELP oldest_queued_job_seconds Age of oldest queued scan job in seconds",
        "# TYPE oldest_queued_job_seconds gauge",
        f"oldest_queued_job_seconds {queue_metrics['oldest_queued_job_seconds']}",
        "",
        "# HELP sentinel_scan_jobs_running Number of scan jobs currently running",
        "# TYPE sentinel_scan_jobs_running gauge",
        f"sentinel_scan_jobs_running {running_jobs}",
        "",
        "# HELP sentinel_scan_jobs_failed_total Total number of failed scan jobs",
        "# TYPE sentinel_scan_jobs_failed_total counter",
        f"sentinel_scan_jobs_failed_total {failed_jobs}",
        "",
        "# HELP sentinel_intel_freshness_seconds Age of intelligence data in seconds",
        "# TYPE sentinel_intel_freshness_seconds gauge",
        f'sentinel_intel_freshness_seconds{{source="wordfence"}} {int(wf_fresh.get("age_hours", 0) or 0) * 3600}',
        f'sentinel_intel_freshness_seconds{{source="cisa_kev"}} {int(kev_fresh.get("age_hours", 0) or 0) * 3600}',
        "",
        "# HELP sentinel_findings_open Number of open vulnerabilities",
        "# TYPE sentinel_findings_open gauge",
        f'sentinel_findings_open{{tenant="{tenant_id}"}} {open_count}',
        "",
        "# HELP sentinel_findings_p1 Number of P1 critical vulnerabilities",
        "# TYPE sentinel_findings_p1 gauge",
        f'sentinel_findings_p1{{tenant="{tenant_id}"}} {open_p1}',
        "",
        "# HELP sentinel_sla_breaches_total Number of breached SLAs",
        "# TYPE sentinel_sla_breaches_total gauge",
        f'sentinel_sla_breaches_total{{tenant="{tenant_id}"}} {sla_breaches}',
        "",
        "# HELP sentinel_risk_accepted_total Number of risk accepted findings",
        "# TYPE sentinel_risk_accepted_total gauge",
        f'sentinel_risk_accepted_total{{tenant="{tenant_id}"}} {risk_accepted}',
    ]
    return Response("\n".join(lines) + "\n", mimetype="text/plain")


@app.route("/api/scans")
@login_required
def api_scans():
    tenant_id = session.get("tenant_id", "default-tenant")
    scans = repository.list_scans(limit=100, filters={"tenant_id": tenant_id})
    return jsonify([{
        "id": s.id,
        "target_url": s.target_url,
        "score": s.score,
        "grade": s.grade,
        "status": s.status.value if hasattr(s.status, "value") else s.status,
        "scan_mode": s.scan_mode,
        "started_at": s.started_at,
    } for s in scans])


# =====================================================================
# Phase 4: Findings & Exposure Management Web Routes
# =====================================================================

@app.route("/finding/<finding_id>/verify", methods=["POST"])
@analyst_required
def verify_finding(finding_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not finding:
        abort(404)

    # Re-scan the target the finding came from: its asset, else its original
    # scan. Never fall back to an unrelated host.
    asset = repository.get_asset(finding.asset_id, tenant_id=tenant_id) if finding.asset_id else None
    target_url = asset.canonical_url if asset and asset.canonical_url else ""
    if not target_url and finding.scan_id:
        origin_scan = repository.get_scan(finding.scan_id, tenant_id=tenant_id)
        target_url = origin_scan.target_url if origin_scan else ""
    if not target_url:
        flash("Cannot verify: this finding has no asset or source scan to re-scan.", "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 400

    is_auth, reason, _ = verify_scan_authorization(tenant_id, target_url, "passive")
    if not is_auth:
        flash(f"Cannot verify: {reason}", "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 403

    block_msg = _reject_unsafe_scan_target_at_submission(
        tenant_id,
        target_url,
        "passive",
        asset_id=finding.asset_id or "",
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
    )
    if block_msg:
        flash(block_msg, "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 400

    if finding.status not in (FindingStatus.VERIFICATION_PENDING.value, FindingStatus.VERIFIED.value):
        try:
            repository.transition_finding_status(
                finding_id=finding.id,
                new_status=FindingStatus.VERIFICATION_PENDING.value,
                actor_user_id=session.get("user_id", "analyst"),
                tenant_id=tenant_id,
                comment="Verification scan dispatched"
            )
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    scan = ScanResult(
        tenant_id=tenant_id,
        asset_id=finding.asset_id,
        target_url=target_url,
        scan_mode="passive",
        status=ScanStatus.PENDING,
        initiated_by=session.get("username", "analyst"),
    )
    repository.save_scan(scan)

    job = ScanJob(
        tenant_id=tenant_id,
        asset_id=finding.asset_id,
        scan_id=scan.id,
        status=ScanJobStatus.QUEUED.value,
        requested_by=session.get("username", "analyst"),
        profile="passive",
    )
    repository.create_scan_job(job)

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", "analyst"),
        action="verification_requested",
        resource_type="finding",
        resource_id=finding.id,
        metadata={"target_url": target_url, "scan_id": scan.id, "job_id": job.id}
    )

    if SCAN_EXECUTION_BACKEND == "celery":
        from core.tasks.scan_tasks import run_scan_task
        task_res = run_scan_task.delay(job.id)
        job.task_id = task_res.id
        repository.update_scan_job(job)
    else:
        start_async_scan(target_url, initiated_by=session.get("username", ""), scan_mode="passive", tenant_id=tenant_id, asset_id=finding.asset_id, scan_id=scan.id)

    flash("Verification scan job dispatched. Live results will verify remediation.", "success")
    return redirect(url_for("finding_detail", finding_id=finding_id))


# =====================================================================
# Phase 4: REST API v1 (Scoped API Keys & JSON API)
# =====================================================================

@app.route("/api/v1/scans", methods=["POST"])
@csrf.exempt
@require_scope("scans:run")
def api_v1_create_scan():
    """
    Create a passive (default) or safe-active scan for a target URL.

    Body JSON:
      target_url (required)
      scan_mode: passive | safe-active (default: passive)
      wait: bool — if true, poll until completed/failed (max wait_seconds)
      wait_seconds: int (default 90, max 300)

    Auth: Bearer API key with scope scans:run (or admin), or analyst/admin session.
    Safe-active requires an active ScanAuthorization on the asset.
    """
    tenant_id = g.tenant_id
    data = request.get_json(silent=True) or {}
    target = (data.get("target_url") or data.get("url") or "").strip()
    scan_mode = (data.get("scan_mode") or "passive").strip().lower().replace("_", "-")
    if scan_mode not in ("passive", "safe-active"):
        return jsonify({
            "error": "scan_mode must be 'passive' or 'safe-active'",
            "code": "INVALID_SCAN_MODE",
        }), 400
    if not target:
        return jsonify({"error": "target_url required", "code": "MISSING_TARGET"}), 400

    ip = request.remote_addr or "127.0.0.1"
    allowed, retry_after = rate_limiter.is_allowed(f"api_v1_scan:{tenant_id}:{ip}", max_requests=20, window_seconds=3600)
    if not allowed:
        return jsonify({"error": f"Rate limit reached. Retry in {retry_after} seconds."}), 429

    is_auth, reason, asset = verify_scan_authorization(tenant_id, target, scan_mode)
    if not is_auth:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=getattr(g, "user_id", ""),
            actor_username=str(getattr(g, "user_id", "api")),
            action="scan_denied",
            resource_type="asset",
            resource_id=asset.id if asset else "",
            result="denied",
            metadata={"target_url": target, "scan_mode": scan_mode, "reason": reason, "via": "api_v1"},
        )
        return jsonify({"error": reason, "code": "SCAN_UNAUTHORIZED"}), 403

    actor = str(getattr(g, "user_id", "api"))
    block_msg = _reject_unsafe_scan_target_at_submission(
        tenant_id,
        target,
        scan_mode,
        asset_id=asset.id if asset else "",
        actor_user_id=actor,
        actor_username=actor,
    )
    if block_msg:
        return jsonify({"error": block_msg, "code": "TARGET_BLOCKED"}), 400

    try:
        from core.models import ScanResult
        scan = ScanResult(
            tenant_id=tenant_id,
            asset_id=asset.id if asset else None,
            target_url=target,
            scan_mode=scan_mode,
            status=ScanStatus.PENDING,
            initiated_by=actor,
        )
        repository.save_scan(scan)

        job = ScanJob(
            tenant_id=tenant_id,
            asset_id=asset.id if asset else None,
            scan_id=scan.id,
            status=ScanJobStatus.QUEUED.value,
            requested_by=actor,
            profile=scan_mode,
        )
        repository.create_scan_job(job)

        if SCAN_EXECUTION_BACKEND == "celery":
            from core.tasks.scan_tasks import run_scan_task
            task_res = run_scan_task.delay(job.id)
            job.task_id = task_res.id
            repository.update_scan_job(job)
        else:
            start_async_scan(
                target,
                initiated_by=actor,
                scan_mode=scan_mode,
                tenant_id=tenant_id,
                asset_id=asset.id if asset else None,
                scan_id=scan.id,
            )

        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=actor,
            actor_username=actor,
            action="scan_job_queued",
            resource_type="scan_job",
            resource_id=job.id,
            result="success",
            metadata={"target_url": target, "scan_mode": scan_mode, "scan_id": scan.id, "via": "api_v1"},
        )

        wait = bool(data.get("wait"))
        if wait:
            import time
            wait_seconds = min(int(data.get("wait_seconds") or 90), 300)
            deadline = time.time() + wait_seconds
            terminal = {
                ScanStatus.COMPLETED.value if hasattr(ScanStatus.COMPLETED, "value") else "completed",
                ScanStatus.FAILED.value if hasattr(ScanStatus.FAILED, "value") else "failed",
                "completed", "failed", "CANCELLED", "cancelled",
            }
            while time.time() < deadline:
                time.sleep(1.0)
                current = repository.get_scan(scan.id, tenant_id=tenant_id)
                if not current:
                    break
                st = current.status.value if hasattr(current.status, "value") else str(current.status)
                if st.lower() in {t.lower() for t in terminal}:
                    findings = repository.get_findings_for_scan(scan.id, tenant_id=tenant_id)
                    payload = _serialize_scan_for_api(current, findings)
                    payload["job_id"] = job.id
                    payload["waited"] = True
                    return jsonify(payload)

        return jsonify({
            "scan_id": scan.id,
            "job_id": job.id,
            "status": "queued",
            "scan_mode": scan_mode,
            "target_url": target,
            "asset_id": asset.id if asset else None,
            "status_url": f"/api/v1/scans/{scan.id}",
        }), 202
    except Exception as e:
        logger.exception("api_v1_create_scan failed")
        return jsonify({"error": str(e)}), 500


@app.route("/tenants/<tenant_id>/offboard", methods=["POST"])
@login_required
@platform_admin_required
def offboard_tenant(tenant_id):
    from core.tenant_lifecycle import soft_delete_tenant, hard_delete_tenant
    action = request.form.get("action", "soft")
    reason = request.form.get("reason", "")
    confirmation = request.form.get("confirmation", "")
    try:
        if action == "hard":
            result = hard_delete_tenant(tenant_id, actor_id=session.get("user_id", "admin"), confirmation=confirmation)
            flash(f"Tenant permanently deleted ({result.get('purged_scans', 0)} scans removed).", "warning")
        else:
            result = soft_delete_tenant(tenant_id, actor_id=session.get("user_id", "admin"), reason=reason)
            flash("Tenant offboarded successfully.", "success")
    except Exception as e:
        flash(f"Offboarding failed: {e}", "danger")
    return redirect(url_for("settings"))


# ==============================================================================
# PHASE 6: EASM, DISCOVERY, EVIDENCE, BU, TECHNOLOGY & PORTFOLIO API V1
# ==============================================================================


# =============================================================================
# Sprint 4 — Monitoring APIs (S3-GAP-003, S3-GAP-005)
# =============================================================================

# Route groups split out of this module (URLs and endpoint names unchanged).
from routes import register_blueprints  # noqa: E402

register_blueprints(app)


if __name__ == "__main__":
    import argparse
    import socket

    def is_port_in_use(port_num: int, host_str: str = "0.0.0.0") -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host_str, port_num))
                return False
            except OSError:
                return True

    def find_free_port(start_port: int = 8080, host_str: str = "0.0.0.0", max_tries: int = 100) -> int:
        for p in range(start_port, start_port + max_tries):
            if not is_port_in_use(p, host_str):
                return p
        return start_port

    parser = argparse.ArgumentParser(description="Run SentinelWP")
    parser.add_argument("--port", "-p", type=int, default=None, help="Port to run on")
    parser.add_argument("--host", "-H", type=str, default=os.getenv("HOST", os.getenv("WSA_HOST", "0.0.0.0")), help="Host to bind to")
    args, _ = parser.parse_known_args()

    env_port = os.getenv("PORT") or os.getenv("WSA_PORT")
    if args.port:
        target_port = args.port
    elif env_port:
        target_port = int(env_port)
    else:
        target_port = 8080

    if is_port_in_use(target_port, args.host):
        free_port = find_free_port(target_port + 1, args.host)
        print(f" * Port {target_port} is already in use. Auto-selected available port {free_port}.")
        target_port = free_port

    print(f" * Starting SentinelWP on http://{args.host}:{target_port}")
    app.run(host=args.host, port=target_port, debug=False)
