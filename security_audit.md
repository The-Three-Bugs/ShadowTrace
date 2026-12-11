# ShadowTrace — Comprehensive Security Audit & Remediation Report

**Document:** `security_audit.md`  
**Audit & Remediation Date:** 2026-12-12  
**Application:** ShadowTrace Security Operations Console (`Flask` / `Werkzeug` / `SQLite` / Vanilla JS)  
**Audit Type:** Full White-Box Source Code Security Audit, Bug Bounty Triage, Remediation & Regression Verification  

---

# Part 1 — Executive Summary

## 1.1 Overall Security Posture (Before vs. After)

| Security Domain | Before Audit | After Remediation |
| :--- | :--- | :--- |
| **API Authentication & RBAC** | **Critical** — 26+ SOC API endpoints publicly accessible without login or role checks | **Hardened** — Default-deny `@app.before_request` guard + canonical `ADMIN_ROLES` / `ANALYST_ROLES` RBAC + case ownership checks |
| **Default Credentials** | **Critical** — `init_db()` forcibly reset `admin`/`analyst`/`viewer` passwords on every restart | **Hardened** — Bootstrap admin seeded only on an empty `users` table; existing credentials are never overwritten |
| **Cross-Site Scripting (XSS) & CSP** | **Critical** — Unescaped `innerHTML` across tables/notes/toasts + inline `onclick` JS breakout + `'unsafe-inline'` CSP | **Hardened** — All DOM sinks escaped, zero inline `<script>` or `on*=` attributes, strict CSP without `'unsafe-inline'` in `script-src` |
| **MFA, OTP & Password Reset** | **Critical** — Unthrottled 6-digit verification, TOTP expiry mid-reset, no resend cooldown, no re-auth to disable MFA | **Hardened** — SQLite-backed 5-attempt lockouts, OTP invalidation, TOTP replay protection, 60s cooldown + 5/hr cap, 15-min single-use reset tokens, password re-auth to disable/rotate MFA |
| **Session & CSRF Protection** | **High** — `SESSION_COOKIE_SECURE=False` override, no DB session revocation, no CSRF tokens, wildcard CORS (`*`) | **Hardened** — Config-driven cookie flags, 8h lifetime, `session_version` DB revocation, `X-CSRF-Token` + `Origin` validation, same-origin only (wildcard CORS removed) |
| **File & Path Security** | **High** — Shadowed duplicate routes with raw `file.filename` traversal, 1 GB upload limit, unchunked RAM hashing | **Hardened** — Duplicate routes deleted, 16 MB upload cap, chunked SHA-256 hashing, `os.path.commonpath` containment on all file operations |
| **`.env` & Secrets Protection** | **Medium** — No `.env` HTTP guard, no pre-commit secret check, hardcoded fallback email | **Hardened** — `.gitignore` + Git `pre-commit` hook + Flask HTTP 403 dotfile/source guard + symlink-safe allowlisted loader + restricted Windows NTFS ACLs |

## 1.2 Findings Summary Matrix (All 18 Findings)

| ID | Title | Severity | CVSS 3.1 | CWE | Status | Patched Files |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **ST-BB-001** | Missing Authentication & Broken Access Control on 26+ SOC APIs | **Critical** | `9.8` | CWE-306 / CWE-862 | **Fixed & Verified** | `app.py`, `static/js/app.js` |
| **ST-BB-002** | Hardcoded Default Credentials Overwritten on Every Startup | **Critical** | `9.4` | CWE-798 / CWE-259 | **Fixed & Verified** | `database.py`, `config.py` |
| **ST-BB-003** | Pervasive Stored XSS & Inline `onclick` JS Context Breakout | **Critical** | `9.0` | CWE-79 | **Fixed & Verified** | `static/js/app.js`, `static/js/reports_audit.js`, `templates/index.html` |
| **ST-BB-004** | Unthrottled 6-Digit MFA & Password-Reset Verification + OTP Flooding | **Critical** | `9.1` | CWE-307 | **Fixed & Verified** | `app.py`, `database.py` |
| **ST-BB-005** | Broken Session Lifecycle (Cookie Downgrade, No Revocation, Stale Roles) | **High** | `8.2` | CWE-384 / CWE-613 / CWE-614 | **Fixed & Verified** | `app.py`, `config.py`, `database.py` |
| **ST-BB-006** | Missing CSRF Protection Across State-Changing Endpoints | **High** | `8.0` | CWE-352 | **Fixed & Verified** | `app.py`, `static/js/app.js`, `templates/index.html` |
| **ST-BB-007** | Shadowed Duplicate Routes with Unauthenticated Path Traversal | **High** | `7.8` | CWE-22 / CWE-670 | **Fixed & Verified** | `app.py` |
| **ST-BB-008** | Missing Re-Auth on MFA Disable/Setup & Password Policy Bypass | **High** | `7.5` | CWE-287 / CWE-521 | **Fixed & Verified** | `app.py`, `database.py`, `static/js/app.js` |
| **ST-BB-009** | Resource Exhaustion / DoS (1 GB Upload, Unchunked RAM Hash, Unbounded Pagination) | **High** | `7.5` | CWE-400 / CWE-770 | **Fixed & Verified** | `config.py`, `app.py` |
| **ST-BB-010** | RBAC Role Naming Mismatch (`Admin` vs `Administrator`) & IDOR | **High** | `7.1` | CWE-863 / CWE-639 | **Fixed & Verified** | `app.py` |
| **ST-BB-011** | Account & Password-History Enumeration on Login & Reset Lookup | **Medium** | `5.9` | CWE-204 / CWE-200 | **Fixed & Verified** | `app.py` |
| **ST-BB-012** | Wildcard CORS (`*`), Permissive `'unsafe-inline'` CSP & Duplicate Hook | **Medium** | `6.1` | CWE-942 / CWE-693 | **Fixed & Verified** | `app.py`, `templates/index.html`, `templates/error.html` |
| **ST-BB-013** | HTML Injection in Outgoing Security OTP Emails | **Medium** | `5.4` | CWE-79 / CWE-74 | **Fixed & Verified** | `app.py` |
| **ST-BB-014** | Internal Path & Exception Details Leaked via Raw `str(e)` | **Medium** | `5.3` | CWE-209 | **Fixed & Verified** | `app.py` |
| **ST-BB-015** | Unpinned Mutable CDN Dependency (`lucide@latest`) Without Cross-Origin Pinning | **Medium** | `5.3` | CWE-829 | **Fixed & Verified** | `templates/index.html`, `templates/error.html` |
| **ST-BB-016** | Incomplete CSV Formula Injection Sanitization (Whitespace/Newline Prefix) | **Low** | `4.3` | CWE-1236 | **Fixed & Verified** | `app.py` |
| **ST-BB-017** | Permanent Re-Lock Bug in Login Throttle & OTP Modulo Bias | **Low** | `4.0` | CWE-307 / CWE-330 | **Fixed & Verified** | `app.py` |
| **ST-BB-018** | Local Dev Server Binding, Path Prefix Check Quirk & Outdated Werkzeug `3.0.3` | **Low** | `4.3` | CWE-489 / CWE-1104 | **Code Fixed** *(upgrade `venv` packages)* | `app.py`, `config.py` |

## 1.3 Verification Highlights
- **Automated Security Regression Suite:** **10 / 10** security tests passed against an isolated SQLite database verifying auth default-deny, Viewer RBAC blocking, non-destructive `init_db()`, OTP cooldown & 5-attempt lockout, instant `session_version` revocation on role demotion, CSRF enforcement, zero duplicate URL rules, MFA re-auth & TOTP staging, strict CSP / no wildcard CORS / pagination / CSV / username regex validation, and uniform login error messages.
- **Static & Frontend Checks:** `node --check` passed on `static/js/app.js`, `static/js/reports_audit.js`, and `static/js/error_page.js`. Verified **zero** remaining inline `<script>` tags and **zero** inline `on*=` HTML event attributes in `templates/index.html` and `templates/error.html`.
- **Secret Hygiene:** Confirmed `.env` is excluded via `.gitignore` (`git check-ignore`), absent from Git history, protected by a local `.git/hooks/pre-commit` hook, blocked over HTTP with `403`, and restricted via Windows NTFS ACLs.

---

# Part 2 — Detailed Technical Audit & Remediation Log

---

## 2.1 Critical Severity Findings

### [ST-BB-001] Missing Authentication & Broken Access Control on 26+ Core SOC Endpoints
- **Severity:** Critical | **CVSS 3.1:** `9.8` (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **CWE:** CWE-306, CWE-862 | **Status:** Fixed & Verified
- **Affected Area:** `app.py` — 26+ API routes including `/api/admin/backup`, `/api/security/audit-logs`, `/api/upload`, `/api/simulate`, `/api/load-sample`, `/api/findings/<id>/status`, `/api/findings/<id>/notes`, `/api/stats`, `/api/logs`, `/api/detections`, `/api/runs`, `/api/activity`, `/api/investigations/<id>/analyze`, `/api/evidence/<id>/process`, `/api/investigations/<id>/reports`, `/api/investigations/<id>/exports/*`, and `/api/investigations/<id>/verify-integrity`.

**Root Cause:**  
Authentication relied on a client-side login overlay and per-route `@login_required` decorators that had only been applied to `/api/auth/*`, `/api/users/*`, and four `/api/investigations` routes. Every other API endpoint accepted unauthenticated requests directly and allowed `Viewer` users to execute Analyst/Admin operations.

**Security Impact:**  
Unauthenticated network callers could exfiltrate all SOC logs, threat findings, audit trails, security audit logs, and PDF/CSV reports; tamper with threat statuses and notes; upload arbitrary CSVs; and trigger repeated full SQLite database backups.

**Remediation Applied:**  
- Implemented a **default-deny authentication check** inside `@app.before_request` (`security_request_guard()` in `app.py`) requiring a verified live session on every `/api/*` path not listed in `_PUBLIC_API_PATHS`.
- Enforced `@role_required(ADMIN_ROLES)` on `/api/admin/backup`, `/api/security/audit-logs`, and `/api/users/*`.
- Enforced `@role_required(ANALYST_ROLES)` on `/api/upload`, `/api/simulate`, `/api/load-sample`, `/api/investigations/<id>/analyze`, `/api/evidence/<id>/process`, `/api/findings/<id>/status`, `/api/findings/<id>/notes`, `POST /api/investigations`, `PUT/PATCH /api/investigations/<id>`, and `POST /api/investigations/<id>/evidence`.
- Updated `static/js/app.js` so authenticated workspace data (`loadStats`, `loadLogs`, `loadUploadHistory`, `loadThreats`, `loadInvestigations`, `populateReportRuns`) loads cleanly immediately after login/MFA completion (`reloadAuthenticatedWorkspace()`).

**Verification:** Automated tests verified HTTP `401` across all 14 representative unauthenticated calls and HTTP `403` when a `Viewer` attempts backups, audit log reads, simulations, investigation creation, or finding mutations.

---

### [ST-BB-002] Hardcoded Default Credentials Overwritten on Every Server Startup
- **Severity:** Critical | **CVSS 3.1:** `9.4` (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **CWE:** CWE-798, CWE-259 | **Status:** Fixed & Verified
- **Affected Area:** `database.py` (`init_db()`), invoked automatically on startup in `app.py`.

**Root Cause:**  
`init_db()` contained hardcoded credentials for `admin`, `analyst`, and `viewer` and ran `UPDATE users SET password_hash = ?, role = ? WHERE username = ?` whenever those accounts existed—silently reverting any password rotation or role change on every restart.

**Security Impact:**  
Anyone with knowledge of the default credentials in source control regained persistent Administrator access after every server restart.

**Remediation Applied:**  
- Rewrote the seeding block in `database.py` so it only creates a single initial `admin` user when `SELECT COUNT(*) FROM users` equals `0`.
- Reads the bootstrap password from `ADMIN_INITIAL_PASSWORD` in `.env` (added to `config.py`'s allowlist) or generates a random one-time 16-byte URL-safe password via `secrets.token_urlsafe(16)` printed once to server startup logs.
- Existing users, password hashes, and roles are never modified by `init_db()`.

**Verification:** Regression test rotated `admin`'s password, re-executed `database.init_db()`, and confirmed the rotated password hash remained intact.

---

### [ST-BB-003] Pervasive Stored Cross-Site Scripting (XSS) & Inline `onclick` JS Context Breakout
- **Severity:** Critical | **CVSS 3.1:** `9.0` (`AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H`) | **CWE:** CWE-79 | **Status:** Fixed & Verified
- **Affected Area:** `static/js/app.js`, `templates/index.html`.

**Root Cause:**  
1. Server-supplied CSV fields (`source_ip`, `username`, `event_type`, `status`, `timestamp`, `detection_reason`), uploaded filenames, audit log descriptions, finding notes (`note_text`), and toast titles/messages were inserted directly into `.innerHTML` without HTML encoding.
2. In the RBAC User Management table (`loadRbacUsers()`), `escapeHtml(u.username)` was interpolated inside single-quoted JS string arguments of an inline `onclick="..."` attribute. HTML parsers decode `&#039;` back to a literal single quote before JavaScript evaluation, enabling JavaScript string breakout.
3. CSP allowed `'unsafe-inline'` in `script-src`, allowing injected scripts to execute unimpeded.

**Security Impact:**  
Arbitrary JavaScript execution in the browser of any Admin or Analyst inspecting logs, threats, notes, reports, or users—leading to full account/console takeover.

**Remediation Applied:**  
- Escaped every dynamic field with `escapeHtml()` across `toast()`, `loadStats()` (`recentBody`), `loadLogs()` (`logsBody`), `loadThreats()` (`threatsBody`), `openFindingModal()` (`modalEventsBody`), `renderNotes()`, `loadInvestigationDetails()`, and all report/audit renderers in `static/js/reports_audit.js`.
- Eliminated inline `onclick="..."` and `onchange="..."` handlers in `loadThreats()` and `loadRbacUsers()`, replacing them with `data-*` attributes and programmatic `addEventListener()` bindings backed by a `Map` keyed by integer ID.
- Removed `'unsafe-inline'` from `script-src` in `Content-Security-Policy` (see `ST-BB-012`).

**Verification:** Confirmed via static grep across templates and JS syntax validation + CSP header assertion.

---

### [ST-BB-004] Unthrottled 6-Digit MFA & Password-Reset Verification + OTP Flooding
- **Severity:** Critical | **CVSS 3.1:** `9.1` (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`) | **CWE:** CWE-307 | **Status:** Fixed & Verified
- **Affected Area:** `app.py` (`/api/auth/login/mfa`, `/api/auth/login/send-otp`, `/api/auth/forgot-password/verify-code`, `/api/auth/forgot-password/request`), `database.py`.

**Root Cause:**  
Verification endpoints accepted unlimited rapid guesses against 6-digit codes (`10^6` space, valid for 10 minutes for Email OTP or 90 seconds across `±1` step for TOTP) without lockouts, per-OTP attempt caps, or TOTP replay prevention. OTP send endpoints lacked cooldowns or hourly caps.

**Security Impact:**  
Brute-force password reset and MFA bypass, plus SMTP quota exhaustion / email bombing against arbitrary users.

**Remediation Applied:**  
- Added persistent SQLite table `auth_rate_limits` and `otp_codes.attempts` + `users.last_totp_step` columns in `database.py`.
- Enforced a **5-attempt limit** on `/api/auth/login/mfa`, `/api/auth/mfa/verify`, and `/api/auth/forgot-password/verify-code` (triggering a 15-minute lockout and immediately marking the active Email OTP `used = 1`).
- Added constant-time OTP comparison (`hmac.compare_digest`) and `verify_totp_step()` replay protection (rejecting any TOTP time-step `<= last_totp_step`).
- Enforced a **60-second resend cooldown** and **5 emails/hour cap** on both `/api/auth/login/send-otp` and `/api/auth/forgot-password/request`.
- Retained the verified single-use 15-minute `password_reset_tokens` design (marking previous unused reset tokens invalid on new verification) so legitimate users never hit TOTP expiry while typing a new password.

**Verification:** Regression test verified 60s resend cooldown (`429`) and 5-attempt lockout (`429`) on `/api/auth/forgot-password/verify-code`.

---

## 2.2 High Severity Findings

### [ST-BB-005] Broken Session Lifecycle: Cookie Downgrade, No Revocation & Stale RBAC Roles
- **Severity:** High | **CVSS 3.1:** `8.2` (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`) | **CWE:** CWE-384, CWE-613, CWE-614 | **Status:** Fixed & Verified
- **Affected Area:** `app.py`, `config.py`, `database.py`.

**Root Cause:**  
- `app.py` had a hardcoded `app.config.update(SESSION_COOKIE_SECURE=False, SESSION_COOKIE_SAMESITE='Lax')` that overwrote `ProductionConfig`'s `Secure=True` and `SameSite='Strict'` flags.
- `session.regenerate = ...` was a Flask no-op (no `session.clear()` before login).
- `login_required` and `role_required` trusted cookie claims without verifying the database; deleted or demoted users kept Admin privileges indefinitely, and no `PERMANENT_SESSION_LIFETIME` was configured.

**Remediation Applied:**  
- Removed the hardcoded cookie override from `app.py` and configured `PERMANENT_SESSION_LIFETIME = timedelta(hours=8)` in `config.py`.
- Added `session_version` to `users` and `_get_live_authenticated_user()` in `app.py`, verifying user existence, `session_version`, and live DB role on every authenticated request.
- Called `session.clear()` + `session.permanent = True` on login and MFA completion.
- Bumped `session_version` on password change, password reset, MFA changes, and admin role updates (immediately invalidating revoked/demoted sessions).

**Verification:** Regression test confirmed that when an Admin demotes an active Analyst to Viewer, the Analyst's existing session cookie is immediately rejected with HTTP `401`.

---

### [ST-BB-006] Missing CSRF Protection Across State-Changing Endpoints
- **Severity:** High | **CVSS 3.1:** `8.0` (`AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`) | **CWE:** CWE-352 | **Status:** Fixed & Verified
- **Affected Area:** `app.py`, `static/js/app.js`, `templates/index.html`.

**Root Cause:**  
State-changing routes lacked CSRF synchronizer tokens and `Origin` validation, and multiple endpoints (`api_login`, `api_change_password`, `create_investigation`, `update_investigation`) accepted `request.form` submissions.

**Remediation Applied:**  
- Added per-session cryptographic `csrf_token` generation (`_ensure_csrf_token()`), exposed via `<meta name="csrf-token">` in `index.html`, `GET /api/auth/csrf-token`, and login/MFA responses.
- Enforced `X-CSRF-Token` validation (`secrets.compare_digest`) + `Origin` host validation inside `security_request_guard()` for all authenticated `POST`/`PUT`/`PATCH`/`DELETE` `/api/*` requests.
- Removed `or request.form` fallbacks on JSON API routes.
- Installed a global same-origin `window.fetch` CSRF interceptor in `static/js/app.js` so all UI mutations transparently send `X-CSRF-Token`.

**Verification:** Regression test verified authenticated `POST /api/investigations` returns `403` without `X-CSRF-Token` and `201` with a valid token.

---

### [ST-BB-007] Latent Arbitrary File Write (Path Traversal) in Shadowed Duplicate Routes
- **Severity:** High | **CVSS 3.1:** `7.8` (`AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **CWE:** CWE-22, CWE-670 | **Status:** Fixed & Verified
- **Affected Area:** `app.py` (previously lines 2929–3023).

**Root Cause:**  
Three duplicate, unauthenticated routes (`handle_investigations`, `get_investigation_detail`, `handle_investigation_evidence`) were registered at the bottom of `app.py`. `handle_investigation_evidence` concatenated raw `file.filename` directly into `os.path.join(upload_dir, stored_name)` without `secure_filename()` or path containment. Although shadowed by earlier route registrations in Werkzeug's `url_map`, any route refactoring would expose unauthenticated arbitrary `.csv` file write.

**Remediation Applied:**  
Deleted all three duplicate routes completely.

**Verification:** Regression test iterates `app.url_map.iter_rules()` and asserts zero duplicate `(rule, method)` pairs exist.

---

### [ST-BB-008] Missing Re-Auth on MFA Disable/Setup & Password Policy Bypass
- **Severity:** High | **CVSS 3.1:** `7.5` (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`) | **CWE:** CWE-287, CWE-521 | **Status:** Fixed & Verified
- **Affected Area:** `app.py`, `database.py`, `static/js/app.js`.

**Root Cause:**  
- Disabling MFA via `/api/auth/mfa/toggle` required no password confirmation.
- `/api/auth/mfa/setup` overwrote `users.totp_secret` immediately before the new code was verified.
- `/api/auth/change-password` bypassed `password_history` recording and reuse checks, and `validate_password_policy()` only checked `len >= 8`.

**Remediation Applied:**  
- Required `current_password` verification to disable MFA (`api_mfa_toggle`) or rotate an existing TOTP secret (`api_mfa_setup`), with a clean password re-authentication modal (`promptPasswordReauth()`) in `static/js/app.js`.
- Added `pending_totp_secret` staging column in `database.py`; `/api/auth/mfa/setup` writes to `pending_totp_secret`, and `/api/auth/mfa/verify` promotes it to `totp_secret` only after valid code verification.
- Enforced 5-password history check & recording inside `api_change_password`.
- Strengthened `validate_password_policy()` to require 8–128 characters containing uppercase, lowercase, a digit, and a special character.

**Verification:** Regression test verified TOTP reconfiguration requires password, staging preserves original `totp_secret` until verified, and MFA disable returns `403` without password and `200` with password.

---

### [ST-BB-009] Resource Exhaustion / DoS (1 GB Upload Cap, Unchunked RAM Hashing, Unbounded Pagination)
- **Severity:** High | **CVSS 3.1:** `7.5` (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`) | **CWE:** CWE-400, CWE-770 | **Status:** Fixed & Verified
- **Affected Area:** `config.py`, `app.py`.

**Root Cause:**  
- `config.py` defaulted `MAX_CONTENT_LENGTH` to `1024 * 1024 * 1024` (1 GB) despite a comment stating 16 MB.
- `verify_evidence_integrity` read entire evidence files into RAM via `f.read()`.
- `get_logs` and `get_investigation_events` cast `page`/`per_page` with bare `int()` (500 crash on non-integers; unbounded `per_page` table dumps).
- In-memory `request_timestamps` and `login_attempts_store` grew without bound, and `/api/admin/backup` had no cooldown.

**Remediation Applied:**  
- Restored `MAX_CONTENT_LENGTH` to `16 * 1024 * 1024` (16 MB).
- Switched `verify_evidence_integrity` to chunked streaming `calculate_sha256_file()`.
- Clamped pagination safely (`page >= 1`, `1 <= per_page <= 200`, `type=int`).
- Added automatic pruning to `request_timestamps`, moved auth lockouts to SQLite (`auth_rate_limits`) with pruning, tightened upload/simulation throttling to 1s, and added a 30s cooldown to `/api/admin/backup`.

**Verification:** Regression test verified `MAX_CONTENT_LENGTH <= 16 MB` and confirmed `/api/logs?page=abc&per_page=999999` returns HTTP `200` clamped to `per_page=200`.

---

### [ST-BB-010] RBAC Role Naming Mismatch (`Admin` vs `Administrator`) & Missing Ownership Checks (IDOR)
- **Severity:** High | **CVSS 3.1:** `7.1` (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`) | **CWE:** CWE-863, CWE-639 | **Status:** Fixed & Verified
- **Affected Area:** `app.py`.

**Root Cause:**  
User creation created `'Admin'` users, while investigation creation/update/evidence endpoints only accepted `['Administrator', 'Analyst']`. Additionally, `investigations.user_id` ownership was never checked on read/update/evidence operations.

**Remediation Applied:**  
Standardized role groups (`ADMIN_ROLES = ('Admin', 'Administrator')`, `ANALYST_ROLES = ('Admin', 'Administrator', 'Analyst')`) across all routes and enforced `_can_access_investigation()` across investigation listing, details, updates, and evidence uploads.

**Verification:** Regression test confirmed newly bootstrapped `'Admin'` accounts can create investigations while `Viewer` receives `403`.

---

## 2.3 Medium Severity Findings

### [ST-BB-011] Account & Password-History Enumeration
- **Severity:** Medium | **CVSS 3.1:** `5.9` | **CWE:** CWE-204, CWE-200 | **Status:** Fixed & Verified
- **Root Cause:** `api_login` disclosed whether a failed password matched a historical password and exactly how many days ago it was changed; `/api/auth/forgot-password/lookup` had no rate limiting and echoed raw usernames on 404.
- **Remediation Applied:** Removed the password-history leak from `api_login` (uniform `"Invalid username or password."` response), added per-IP throttling (`15 requests / 5 min`) to `/api/auth/forgot-password/lookup`, and generalized 404 wording.
- **Verification:** Regression test reset `admin`'s password, attempted login with the old password, and asserted the exact uniform error message.

### [ST-BB-012] Wildcard CORS (`*`), Permissive CSP & Duplicate `after_request` Hook
- **Severity:** Medium | **CVSS 3.1:** `6.1` | **CWE:** CWE-942, CWE-693 | **Status:** Fixed & Verified
- **Root Cause:** Two `add_security_headers` hooks existed; the second injected `Access-Control-Allow-Origin: *` globally, CSP permitted `'unsafe-inline'` scripts, and HSTS was absent in production.
- **Remediation Applied:** Unified into a single `add_security_headers` hook, removed wildcard CORS completely, tightened CSP (`script-src 'self' https://cdn.jsdelivr.net https://unpkg.com; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'`), added `Permissions-Policy`, and enabled `Strict-Transport-Security` when `FLASK_ENV=production`.
- **Verification:** Regression test verified `Content-Security-Policy` excludes `'unsafe-inline'` in `script-src` and confirmed `Access-Control-Allow-Origin` is absent.

### [ST-BB-013] HTML Injection in Outgoing Security OTP Emails
- **Severity:** Medium | **CVSS 3.1:** `5.4` | **CWE:** CWE-79, CWE-74 | **Status:** Fixed & Verified
- **Root Cause:** `send_otp_email` interpolated unescaped `{username}` directly into HTML email content, and username creation/renaming accepted arbitrary characters without validation.
- **Remediation Applied:** Applied `html.escape()` to `username` and `otp_code` in `send_otp_email` and enforced `validate_username_format()` (`^[A-Za-z0-9._-]{3,32}$`) on `/api/auth/change-username`, `POST /api/users`, and `PATCH /api/users/<id>`.
- **Verification:** Regression test confirmed HTML/script tags submitted to `/api/auth/change-username` are rejected with HTTP `400`.

### [ST-BB-014] Internal Path & Exception Details Leaked via Raw `str(e)`
- **Severity:** Medium | **CVSS 3.1:** `5.3` | **CWE:** CWE-209 | **Status:** Fixed & Verified
- **Root Cause:** Multiple `except Exception as e:` handlers returned `str(e)` directly in API JSON responses, exposing filesystem paths and SQLite errors.
- **Remediation Applied:** Replaced all client-facing `str(e)` responses with generic error messages and server-side `app.logger.exception(...)` logging; also sanitized SMTP failure responses so internal connection details are never exposed to clients.

### [ST-BB-015] Unpinned Mutable Third-Party CDN Script (`lucide@latest`)
- **Severity:** Medium | **CVSS 3.1:** `5.3` | **CWE:** CWE-829 | **Status:** Fixed & Verified
- **Root Cause:** `templates/index.html` and `templates/error.html` loaded `lucide@latest` (mutable floating tag) without `crossorigin="anonymous"`.
- **Remediation Applied:** Pinned Lucide to fixed version `lucide@0.460.0` and added `crossorigin="anonymous"` on both CDN `<script>` tags. *(For offline/air-gapped SOC deployments, vendoring both scripts into `static/js/vendor/` is recommended as an optional next step.)*

---

## 2.4 Low Severity & Hardening Findings

### [ST-BB-016] Incomplete CSV Formula Injection Sanitization
- **Severity:** Low | **CVSS 3.1:** `4.3` | **CWE:** CWE-1236 | **Status:** Fixed & Verified
- **Root Cause:** `sanitize_csv_field()` only checked `s[0]`, missing formulas preceded by spaces or newlines (`" =..."`, `"\n+..."`).
- **Remediation Applied:** Updated `sanitize_csv_field()` to inspect both `s[0]` (including `\n`) and `s.lstrip(' \t\r\n')[:1]`.
- **Verification:** Regression test verified `" =CMD()"` and `"\n+1+1"` are prefixed with `'`.

### [ST-BB-017] Login Lockout Re-Lock Bug & OTP Modulo Bias
- **Severity:** Low | **CVSS 3.1:** `4.0` | **CWE:** CWE-307, CWE-330 | **Status:** Fixed & Verified
- **Root Cause:** Failed-attempt counters never reset after lockout expiry, login throttling didn't track per-IP password spraying, and OTPs used `os.urandom(3) % 1000000` (modulo bias).
- **Remediation Applied:** Added dual per-IP (`20 / 5 min`) and per-account (`5 / 5 min`) SQLite throttling that cleanly resets counters after lockout expiry, and replaced OTP generation with `f"{secrets.randbelow(1000000):06d}"`.

### [ST-BB-018] Dev Server Exposure, Path-Prefix Quirk & Outdated Werkzeug `3.0.3`
- **Severity:** Low | **CVSS 3.1:** `4.3` | **CWE:** CWE-489, CWE-1104 | **Status:** Code Fixed *(venv upgrade recommended)*
- **Root Cause:** `upload_file` used `startswith(abs_root)` without path-boundary safety; `verify_evidence_integrity`, `get_evidence_details`, and `process_evidence_endpoint` lacked `os.path.commonpath` validation (and `process_evidence_endpoint` silently fell back to `sample_logs.csv`); built-in Flask server bound to `0.0.0.0` when `DEBUG=False`; `venv` runs `Flask 3.0.3` / `Werkzeug 3.0.3`.
- **Remediation Applied:** Added `is_within_directory()` using `os.path.realpath` + `os.path.commonpath` across all upload, evidence, and integrity checks; removed the silent `sample_logs.csv` fallback; restricted the built-in Flask runner to `host='127.0.0.1'`.

---

# Part 3 — `.env` & Secret Protection Controls

In addition to fixing the 18 application vulnerabilities, `.env` and SMTP credentials are protected across four defense-in-depth layers:

1. **Version Control (Git):**
   - `.gitignore` excludes `.env`, `.env.*`, `*.env`, `.env.local`, `.env.development`, and `.env.production` (verified with `git check-ignore -v .env` and confirmed absent from Git history).
   - Installed `.git/hooks/pre-commit` to automatically block staging `.env` files or hardcoded `SMTP_APP_PASSWORD` / `SHADOWTRACE_OTP_KEY` assignments.
2. **Application Loader (`config.py`):**
   - `_load_dotenv()` rejects symlinks (`os.path.islink`) and loads only an explicit allowlist of ShadowTrace environment keys (`_ALLOWED_DOTENV_KEYS`).
3. **HTTP Request Guard (`app.py`):**
   - `security_request_guard()` returns HTTP `403 Forbidden` and logs `SENSITIVE_FILE_ACCESS_BLOCKED` for any HTTP request touching `.env`, hidden dotfiles (`/.`), `.git`, `config.py`, `database.py`, `app.py`, or `.db`/`.sqlite`/`.pem`/`.key` extensions.
4. **Operating System Permissions (Windows NTFS):**
   - Verified/restricted NTFS ACLs on `.env` via `icacls` so only the local owner account, `Administrators`, and `SYSTEM` have access (no `Users`, `Authenticated Users`, or `Everyone`).

---

# Part 4 — Production Deployment Checklist

Before deploying ShadowTrace beyond localhost:

1. **Upgrade Python Dependencies:** Inside `ShadowTrace\venv`, run:
   ```powershell
   pip install --upgrade Flask Werkzeug reportlab
   ```
2. **Set Production Environment Variables in `.env`:**
   - `FLASK_ENV=production`
   - `FLASK_SECRET_KEY=<64-char random hex secret>`
   - `SMTP_EMAIL=<verified sender account>` & `SMTP_APP_PASSWORD=<rotated Gmail App Password>`
3. **Use a Production WSGI Server & HTTPS Reverse Proxy:** Serve `app:app` via **Waitress** (Windows) or **Gunicorn** (Linux) behind Nginx/Caddy with TLS enabled so `SESSION_COOKIE_SECURE=True`, `SameSite=Strict`, and `Strict-Transport-Security` protect all traffic end-to-end.
4. **Rotate Any Previously Shared Secrets:** If any App Password or bootstrap credential was ever shared during testing, rotate it once in Google Account → App Passwords / ShadowTrace Settings.
