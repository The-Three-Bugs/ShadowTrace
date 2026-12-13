import os
import io
import csv
import gzip
import re
import html
import uuid
import time
import hashlib
import hmac
import secrets
from functools import wraps
from datetime import datetime, timedelta
from urllib.parse import quote, unquote, urlparse
from flask import Flask, render_template, request, jsonify, send_file, Response, session, g
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from database import init_db, get_db_connection
from csv_processor import process_csv_content
from detector import analyze_records
from simulator import generate_simulation_csv, SCENARIOS
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from config import get_config

app = Flask(__name__)
cfg = get_config()
app.config.from_object(cfg)
app.config['MAX_CONTENT_LENGTH'] = cfg.MAX_CONTENT_LENGTH

# Trust 1 hop of reverse-proxy headers in production / Render so rate-limiting & audit logs use real client IPs
if os.environ.get('FLASK_ENV', '').lower() == 'production' or os.environ.get('RENDER'):
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Create required folders outside public static/
for _folder in [cfg.UPLOAD_FOLDER, cfg.REPORTS_FOLDER, cfg.BACKUPS_FOLDER]:
    os.makedirs(_folder, exist_ok=True)

# ── Security helpers ─────────────────────────────────────────────────────────

ALLOWED_EXTENSIONS = {'csv'}
ADMIN_ROLES = ('Admin', 'Administrator')
ANALYST_ROLES = ('Admin', 'Administrator', 'Analyst')
USERNAME_REGEX = re.compile(r'^[A-Za-z0-9._-]{3,32}$')
EMAIL_REGEX = re.compile(r'^[^\s@]+@[^\s@]+\.[^\s@]{2,}$')

_PUBLIC_API_PATHS = frozenset({
    '/api/auth/login',
    '/api/auth/login/mfa',
    '/api/auth/login/send-otp',
    '/api/auth/logout',
    '/api/auth/csrf-token',
    '/api/auth/forgot-password/lookup',
    '/api/auth/forgot-password/request',
    '/api/auth/forgot-password/verify-code',
    '/api/auth/forgot-password/reset',
})

def allowed_file(filename: str) -> bool:
    """Only allow .csv uploads. Case-insensitive."""
    return '.' in filename and filename.rsplit('.', 1)[-1].lower() in ALLOWED_EXTENSIONS

def safe_filename(original: str) -> str:
    """Generate a server-side UUID filename; never use the original name as path."""
    ext = original.rsplit('.', 1)[-1].lower() if '.' in original else 'bin'
    return f"{uuid.uuid4().hex}.{ext}"

def is_within_directory(base_dir: str, target_path: str) -> bool:
    """Safely verify that target_path resides inside base_dir (ST-BB-018)."""
    try:
        abs_base = os.path.realpath(base_dir)
        abs_target = os.path.realpath(target_path)
        return os.path.commonpath([abs_base, abs_target]) == abs_base
    except (ValueError, OSError):
        return False

def sanitize_csv_field(value) -> str:
    """
    Prevent CSV formula injection (Excel / Google Sheets) (ST-BB-016).
    Prefix leading formula triggers even when preceded by whitespace or newlines.
    """
    s = str(value) if value is not None else ''
    stripped = s.lstrip(' \t\r\n')
    if (s and s[0] in ('=', '+', '-', '@', '\t', '\r', '\n')) or (stripped and stripped[0] in ('=', '+', '-', '@')):
        s = "'" + s
    return s

def validate_username_format(username: str):
    if not username or not USERNAME_REGEX.fullmatch(username):
        return False, 'Username must be 3–32 characters using only letters, numbers, dots, underscores, or hyphens.'
    return True, ''

def _ensure_csrf_token() -> str:
    tok = session.get('csrf_token')
    if not tok:
        tok = secrets.token_urlsafe(32)
        session['csrf_token'] = tok
    return tok

@app.context_processor
def inject_csrf_token():
    return {'csrf_token': _ensure_csrf_token()}

@app.after_request
def add_security_headers(response):
    """Unified security headers (ST-BB-012): strict CSP, no wildcard CORS, HSTS in production."""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "media-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'self'; "
        "form-action 'self';"
    )
    if os.environ.get('FLASK_ENV', '').lower() == 'production':
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'

    # Browser caching for static assets (rarely changed media cached longer)
    path = request.path or ''
    if path.startswith('/static/'):
        if path.endswith(('.png', '.jpg', '.jpeg', '.webp', '.svg', '.mp4', '.woff2', '.ico')):
            response.headers['Cache-Control'] = 'public, max-age=604800'
        else:
            response.headers['Cache-Control'] = 'public, max-age=300, must-revalidate'
    elif path.startswith('/api/'):
        response.headers.setdefault('Cache-Control', 'no-store')

    # Gzip compression for static assets & non-auth telemetry APIs > 1KB
    # Explicitly excludes '/' (HTML with CSRF token) and '/api/auth/*' to prevent BREACH (ST-RT-003)
    if (
        not response.direct_passthrough
        and response.status_code == 200
        and 'gzip' in (request.headers.get('Accept-Encoding', '')).lower()
        and 'Content-Encoding' not in response.headers
        and (path.startswith('/static/') or (path.startswith('/api/') and not path.startswith('/api/auth/')))
    ):
        ctype = (response.content_type or '').lower()
        if any(t in ctype for t in ('application/json', 'text/css', 'javascript')):
            raw = response.get_data()
            if len(raw) > 1024:
                compressed = gzip.compress(raw, compresslevel=5)
                response.set_data(compressed)
                response.headers['Content-Encoding'] = 'gzip'
                response.headers['Content-Length'] = str(len(compressed))
                response.headers.add('Vary', 'Accept-Encoding')

    return response

# Secure Session Configuration & Environment Variable Validation (ST-BB-005)
app.secret_key = os.environ.get('FLASK_SECRET_KEY') or os.environ.get('SECRET_KEY')
if not app.secret_key:
    if os.environ.get('FLASK_ENV', '').lower() == 'production':
        raise RuntimeError("CRITICAL: FLASK_SECRET_KEY environment variable is missing in production!")
    app.secret_key = secrets.token_hex(32)

# Constant-time login dummy hash to prevent timing-based username enumeration
_DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32))

def _hash_ephemeral_token(raw_value: str) -> str:
    """Hash OTP codes & password reset tokens with HMAC-SHA256 before storing in SQLite."""
    key = (app.secret_key or '').encode('utf-8')
    return hmac.new(key, str(raw_value).encode('utf-8'), hashlib.sha256).hexdigest()

def _verify_ephemeral_token(stored_value: str, provided_value: str) -> bool:
    """Verify HMAC-SHA256 hashed OTP/reset token in constant time."""
    if not stored_value or not provided_value:
        return False
    expected_hash = _hash_ephemeral_token(provided_value)
    return hmac.compare_digest(str(stored_value), expected_hash)

EVIDENCE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance', 'evidence')
os.makedirs(EVIDENCE_DIR, exist_ok=True)

# Bounded in-memory fast rate limiting tracker (ST-BB-009)
request_timestamps = {}
_MAX_RATE_ENTRIES = 5000

def check_rate_limit(key, limit_seconds=0.2):
    now = time.time()
    if len(request_timestamps) > _MAX_RATE_ENTRIES:
        cutoff = now - 300
        for k in [k for k, ts in request_timestamps.items() if ts < cutoff]:
            request_timestamps.pop(k, None)
    last = request_timestamps.get(key, 0)
    if now - last < limit_seconds:
        return False
    request_timestamps[key] = now
    return True

def _get_live_authenticated_user():
    """Verify active session against SQLite user row & session_version (ST-BB-005)."""
    uid = session.get('user_id')
    if not uid:
        return None
    if hasattr(g, '_auth_user_checked'):
        return g._auth_user
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, username, role, email, mfa_enabled, session_version FROM users WHERE id = ?', (uid,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        session.clear()
        g._auth_user_checked = True
        g._auth_user = None
        return None
    sess_ver = session.get('session_version')
    db_ver = row['session_version'] if 'session_version' in row.keys() else 1
    if sess_ver is not None and sess_ver != db_ver:
        session.clear()
        g._auth_user_checked = True
        g._auth_user = None
        return None
    user_dict = dict(row)
    # Sync live DB role/username into session to eliminate stale privilege escalation
    session['role'] = user_dict['role']
    session['username'] = user_dict['username']
    g._auth_user_checked = True
    g._auth_user = user_dict
    return user_dict

@app.before_request
def security_request_guard():
    """
    1. Block sensitive files (.env, .git, .db, source files).
    2. Enforce default-deny authentication on all /api/* routes (ST-BB-001).
    3. Enforce CSRF & Origin verification on authenticated state-changing requests (ST-BB-006).
    """
    raw_path = unquote(request.path or '').replace('\\', '/').lower()
    segments = [seg for seg in raw_path.split('/') if seg]
    blocked_names = {
        '.env', '.env.local', '.env.production', '.env.development', '.env.example',
        'config.py', 'database.py', 'app.py', '.gitignore',
    }
    blocked_exts = ('.env', '.db', '.sqlite', '.sqlite3', '.pem', '.key', '.pyc')
    for seg in segments:
        if seg.startswith('.') or seg in blocked_names or seg.endswith(blocked_exts):
            client_ip = request.remote_addr or 'unknown'
            log_security_event('SENSITIVE_FILE_ACCESS_BLOCKED', 'High', f'Blocked request to sensitive path: {request.path}', client_ip)
            return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'Access denied.'}}), 403

    if not request.path.startswith('/api/'):
        return None

    # Validate Origin header on state-changing requests to block cross-origin CSRF (including Origin: null)
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        origin = request.headers.get('Origin')
        if origin is not None:
            parsed_origin = urlparse(origin)
            if not parsed_origin.netloc or parsed_origin.netloc.lower() != request.host.lower():
                log_security_event('CSRF_ORIGIN_BLOCKED', 'High', f'Cross-origin {request.method} blocked from {origin}', request.remote_addr or 'unknown')
                return jsonify({'ok': False, 'error': {'code': 'CSRF_FORBIDDEN', 'message': 'Cross-origin request blocked.'}}), 403

    # Enforce CSRF on logout when a session is active to prevent forced-logout CSRF
    if request.path == '/api/auth/logout' and request.method == 'POST' and session.get('user_id'):
        expected_csrf = session.get('csrf_token', '')
        provided_csrf = (request.headers.get('X-CSRF-Token') or '').strip()
        if not expected_csrf or not provided_csrf or not secrets.compare_digest(expected_csrf, provided_csrf):
            log_security_event('CSRF_TOKEN_INVALID', 'High', 'Invalid/missing CSRF token on POST /api/auth/logout', request.remote_addr or 'unknown')
            return jsonify({'ok': False, 'error': {'code': 'CSRF_INVALID', 'message': 'Invalid or missing CSRF token. Refresh the page and retry.'}}), 403

    # Default-deny authentication on all non-public /api/* routes (ST-BB-001)
    if request.path not in _PUBLIC_API_PATHS:
        live_user = _get_live_authenticated_user()
        if not live_user:
            return jsonify({
                'ok': False,
                'error': {
                    'code': 'UNAUTHENTICATED',
                    'message': 'Authentication required. Please log in.'
                }
            }), 401

        # Enforce CSRF synchronizer token on authenticated state-changing requests (ST-BB-006)
        if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            expected_csrf = session.get('csrf_token', '')
            provided_csrf = (request.headers.get('X-CSRF-Token') or '').strip()
            if not expected_csrf or not provided_csrf or not secrets.compare_digest(expected_csrf, provided_csrf):
                log_security_event('CSRF_TOKEN_INVALID', 'High', f'Invalid/missing CSRF token on {request.method} {request.path}', request.remote_addr or 'unknown')
                return jsonify({'ok': False, 'error': {'code': 'CSRF_INVALID', 'message': 'Invalid or missing CSRF token. Refresh the page and retry.'}}), 403

def log_security_event(event_type, severity='Medium', details='', client_ip='unknown'):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO security_audit_logs (event_type, severity, details, client_ip)
            VALUES (?, ?, ?, ?)
        ''', (event_type, severity, details, client_ip))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Audit log error: {e}")

def is_api_request():
    """Determine if the request expects JSON or is targeting an API route."""
    return request.path.startswith('/api/') or request.accept_mimetypes.best == 'application/json'

@app.errorhandler(400)
def bad_request(e):
    client_ip = request.remote_addr or 'unknown'
    log_security_event('BAD_REQUEST', 'Low', f'Path: {request.path}', client_ip)
    msg = str(e.description if hasattr(e, 'description') else 'Invalid request.')
    if is_api_request():
        return jsonify({'ok': False, 'error': {'code': 'BAD_REQUEST', 'message': msg}}), 400
    return render_template('error.html', code=400, title='Bad Request', description=msg), 400

@app.errorhandler(403)
def forbidden(e):
    client_ip = request.remote_addr or 'unknown'
    log_security_event('FORBIDDEN', 'Medium', f'Path: {request.path}', client_ip)
    msg = str(e.description if hasattr(e, 'description') else 'You do not have permission to access this resource.')
    if is_api_request():
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': msg}}), 403
    return render_template('error.html', code=403, title='Access Forbidden', description=msg), 403

@app.errorhandler(404)
def not_found(e):
    client_ip = request.remote_addr or 'unknown'
    log_security_event('NOT_FOUND', 'Low', f'Path: {request.path}', client_ip)
    msg = 'The requested endpoint or resource was not found on this server.'
    if is_api_request():
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'Requested resource not found.'}}), 404
    return render_template('error.html', code=404, title='Resource Not Found', description=msg), 404

@app.errorhandler(405)
def method_not_allowed(e):
    client_ip = request.remote_addr or 'unknown'
    log_security_event('METHOD_NOT_ALLOWED', 'Low', f'Path: {request.path}', client_ip)
    msg = 'HTTP method not allowed for this route.'
    if is_api_request():
        return jsonify({'ok': False, 'error': {'code': 'METHOD_NOT_ALLOWED', 'message': 'HTTP method not allowed for this endpoint.'}}), 405
    return render_template('error.html', code=405, title='Method Not Allowed', description=msg), 405

@app.errorhandler(413)
def payload_too_large(e):
    client_ip = request.remote_addr or 'unknown'
    log_security_event('PAYLOAD_TOO_LARGE', 'Medium', f'Path: {request.path}', client_ip)
    msg = 'Payload exceeds the maximum permitted size limit (16MB).'
    if is_api_request():
        return jsonify({'ok': False, 'error': {'code': 'PAYLOAD_TOO_LARGE', 'message': msg}}), 413
    return render_template('error.html', code=413, title='Payload Too Large', description=msg), 413

@app.errorhandler(429)
def rate_limit_exceeded(e):
    client_ip = request.remote_addr or 'unknown'
    log_security_event('RATE_LIMIT_EXCEEDED', 'High', f'Endpoint: {request.endpoint}', client_ip)
    msg = 'Too many requests received in a short period. Please throttle your requests.'
    if is_api_request():
        return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': 'Too many rapid requests. Please wait before retrying.'}}), 429
    return render_template('error.html', code=429, title='Rate Limit Exceeded', description=msg), 429

@app.errorhandler(500)
def internal_server_error(e):
    client_ip = request.remote_addr or 'unknown'
    log_security_event('INTERNAL_SERVER_ERROR', 'Critical', f'Path: {request.path}', client_ip)
    msg = 'An unexpected internal server error occurred within the security console.'
    if is_api_request():
        return jsonify({'ok': False, 'error': {'code': 'INTERNAL_SERVER_ERROR', 'message': 'An internal server error occurred.'}}), 500
    return render_template('error.html', code=500, title='Internal Server Error', description=msg), 500

# Initialize DB on startup
init_db()

# ── SQLite-backed Persistent Rate Limiting & Throttling (ST-BB-004, ST-BB-017) ──

def _ensure_rate_limits_table(cursor):
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS auth_rate_limits (
            rate_key TEXT PRIMARY KEY,
            attempts INTEGER NOT NULL DEFAULT 0,
            window_start REAL NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0
        )
    ''')

def check_throttle(key, window_seconds=300):
    now = time.time()
    conn = get_db_connection()
    cursor = conn.cursor()
    _ensure_rate_limits_table(cursor)
    cursor.execute('SELECT attempts, window_start, locked_until FROM auth_rate_limits WHERE rate_key = ?', (key,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return True, 0
    if row['locked_until'] > now:
        rem = max(1, int(row['locked_until'] - now))
        conn.close()
        return False, rem
    # Reset stale or expired lockout counter (fixes ST-BB-017 permanent re-lock)
    if (row['locked_until'] > 0 and row['locked_until'] <= now) or (now - row['window_start'] > window_seconds):
        cursor.execute('DELETE FROM auth_rate_limits WHERE rate_key = ?', (key,))
        conn.commit()
    conn.close()
    return True, 0

def record_failed_attempt(key, max_attempts=5, lockout_seconds=60, window_seconds=300):
    now = time.time()
    conn = get_db_connection()
    cursor = conn.cursor()
    _ensure_rate_limits_table(cursor)
    cursor.execute('SELECT attempts, window_start, locked_until FROM auth_rate_limits WHERE rate_key = ?', (key,))
    row = cursor.fetchone()
    if not row or (now - row['window_start'] > window_seconds) or (row['locked_until'] > 0 and row['locked_until'] <= now):
        attempts = 1
        window_start = now
    else:
        attempts = row['attempts'] + 1
        window_start = row['window_start']
    locked_until = (now + lockout_seconds) if attempts >= max_attempts else 0
    cursor.execute('''
        INSERT INTO auth_rate_limits (rate_key, attempts, window_start, locked_until)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(rate_key) DO UPDATE SET
            attempts = excluded.attempts,
            window_start = excluded.window_start,
            locked_until = excluded.locked_until
    ''', (key, attempts, window_start, locked_until))
    # Opportunistic pruning so table stays bounded
    if len(key) % 7 == 0:
        cursor.execute('DELETE FROM auth_rate_limits WHERE locked_until < ? AND window_start < ?', (now, now - 7200))
    conn.commit()
    conn.close()
    return attempts, int(locked_until - now) if locked_until > now else 0

def clear_throttle(key):
    conn = get_db_connection()
    cursor = conn.cursor()
    _ensure_rate_limits_table(cursor)
    cursor.execute('DELETE FROM auth_rate_limits WHERE rate_key = ?', (key,))
    conn.commit()
    conn.close()

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not _get_live_authenticated_user():
            return jsonify({
                'ok': False,
                'error': {
                    'code': 'UNAUTHENTICATED',
                    'message': 'Authentication required. Please log in.'
                }
            }), 401
        return f(*args, **kwargs)
    return decorated

def role_required(allowed_roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            user = _get_live_authenticated_user()
            if not user:
                return jsonify({
                    'ok': False,
                    'error': {
                        'code': 'UNAUTHENTICATED',
                        'message': 'Authentication required. Please log in.'
                    }
                }), 401
            if user['role'] not in allowed_roles:
                return jsonify({
                    'ok': False,
                    'error': {
                        'code': 'FORBIDDEN',
                        'message': 'You do not have permission to perform this action.'
                    }
                }), 403
            return f(*args, **kwargs)
        return decorated
    return decorator

@app.route('/api/auth/csrf-token', methods=['GET'])
def api_csrf_token():
    return jsonify({'ok': True, 'data': {'csrf_token': _ensure_csrf_token()}})

@app.route('/api/security/audit-logs', methods=['GET'])
@role_required(ADMIN_ROLES)
def get_security_audit_logs():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM security_audit_logs ORDER BY id DESC LIMIT 50')
    rows = cursor.fetchall()
    logs = [dict(r) for r in rows]
    conn.close()
    return jsonify({'ok': True, 'data': logs})

def calculate_sha256_from_stream(stream):
    hasher = hashlib.sha256()
    stream.seek(0)
    for chunk in iter(lambda: stream.read(4096), b""):
        hasher.update(chunk)
    stream.seek(0)
    return hasher.hexdigest()

def calculate_sha256_file(filepath):
    hasher = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/auth/login', methods=['POST'])
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    client_ip = request.remote_addr or 'unknown'
    ip_throttle_key = f"login_ip:{client_ip}"
    acct_throttle_key = f"login:{client_ip}:{username.lower()}"

    for tkey in (ip_throttle_key, acct_throttle_key):
        allowed, retry_in = check_throttle(tkey, window_seconds=300)
        if not allowed:
            return jsonify({
                'ok': False,
                'error': {
                    'code': 'TOO_MANY_REQUESTS',
                    'retry_after': retry_in,
                    'message': f'Too many failed login attempts. Please try again in {retry_in} seconds.'
                }
            }), 429

    if not username or not password:
        return jsonify({
            'ok': False,
            'error': {
                'code': 'INVALID_REQUEST',
                'message': 'Username and password are required.'
            }
        }), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()

    pw_valid = check_password_hash(user['password_hash'] if user else _DUMMY_PASSWORD_HASH, password)
    if not user or not pw_valid:
        record_failed_attempt(acct_throttle_key, max_attempts=5, lockout_seconds=60, window_seconds=300)
        record_failed_attempt(ip_throttle_key, max_attempts=20, lockout_seconds=300, window_seconds=300)
        log_security_event('LOGIN_FAILED', 'Medium', f'Failed login attempt for username: {username}', client_ip)
        conn.close()
        # Uniform error response: never reveal account existence or password history (ST-BB-011)
        return jsonify({
            'ok': False,
            'error': {
                'code': 'INVALID_CREDENTIALS',
                'message': 'Invalid username or password.'
            }
        }), 401

    conn.close()
    clear_throttle(acct_throttle_key)

    # Check if MFA is enabled for this user
    if user['mfa_enabled']:
        has_totp = bool(user['totp_secret'])
        has_email = bool(user['email'])
        session.clear()
        session['pending_mfa_user_id'] = user['id']
        session['pending_mfa_exp'] = time.time() + 600
        csrf_tok = _ensure_csrf_token()
        return jsonify({
            'ok': True,
            'data': {
                'mfa_required': True,
                'username': user['username'],
                'csrf_token': csrf_tok,
                'methods': {
                    'totp': has_totp,
                    'email': has_email,
                    'masked_email': mask_email(user['email'])
                }
            }
        })

    # Session security: clear pre-auth session to prevent fixation and enable expiry (ST-BB-005)
    session.clear()
    session.permanent = True
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['role'] = user['role']
    session['session_version'] = user['session_version'] if 'session_version' in user.keys() else 1
    csrf_tok = _ensure_csrf_token()

    log_security_event('LOGIN_SUCCESS', 'Low', f'Successful login for username: {username} (Role: {user["role"]})', client_ip)

    return jsonify({
        'ok': True,
        'data': {
            'csrf_token': csrf_tok,
            'user': {
                'id': user['id'],
                'username': user['username'],
                'role': user['role'],
                'email': user['email'] or '',
                'mfa_enabled': bool(user['mfa_enabled'])
            }
        }
    })


def mask_email(email: str) -> str:
    """Mask email in compact format like em********om."""
    email = (email or '').strip()
    if not email:
        return ''
    if len(email) <= 4:
        return email[0] + '****'
    return f"{email[:2]}********{email[-2:]}"


@app.route('/api/auth/login/send-otp', methods=['POST'])
def api_login_send_otp():
    uid = session.get('pending_mfa_user_id')
    mfa_exp = session.get('pending_mfa_exp', 0)
    if not uid or (mfa_exp and time.time() > mfa_exp):
        session.pop('pending_mfa_user_id', None)
        session.pop('pending_mfa_exp', None)
        return jsonify({'ok': False, 'error': {'code': 'NO_PENDING_MFA', 'message': 'MFA login session expired. Please log in again.'}}), 400

    client_ip = request.remote_addr or 'unknown'
    cd_key = f"otp_cd:login:{uid}"
    hr_key = f"otp_hr:login:{uid}:{client_ip}"
    ok_cd, rem_cd = check_throttle(cd_key, window_seconds=60)
    if not ok_cd:
        return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': f'Please wait {rem_cd}s before requesting another OTP.'}}), 429
    ok_hr, rem_hr = check_throttle(hr_key, window_seconds=3600)
    if not ok_hr:
        return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': 'Hourly OTP limit reached. Please try again later.'}}), 429

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, username, email FROM users WHERE id = ?', (uid,))
    user = cursor.fetchone()
    if not user or not user['email']:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NO_EMAIL', 'message': 'No email configured for this account.'}}), 400

    otp_code = f"{secrets.randbelow(1000000):06d}"
    otp_hash = _hash_ephemeral_token(otp_code)
    expires_at = datetime.utcnow() + timedelta(minutes=10)
    cursor.execute('UPDATE otp_codes SET used = 1 WHERE user_id = ? AND used = 0', (user['id'],))
    cursor.execute('INSERT INTO otp_codes (user_id, code, expires_at, attempts) VALUES (?, ?, ?, 0)', (user['id'], otp_hash, expires_at.isoformat()))
    conn.commit()
    conn.close()

    ok, err_msg = send_otp_email(user['email'], user['username'], otp_code)
    if not ok:
        return jsonify({'ok': False, 'error': {'code': 'EMAIL_FAILED', 'message': f'Failed to send OTP: {err_msg}'}}), 500
    record_failed_attempt(cd_key, max_attempts=1, lockout_seconds=60, window_seconds=60)
    record_failed_attempt(hr_key, max_attempts=5, lockout_seconds=3600, window_seconds=3600)
    masked = mask_email(user['email'])
    return jsonify({'ok': True, 'data': {'masked_email': masked, 'message': f'Sent at {masked} — check inbox/spam.'}})


@app.route('/api/auth/login/mfa', methods=['POST'])
def api_login_mfa():
    uid = session.get('pending_mfa_user_id')
    mfa_exp = session.get('pending_mfa_exp', 0)
    if not uid or (mfa_exp and time.time() > mfa_exp):
        session.pop('pending_mfa_user_id', None)
        session.pop('pending_mfa_exp', None)
        return jsonify({'ok': False, 'error': {'code': 'NO_PENDING_MFA', 'message': 'MFA login session expired. Please log in again.'}}), 400

    client_ip = request.remote_addr or 'unknown'
    mfa_key = f"mfa_verify:{client_ip}:{uid}"
    allowed, retry_in = check_throttle(mfa_key, window_seconds=900)
    if not allowed:
        return jsonify({'ok': False, 'error': {'code': 'TOO_MANY_REQUESTS', 'message': f'Too many invalid verification attempts. Try again in {retry_in} seconds.'}}), 429

    data = request.get_json(silent=True) or {}
    code = (data.get('code') or '').strip()
    method = (data.get('method') or 'totp').strip().lower()

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))
    user = cursor.fetchone()
    if not user:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'User not found.'}}), 404

    verified = False
    if method == 'totp' and user['totp_secret']:
        last_step = user['last_totp_step'] if 'last_totp_step' in user.keys() else 0
        matched_step = verify_totp_step(user['totp_secret'], code, last_step=last_step)
        if matched_step is not None:
            verified = True
            cursor.execute('UPDATE users SET last_totp_step = ? WHERE id = ?', (matched_step, uid))
            conn.commit()
    elif method == 'email':
        cursor.execute('SELECT id, code, expires_at, attempts FROM otp_codes WHERE user_id = ? AND used = 0 ORDER BY id DESC LIMIT 1', (uid,))
        otp_row = cursor.fetchone()
        if otp_row:
            is_not_expired = datetime.fromisoformat(otp_row['expires_at']) > datetime.utcnow()
            if is_not_expired and _verify_ephemeral_token(otp_row['code'], code):
                verified = True
                cursor.execute('UPDATE otp_codes SET used = 1 WHERE id = ?', (otp_row['id'],))
                conn.commit()
            else:
                new_attempts = (otp_row['attempts'] or 0) + 1
                if new_attempts >= 5 or not is_not_expired:
                    cursor.execute('UPDATE otp_codes SET attempts = ?, used = 1 WHERE id = ?', (new_attempts, otp_row['id']))
                else:
                    cursor.execute('UPDATE otp_codes SET attempts = ? WHERE id = ?', (new_attempts, otp_row['id']))
                conn.commit()

    conn.close()
    if not verified:
        record_failed_attempt(mfa_key, max_attempts=5, lockout_seconds=900, window_seconds=900)
        return jsonify({'ok': False, 'error': {'code': 'INVALID_MFA', 'message': 'Invalid or expired verification code.'}}), 401

    clear_throttle(mfa_key)
    session.clear()
    session.permanent = True
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['role'] = user['role']
    session['session_version'] = user['session_version'] if 'session_version' in user.keys() else 1
    csrf_tok = _ensure_csrf_token()
    log_security_event('LOGIN_SUCCESS_MFA', 'Low', f'MFA login ({method}) for {user["username"]}', client_ip)
    return jsonify({
        'ok': True,
        'data': {
            'csrf_token': csrf_tok,
            'user': {'id': user['id'], 'username': user['username'], 'role': user['role'], 'email': user['email'] or '', 'mfa_enabled': True}
        }
    })


@app.route('/api/auth/mfa/toggle', methods=['POST'])
@login_required
def api_mfa_toggle():
    data = request.get_json(silent=True) or {}
    enable = bool(data.get('enabled'))
    current_password = (data.get('current_password') or '').strip()
    user_id = session.get('user_id')
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT password_hash, totp_secret, email, session_version FROM users WHERE id = ?', (user_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'User not found.'}}), 404
    if enable and not (row['totp_secret'] or row['email']):
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NO_MFA_METHOD', 'message': 'Connect Google Authenticator or add an email first before enabling MFA.'}}), 400
    # Require password re-authentication before disabling MFA (ST-BB-008) with brute-force throttling
    if not enable:
        reauth_key = f"reauth:{request.remote_addr or 'unknown'}:{user_id}"
        allowed, retry_in = check_throttle(reauth_key, window_seconds=900)
        if not allowed:
            conn.close()
            return jsonify({'ok': False, 'error': {'code': 'TOO_MANY_REQUESTS', 'message': f'Too many failed password attempts. Try again in {retry_in} seconds.'}}), 429
        if not current_password or not check_password_hash(row['password_hash'], current_password):
            conn.close()
            if current_password:
                record_failed_attempt(reauth_key, max_attempts=5, lockout_seconds=900, window_seconds=900)
            return jsonify({'ok': False, 'error': {'code': 'REAUTH_REQUIRED', 'message': 'Current password is required to disable MFA.'}}), 403
        clear_throttle(reauth_key)
    new_ver = (row['session_version'] or 1) + 1
    cursor.execute('UPDATE users SET mfa_enabled = ?, session_version = ? WHERE id = ?', (1 if enable else 0, new_ver, user_id))
    conn.commit()
    conn.close()
    session['session_version'] = new_ver
    log_security_event('MFA_TOGGLED', 'Medium', f'User {session.get("username")} {"enabled" if enable else "disabled"} MFA', request.remote_addr or 'unknown')
    return jsonify({'ok': True, 'data': {'mfa_enabled': enable}})

@app.route('/api/auth/logout', methods=['POST'])
def api_logout():
    client_ip = request.remote_addr or 'unknown'
    username = session.get('username', 'unknown')
    log_security_event('LOGOUT', 'Low', f'User logged out: {username}', client_ip)
    session.clear()
    return jsonify({
        'ok': True,
        'data': {
            'message': 'Logged out successfully.'
        }
    })

def validate_password_policy(password):
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must not exceed 128 characters."
    if not re.search(r'[A-Z]', password) or not re.search(r'[a-z]', password) or not re.search(r'[^A-Za-z0-9]', password):
        return False, "Password must be at least 8 characters and include an uppercase letter, a lowercase letter, and a special character."
    return True, ""

@app.route('/api/auth/change-password', methods=['POST'])
@login_required
def api_change_password():
    data = request.get_json(silent=True) or {}
    current_password = data.get('current_password') or ''
    new_password = data.get('new_password') or ''

    if not current_password or not new_password:
        return jsonify({
            'ok': False,
            'error': {
                'code': 'INVALID_REQUEST',
                'message': 'Current password and new password are required.'
            }
        }), 400

    valid_policy, policy_msg = validate_password_policy(new_password)
    if not valid_policy:
        return jsonify({
            'ok': False,
            'error': {
                'code': 'WEAK_PASSWORD',
                'message': policy_msg
            }
        }), 400

    user_id = session.get('user_id')
    username = session.get('username', 'unknown')
    client_ip = request.remote_addr or 'unknown'
    pw_key = f"chg_pwd:{client_ip}:{user_id}"
    allowed, retry_in = check_throttle(pw_key, window_seconds=900)
    if not allowed:
        return jsonify({'ok': False, 'error': {'code': 'TOO_MANY_REQUESTS', 'message': f'Too many failed password attempts. Try again in {retry_in} seconds.'}}), 429

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
    user = cursor.fetchone()

    if not user or not check_password_hash(user['password_hash'], current_password):
        conn.close()
        record_failed_attempt(pw_key, max_attempts=5, lockout_seconds=900, window_seconds=900)
        return jsonify({
            'ok': False,
            'error': {
                'code': 'INVALID_CREDENTIALS',
                'message': 'Current password is incorrect.'
            }
        }), 401
    clear_throttle(pw_key)

    # Enforce 5-password history policy consistently (ST-BB-008)
    if check_password_hash(user['password_hash'], new_password):
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'PASSWORD_REUSED', 'message': 'New password must be different from your last 5 passwords.'}}), 400
    cursor.execute('SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT 4', (user_id,))
    for hist in cursor.fetchall():
        if check_password_hash(hist['password_hash'], new_password):
            conn.close()
            return jsonify({'ok': False, 'error': {'code': 'PASSWORD_REUSED', 'message': 'New password must be different from your last 5 passwords.'}}), 400

    new_hash = generate_password_hash(new_password)
    new_ver = (user['session_version'] if 'session_version' in user.keys() else 1) + 1
    cursor.execute('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', (user_id, user['password_hash']))
    cursor.execute('UPDATE users SET password_hash = ?, session_version = ? WHERE id = ?', (new_hash, new_ver, user_id))
    conn.commit()
    conn.close()

    log_security_event('PASSWORD_CHANGE', 'Medium', f'Password changed for user: {username}', client_ip)

    # Invalidate ALL sessions after password change (ST-BB-005)
    session.clear()

    return jsonify({
        'ok': True,
        'data': {
            'message': 'Password changed successfully. Please log in again with your new password.'
        }
    })

@app.route('/api/auth/change-username', methods=['POST'])
@login_required
def api_change_username():
    data = request.get_json(silent=True) or {}
    new_username = (data.get('username') or '').strip()
    ok_u, u_msg = validate_username_format(new_username)
    if not ok_u:
        return jsonify({'ok': False, 'error': {'code': 'INVALID_USERNAME', 'message': u_msg}}), 400

    user_id = session.get('user_id')
    old_username = session.get('username')
    if new_username == old_username:
        return jsonify({'ok': False, 'error': {'code': 'SAME_USERNAME', 'message': 'New username is the same as your current username.'}}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id FROM users WHERE username = ? AND id != ?', (new_username, user_id))
    if cursor.fetchone():
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'DUPLICATE_USER', 'message': f'Username "{new_username}" is already taken.'}}), 409

    cursor.execute('UPDATE users SET username = ? WHERE id = ?', (new_username, user_id))
    conn.commit()
    conn.close()

    session['username'] = new_username
    client_ip = request.remote_addr or 'unknown'
    log_security_event('USERNAME_CHANGED', 'Low', f'User {old_username} changed username to {new_username}', client_ip)
    return jsonify({'ok': True, 'data': {'username': new_username, 'role': session.get('role')}})


SOC_ROLE_PERMISSIONS = {
    'Administrator': {
        'manage_users': True,
        'upload_logs': True,
        'manage_investigations': True,
        'triage_findings': True,
        'export_reports': True,
        'view_audit': True,
    },
    'Admin': {
        'manage_users': True,
        'upload_logs': True,
        'manage_investigations': True,
        'triage_findings': True,
        'export_reports': True,
        'view_audit': True,
    },
    'Analyst': {
        'manage_users': False,
        'upload_logs': True,
        'manage_investigations': True,
        'triage_findings': True,
        'export_reports': True,
        'view_audit': True,
    },
    'Viewer': {
        'manage_users': False,
        'upload_logs': False,
        'manage_investigations': False,
        'triage_findings': False,
        'export_reports': True,
        'view_audit': True,
    }
}

@app.route('/api/auth/me', methods=['GET'])
@login_required
def api_me():
    user = _get_live_authenticated_user()
    role = user['role'] if user else session.get('role', 'Viewer')
    return jsonify({
        'ok': True,
        'data': {
            'csrf_token': _ensure_csrf_token(),
            'user': {
                'id': session.get('user_id'),
                'username': session.get('username'),
                'role': role,
                'email': (user['email'] or '') if user else '',
                'mfa_enabled': bool(user['mfa_enabled']) if user else False,
                'permissions': SOC_ROLE_PERMISSIONS.get(role, SOC_ROLE_PERMISSIONS['Viewer'])
            }
        }
    })


import base64
import hmac
import hashlib
import struct
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

def generate_totp_secret(length=16):
    raw = os.urandom(10)
    return base64.b32encode(raw).decode('utf-8').rstrip('=')

def get_totp_token(secret, interval=30, offset=0):
    key = base64.b32decode(secret.upper() + '=' * ((8 - len(secret) % 8) % 8))
    counter = int(time.time() // interval) + offset
    msg = struct.pack('>Q', counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    o = digest[-1] & 0x0F
    token = (struct.unpack('>I', digest[o:o+4])[0] & 0x7FFFFFFF) % 1000000
    return f"{token:06d}"

def verify_totp_step(secret, code, last_step=0, interval=30):
    """Verify TOTP with +/-1 step clock tolerance and replay rejection (ST-BB-004)."""
    if not secret or not code:
        return None
    code = str(code).strip()
    if not code.isdigit() or len(code) != 6:
        return None
    base_step = int(time.time() // interval)
    for off in (-1, 0, 1):
        step = base_step + off
        if step <= (last_step or 0):
            continue
        if hmac.compare_digest(get_totp_token(secret, interval=interval, offset=off), code):
            return step
    return None

def verify_totp(secret, code):
    return verify_totp_step(secret, code, last_step=0) is not None

def generate_qr_svg_data_uri(data: str) -> str:
    """Generate a scannable QR code as a base64 SVG data URI locally (no external API)."""
    from reportlab.graphics.barcode import qr as rl_qr
    widget = rl_qr.QrCodeWidget(data, barLevel='M')
    widget.qr.make()
    count = widget.qr.getModuleCount()
    quiet = 4
    size = count + quiet * 2
    path_parts = [
        f"M{c + quiet},{r + quiet}h1v1h-1z"
        for r in range(count)
        for c in range(count)
        if widget.qr.isDark(r, c)
    ]
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
        f'shape-rendering="crispEdges">'
        f'<rect width="{size}" height="{size}" fill="#ffffff"/>'
        f'<path d="{"".join(path_parts)}" fill="#000000"/>'
        f'</svg>'
    )
    encoded = base64.b64encode(svg.encode('utf-8')).decode('ascii')
    return f"data:image/svg+xml;base64,{encoded}"

def send_otp_email(to_email, username, otp_code):
    import json as _json
    import urllib.request
    import urllib.error

    sender_email = os.environ.get('SMTP_EMAIL', '').strip()
    brevo_key = os.environ.get('BREVO_API_KEY', '').strip()
    resend_key = os.environ.get('RESEND_API_KEY', '').strip()
    app_password = (
        os.environ.get('SMTP_APP_PASSWORD')
        or os.environ.get('SHADOWTRACE_OTP_KEY')
        or ''
    ).replace(' ', '').strip()

    safe_user = html.escape(str(username or ''))
    safe_otp = html.escape(str(otp_code or ''))
    subject = f'ShadowTrace SOC — Verification Code: {safe_otp}'

    html_body = f"""
    <div style="font-family:Inter,Arial,sans-serif;background:#0a0f1e;color:#e2e8f0;padding:24px;border-radius:12px;border:1px solid #1e293b;">
      <h2 style="color:#22d3ee;margin-top:0;">ShadowTrace Security Operations Center</h2>
      <p>Hello <strong>{safe_user}</strong>,</p>
      <p>Your one-time verification code is:</p>
      <div style="font-size:28px;font-weight:700;letter-spacing:6px;color:#22d3ee;background:#0f172a;padding:12px 20px;border-radius:8px;display:inline-block;border:1px solid #334155;">
        {safe_otp}
      </div>
      <p style="font-size:12px;color:#94a3b8;margin-top:16px;">This code expires in 10 minutes. If you did not request this, please contact your SOC Administrator immediately.</p>
      <hr style="border:none;border-top:1px solid #1e293b;margin:20px 0;" />
      <p style="font-size:12px;color:#64748b;margin:0;">
        <strong>ShadowTrace SOC Security Team</strong><br/>
        The Three Bugs Cybersecurity Operations<br/>
        Automated Security Notification
      </p>
    </div>
    """

    # Primary HTTPS delivery for cloud hosts (e.g. Render Free) where outbound SMTP ports 465/587 are blocked
    if brevo_key:
        if not sender_email:
            return False, 'SMTP_EMAIL is required as the verified sender address for Brevo.'
        try:
            payload = _json.dumps({
                'sender': {'name': 'ShadowTrace SOC Security', 'email': sender_email},
                'to': [{'email': to_email, 'name': str(username or '')}],
                'subject': subject,
                'htmlContent': html_body,
            }).encode('utf-8')
            req = urllib.request.Request(
                'https://api.brevo.com/v3/smtp/email',
                data=payload,
                headers={
                    'accept': 'application/json',
                    'content-type': 'application/json',
                    'api-key': brevo_key,
                },
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if 200 <= resp.status < 300:
                    return True, 'OTP sent'
            return False, 'Email API rejected the delivery request.'
        except urllib.error.HTTPError as e:
            err_body = ''
            try:
                err_body = e.read().decode('utf-8', errors='replace')[:300]
            except Exception:
                pass
            app.logger.warning('Brevo API HTTP %s: %s', e.code, err_body)
            low = err_body.lower()
            if 'unrecognised ip' in low or 'unrecognized ip' in low or 'authorized ip' in low or 'ip address' in low:
                return False, 'Brevo blocked this server IP. Disable "Authorized IPs" blocking in Brevo → Security → Authorized IPs.'
            if 'sender' in low or 'not valid' in low or 'verified' in low:
                return False, f'Sender email ({sender_email}) is not verified in Brevo → Senders.'
            if e.code in (401, 403):
                return False, 'Brevo rejected the API key (ensure BREVO_API_KEY starts with xkeysib- from Brevo → SMTP & API → API Keys, and check Authorized IPs).'
            return False, 'Email delivery service returned an error. Please check Render logs.'
        except Exception as e:
            app.logger.warning('Brevo API error: %s', e)
            return False, 'Unable to reach Brevo email API. Please try again later.'

    if resend_key:
        try:
            from_addr = f'ShadowTrace SOC <{sender_email}>' if sender_email else 'ShadowTrace SOC <onboarding@resend.dev>'
            payload = _json.dumps({
                'from': from_addr,
                'to': [to_email],
                'subject': subject,
                'html': html_body,
            }).encode('utf-8')
            req = urllib.request.Request(
                'https://api.resend.com/emails',
                data=payload,
                headers={
                    'Authorization': f'Bearer {resend_key}',
                    'Content-Type': 'application/json',
                },
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if 200 <= resp.status < 300:
                    return True, 'OTP sent'
            return False, 'Email API rejected the delivery request.'
        except urllib.error.HTTPError as e:
            app.logger.warning('Resend API HTTP error: %s', e.code)
            return False, 'Resend API key or sender address error.'
        except Exception as e:
            app.logger.warning('Resend API error: %s', e)
            return False, 'Unable to reach Resend email API. Please try again later.'

    if not sender_email:
        return False, 'SMTP_EMAIL is not configured in .env.'
    if not app_password:
        return False, 'SMTP_APP_PASSWORD is not configured in .env.'

    msg = MIMEMultipart('alternative')
    msg['Subject'] = subject
    msg['From'] = f'ShadowTrace SOC Security <{sender_email}>'
    msg['To'] = to_email
    msg.attach(MIMEText(html_body, 'html'))

    import ssl

    def _smtp_auth_plain(server):
        """Use single AUTH PLAIN so Gmail 535 BadCredentials is not masked as Connection closed."""
        server.user = sender_email
        server.password = app_password
        code, resp = server.auth('PLAIN', server.auth_plain, initial_response_ok=True)
        if code not in (235, 503):
            raise smtplib.SMTPAuthenticationError(code, resp)

    ctx = ssl.create_default_context()

    # Attempt 1: Direct SSL on port 465
    try:
        with smtplib.SMTP_SSL('smtp.gmail.com', 465, timeout=15, context=ctx) as server:
            server.ehlo()
            _smtp_auth_plain(server)
            server.sendmail(sender_email, [to_email], msg.as_string())
        return True, 'OTP sent'
    except smtplib.SMTPAuthenticationError:
        return False, 'Email service authentication failed. Contact your administrator.'
    except Exception:
        pass

    # Attempt 2: Fallback to STARTTLS on port 587
    try:
        with smtplib.SMTP('smtp.gmail.com', 587, timeout=15) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.ehlo()
            _smtp_auth_plain(server)
            server.sendmail(sender_email, [to_email], msg.as_string())
        return True, 'OTP sent'
    except smtplib.SMTPAuthenticationError:
        return False, 'Email service authentication failed. Contact your administrator.'
    except Exception:
        return False, 'Unable to reach email delivery server. Please try again later.'


@app.route('/api/auth/mfa/setup', methods=['POST'])
@login_required
def api_mfa_setup():
    data = request.get_json(silent=True) or {}
    current_password = (data.get('current_password') or '').strip()
    user_id = session.get('user_id')
    username = session.get('username')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT password_hash, totp_secret FROM users WHERE id = ?', (user_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'User not found.'}}), 404
    # Require password re-auth when rotating an already enrolled TOTP secret (ST-BB-008) with throttling
    if row['totp_secret']:
        reauth_key = f"reauth:{request.remote_addr or 'unknown'}:{user_id}"
        allowed, retry_in = check_throttle(reauth_key, window_seconds=900)
        if not allowed:
            conn.close()
            return jsonify({'ok': False, 'error': {'code': 'TOO_MANY_REQUESTS', 'message': f'Too many failed password attempts. Try again in {retry_in} seconds.'}}), 429
        if not current_password or not check_password_hash(row['password_hash'], current_password):
            conn.close()
            if current_password:
                record_failed_attempt(reauth_key, max_attempts=5, lockout_seconds=900, window_seconds=900)
            return jsonify({'ok': False, 'error': {'code': 'REAUTH_REQUIRED', 'message': 'Current password is required to reconfigure Google Authenticator.'}}), 403
        clear_throttle(reauth_key)

    secret = generate_totp_secret()
    # Stage in pending_totp_secret until verified; do not overwrite active totp_secret prematurely (ST-BB-008)
    cursor.execute('UPDATE users SET pending_totp_secret = ? WHERE id = ?', (secret, user_id))
    conn.commit()
    conn.close()
    label = quote(f"ShadowTrace:{username}", safe=':')
    otpauth_uri = f"otpauth://totp/{label}?secret={secret}&issuer=ShadowTrace"
    qr_code = generate_qr_svg_data_uri(otpauth_uri)
    return jsonify({'ok': True, 'data': {'secret': secret, 'otpauth_uri': otpauth_uri, 'qr_code': qr_code}})


@app.route('/api/auth/mfa/verify', methods=['POST'])
@login_required
def api_mfa_verify():
    data = request.get_json(silent=True) or {}
    code = (data.get('code') or '').strip()
    user_id = session.get('user_id')
    client_ip = request.remote_addr or 'unknown'
    mfa_setup_key = f"mfa_setup_verify:{client_ip}:{user_id}"
    allowed, retry_in = check_throttle(mfa_setup_key, window_seconds=900)
    if not allowed:
        return jsonify({'ok': False, 'error': {'code': 'TOO_MANY_REQUESTS', 'message': f'Too many invalid attempts. Try again in {retry_in} seconds.'}}), 429

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT totp_secret, pending_totp_secret, session_version FROM users WHERE id = ?', (user_id,))
    row = cursor.fetchone()
    candidate_secret = (row['pending_totp_secret'] or row['totp_secret']) if row else ''
    matched_step = verify_totp_step(candidate_secret, code, last_step=0) if candidate_secret else None
    if not row or matched_step is None:
        conn.close()
        record_failed_attempt(mfa_setup_key, max_attempts=5, lockout_seconds=900, window_seconds=900)
        return jsonify({'ok': False, 'error': {'code': 'INVALID_MFA', 'message': 'Invalid 6-digit Google Authenticator code.'}}), 400

    new_ver = (row['session_version'] or 1) + 1
    cursor.execute(
        'UPDATE users SET totp_secret = ?, pending_totp_secret = "", mfa_enabled = 1, last_totp_step = ?, session_version = ? WHERE id = ?',
        (candidate_secret, matched_step, new_ver, user_id)
    )
    conn.commit()
    conn.close()
    clear_throttle(mfa_setup_key)
    session['session_version'] = new_ver
    log_security_event('MFA_ENABLED', 'Low', f'User {session.get("username")} enabled Google Authenticator MFA', client_ip)
    return jsonify({'ok': True, 'data': {'mfa_enabled': True}})


@app.route('/api/auth/mfa/email', methods=['POST'])
@login_required
def api_mfa_email():
    data = request.get_json(silent=True) or {}
    email = (data.get('email') or '').strip()
    current_password = (data.get('current_password') or '').strip()
    if not email or len(email) > 120 or not EMAIL_REGEX.match(email):
        return jsonify({'ok': False, 'error': {'code': 'INVALID_EMAIL', 'message': 'Please enter a valid email address.'}}), 400

    user_id = session.get('user_id')
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT password_hash, email FROM users WHERE id = ?', (user_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'User not found.'}}), 404

    existing_email = (row['email'] or '').strip()
    # Require password re-auth when changing an already configured 2FA email (ST-BB-008) with throttling
    if existing_email and existing_email.lower() != email.lower():
        reauth_key = f"reauth:{request.remote_addr or 'unknown'}:{user_id}"
        allowed, retry_in = check_throttle(reauth_key, window_seconds=900)
        if not allowed:
            conn.close()
            return jsonify({'ok': False, 'error': {'code': 'TOO_MANY_REQUESTS', 'message': f'Too many failed password attempts. Try again in {retry_in} seconds.'}}), 429
        if not current_password or not check_password_hash(row['password_hash'], current_password):
            conn.close()
            if current_password:
                record_failed_attempt(reauth_key, max_attempts=5, lockout_seconds=900, window_seconds=900)
            return jsonify({'ok': False, 'error': {'code': 'REAUTH_REQUIRED', 'message': 'Current password is required to update your 2FA email.'}}), 403
        clear_throttle(reauth_key)

    cursor.execute('UPDATE users SET email = ? WHERE id = ?', (email, user_id))
    conn.commit()
    conn.close()
    log_security_event('MFA_EMAIL_UPDATED', 'Low', f'User {session.get("username")} updated 2FA email address', request.remote_addr or 'unknown')
    return jsonify({'ok': True, 'data': {'email': email}})


@app.route('/api/auth/forgot-password/lookup', methods=['POST'])
def api_forgot_password_lookup():
    client_ip = request.remote_addr or 'unknown'
    lookup_key = f"fp_lookup:{client_ip}"
    allowed, retry_in = check_throttle(lookup_key, window_seconds=300)
    if not allowed:
        return jsonify({'ok': False, 'error': {'code': 'TOO_MANY_REQUESTS', 'message': f'Too many lookup attempts. Try again in {retry_in} seconds.'}}), 429
    record_failed_attempt(lookup_key, max_attempts=15, lockout_seconds=300, window_seconds=300)

    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    if not username:
        return jsonify({'ok': False, 'error': {'code': 'MISSING_USER', 'message': 'Please enter a username to search.'}}), 400
    if session.get('user_id') and username != session.get('username'):
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'While logged in, you can only reset your own password.'}}), 403

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT username, email, totp_secret, mfa_enabled FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    conn.close()

    if not user:
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'Account not found or no recovery method available.'}}), 404

    email = user['email'] or ''
    masked_email = mask_email(email)

    return jsonify({
        'ok': True,
        'data': {
            'username': user['username'],
            'has_email': bool(email),
            'masked_email': masked_email,
            'has_totp': bool(user['totp_secret'])
        }
    })


def _ensure_reset_tokens_table(cursor):
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token TEXT UNIQUE NOT NULL,
            method TEXT NOT NULL,
            expires_at DATETIME NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    ''')


@app.route('/api/auth/forgot-password/verify-code', methods=['POST'])
def api_forgot_password_verify_code():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    code = (data.get('code') or '').strip()
    method = (data.get('method') or 'email').strip().lower()

    if not username or not code:
        return jsonify({'ok': False, 'error': {'code': 'MISSING_FIELDS', 'message': 'Username and 6-digit code are required.'}}), 400
    if session.get('user_id') and username != session.get('username'):
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'While logged in, you can only reset your own password.'}}), 403

    client_ip = request.remote_addr or 'unknown'
    verify_key = f"fp_verify:{client_ip}:{username.lower()}"
    verify_user_key = f"fp_verify_user:{username.lower()}"
    for vk in (verify_key, verify_user_key):
        allowed, retry_in = check_throttle(vk, window_seconds=900)
        if not allowed:
            return jsonify({'ok': False, 'error': {'code': 'TOO_MANY_REQUESTS', 'message': f'Too many failed code attempts. Try again in {retry_in} seconds.'}}), 429

    conn = get_db_connection()
    cursor = conn.cursor()
    _ensure_reset_tokens_table(cursor)
    cursor.execute('SELECT id, totp_secret, last_totp_step FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    if not user:
        conn.close()
        record_failed_attempt(verify_key, max_attempts=5, lockout_seconds=900, window_seconds=900)
        return jsonify({'ok': False, 'error': {'code': 'INVALID_CODE', 'message': 'Wrong or expired 6-digit verification code.'}}), 400

    verified = False
    if method == 'totp' and user['totp_secret']:
        last_step = user['last_totp_step'] if 'last_totp_step' in user.keys() else 0
        matched_step = verify_totp_step(user['totp_secret'], code, last_step=last_step)
        if matched_step is not None:
            verified = True
            cursor.execute('UPDATE users SET last_totp_step = ? WHERE id = ?', (matched_step, user['id']))
    elif method == 'email':
        cursor.execute('SELECT id, code, expires_at, attempts FROM otp_codes WHERE user_id = ? AND used = 0 ORDER BY id DESC LIMIT 1', (user['id'],))
        otp_row = cursor.fetchone()
        if otp_row:
            not_expired = datetime.fromisoformat(otp_row['expires_at']) > datetime.utcnow()
            if not_expired and _verify_ephemeral_token(otp_row['code'], code):
                verified = True
                cursor.execute('UPDATE otp_codes SET used = 1 WHERE id = ?', (otp_row['id'],))
            else:
                new_attempts = (otp_row['attempts'] or 0) + 1
                if new_attempts >= 5 or not not_expired:
                    cursor.execute('UPDATE otp_codes SET attempts = ?, used = 1 WHERE id = ?', (new_attempts, otp_row['id']))
                else:
                    cursor.execute('UPDATE otp_codes SET attempts = ? WHERE id = ?', (new_attempts, otp_row['id']))
                conn.commit()

    if not verified:
        conn.close()
        record_failed_attempt(verify_key, max_attempts=5, lockout_seconds=900, window_seconds=900)
        record_failed_attempt(verify_user_key, max_attempts=10, lockout_seconds=900, window_seconds=900)
        return jsonify({'ok': False, 'error': {'code': 'INVALID_CODE', 'message': 'Wrong or expired 6-digit verification code.'}}), 400

    # Issue a verified reset token valid for 15 minutes; store only its HMAC-SHA256 hash in SQLite
    reset_token = secrets.token_urlsafe(32)
    reset_token_hash = _hash_ephemeral_token(reset_token)
    expires_at = datetime.utcnow() + timedelta(minutes=15)
    cursor.execute('UPDATE password_reset_tokens SET used = 1 WHERE user_id = ? AND used = 0', (user['id'],))
    cursor.execute(
        'INSERT INTO password_reset_tokens (user_id, token, method, expires_at, used) VALUES (?, ?, ?, ?, 0)',
        (user['id'], reset_token_hash, method, expires_at.isoformat())
    )
    conn.commit()
    conn.close()

    clear_throttle(verify_key)
    clear_throttle(verify_user_key)

    session['pw_reset_token'] = reset_token
    session['pw_reset_user'] = username

    return jsonify({
        'ok': True,
        'data': {
            'verified': True,
            'reset_token': reset_token,
            'message': 'Code verified! You can now set a new password.'
        }
    })


@app.route('/api/auth/forgot-password/request', methods=['POST'])
def api_forgot_password_request():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    requested_method = (data.get('method') or '').strip().lower()
    if not username:
        return jsonify({'ok': False, 'error': {'code': 'MISSING_USER', 'message': 'Username is required.'}}), 400
    if session.get('user_id') and username != session.get('username'):
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'While logged in, you can only reset your own password.'}}), 403

    client_ip = request.remote_addr or 'unknown'
    req_ip_key = f"fp_req_ip:{client_ip}"
    allowed, retry_in = check_throttle(req_ip_key, window_seconds=300)
    if not allowed:
        return jsonify({'ok': False, 'error': {'code': 'TOO_MANY_REQUESTS', 'message': f'Too many password recovery requests. Try again in {retry_in} seconds.'}}), 429
    record_failed_attempt(req_ip_key, max_attempts=15, lockout_seconds=300, window_seconds=300)

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, username, email, totp_secret, mfa_enabled FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    if not user:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'User not found.'}}), 404

    has_totp = bool(user['totp_secret'])
    has_email = bool(user['email'])

    if requested_method == 'totp':
        conn.close()
        if not has_totp:
            return jsonify({'ok': False, 'error': {'code': 'NO_TOTP', 'message': 'Google Authenticator is not connected to this account.'}}), 400
        return jsonify({'ok': True, 'data': {'method': 'totp', 'message': 'Enter the 6-digit code from your Google Authenticator app.'}})

    if requested_method == 'email' or (not requested_method and has_email):
        if not has_email:
            conn.close()
            return jsonify({'ok': False, 'error': {'code': 'NO_EMAIL', 'message': 'No email address is configured for this account.'}}), 400

        cd_key = f"otp_cd:fp:{user['id']}"
        hr_key = f"otp_hr:fp:{user['id']}:{client_ip}"
        ok_cd, rem_cd = check_throttle(cd_key, window_seconds=60)
        if not ok_cd:
            conn.close()
            return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': f'Please wait {rem_cd}s before requesting another OTP.'}}), 429
        ok_hr, _ = check_throttle(hr_key, window_seconds=3600)
        if not ok_hr:
            conn.close()
            return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': 'Hourly OTP limit reached. Please try again later.'}}), 429

        otp_code = f"{secrets.randbelow(1000000):06d}"
        otp_hash = _hash_ephemeral_token(otp_code)
        expires_at = datetime.utcnow() + timedelta(minutes=10)
        cursor.execute('UPDATE otp_codes SET used = 1 WHERE user_id = ? AND used = 0', (user['id'],))
        cursor.execute('INSERT INTO otp_codes (user_id, code, expires_at, attempts) VALUES (?, ?, ?, 0)', (user['id'], otp_hash, expires_at.isoformat()))
        conn.commit()
        conn.close()

        ok, err_msg = send_otp_email(user['email'], user['username'], otp_code)
        if not ok:
            return jsonify({'ok': False, 'error': {'code': 'EMAIL_FAILED', 'message': f'Could not send OTP email: {err_msg}'}}), 500

        record_failed_attempt(cd_key, max_attempts=1, lockout_seconds=60, window_seconds=60)
        record_failed_attempt(hr_key, max_attempts=5, lockout_seconds=3600, window_seconds=3600)
        masked_email = mask_email(user['email'])

        return jsonify({'ok': True, 'data': {'method': 'email', 'masked_email': masked_email, 'message': f'Sent at {masked_email} — check inbox/spam.'}})

    conn.close()
    if has_totp:
        return jsonify({'ok': True, 'data': {'method': 'totp', 'message': 'Enter the 6-digit code from your Google Authenticator app.'}})

    return jsonify({'ok': False, 'error': {'code': 'NO_RECOVERY', 'message': 'Neither Google Authenticator nor an email address is configured for this account. Contact your SOC Admin.'}}), 400


@app.route('/api/auth/forgot-password/reset', methods=['POST'])
def api_forgot_password_reset():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    reset_token = (data.get('reset_token') or '').strip()
    if not reset_token and session.get('pw_reset_user') == username:
        reset_token = (session.get('pw_reset_token') or '').strip()
    new_password = data.get('new_password') or ''

    if session.get('user_id') and username != session.get('username'):
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'While logged in, you can only reset your own password.'}}), 403

    valid, msg = validate_password_policy(new_password)
    if not valid:
        return jsonify({'ok': False, 'error': {'code': 'WEAK_PASSWORD', 'message': msg}}), 400

    client_ip = request.remote_addr or 'unknown'
    reset_key = f"fp_reset:{client_ip}:{username.lower()}"
    allowed, retry_in = check_throttle(reset_key, window_seconds=900)
    if not allowed:
        return jsonify({'ok': False, 'error': {'code': 'TOO_MANY_REQUESTS', 'message': f'Too many reset attempts. Try again in {retry_in} seconds.'}}), 429

    if not reset_token:
        return jsonify({'ok': False, 'error': {'code': 'INVALID_CODE', 'message': 'Verification session expired or invalid. Please verify again.'}}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    _ensure_reset_tokens_table(cursor)
    cursor.execute('SELECT id, password_hash, session_version FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    if not user:
        conn.close()
        record_failed_attempt(reset_key, max_attempts=5, lockout_seconds=900, window_seconds=900)
        return jsonify({'ok': False, 'error': {'code': 'INVALID_CODE', 'message': 'Verification session expired or invalid. Please verify again.'}}), 400

    reset_token_hash = _hash_ephemeral_token(reset_token)
    cursor.execute(
        'SELECT id, method, expires_at FROM password_reset_tokens WHERE user_id = ? AND token = ? AND used = 0 ORDER BY id DESC LIMIT 1',
        (user['id'], reset_token_hash)
    )
    tok_row = cursor.fetchone()
    if not tok_row or datetime.fromisoformat(tok_row['expires_at']) <= datetime.utcnow():
        conn.close()
        record_failed_attempt(reset_key, max_attempts=5, lockout_seconds=900, window_seconds=900)
        return jsonify({'ok': False, 'error': {'code': 'INVALID_CODE', 'message': 'Verification session expired or invalid. Please verify again.'}}), 400
    clear_throttle(reset_key)

    # Check last 5 passwords (current + last 4 in history)
    if check_password_hash(user['password_hash'], new_password):
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'PASSWORD_REUSED', 'message': 'This password was already used and is in your last 5 passwords. Please choose a different password.'}}), 400

    cursor.execute('SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT 4', (user['id'],))
    for hist in cursor.fetchall():
        if check_password_hash(hist['password_hash'], new_password):
            conn.close()
            return jsonify({'ok': False, 'error': {'code': 'PASSWORD_REUSED', 'message': 'This password was already used and is in your last 5 passwords. Please choose a different password.'}}), 400

    # Record old password in history, update password, and bump session_version to revoke active sessions (ST-BB-005)
    new_ver = (user['session_version'] if 'session_version' in user.keys() else 1) + 1
    cursor.execute('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', (user['id'], user['password_hash']))
    cursor.execute('UPDATE users SET password_hash = ?, session_version = ? WHERE id = ?', (generate_password_hash(new_password), new_ver, user['id']))
    cursor.execute('UPDATE password_reset_tokens SET used = 1 WHERE id = ?', (tok_row['id'],))
    conn.commit()
    conn.close()

    session.clear()
    log_security_event('PASSWORD_RESET_MFA', 'Medium', f'Password reset via {tok_row["method"].upper()} for {username}', request.remote_addr or 'unknown')
    return jsonify({'ok': True, 'data': {'message': 'Password reset successfully. You can now log in.'}})


@app.route('/api/users', methods=['GET'])
@role_required(ADMIN_ROLES)
def api_list_users():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, username, role, email, mfa_enabled, created_at FROM users ORDER BY id ASC')
    users = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify({'ok': True, 'data': users})


@app.route('/api/users', methods=['POST'])
@role_required(ADMIN_ROLES)
def api_create_user():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    role = (data.get('role') or 'Analyst').strip()
    email = (data.get('email') or '').strip()

    ok_u, u_msg = validate_username_format(username)
    if not ok_u:
        return jsonify({'ok': False, 'error': {'code': 'INVALID_USERNAME', 'message': u_msg}}), 400
    if role not in SOC_ROLE_PERMISSIONS:
        return jsonify({'ok': False, 'error': {'code': 'INVALID_ROLE', 'message': 'Role must be Admin, Analyst, or Viewer.'}}), 400

    valid, msg = validate_password_policy(password)
    if not valid:
        return jsonify({'ok': False, 'error': {'code': 'WEAK_PASSWORD', 'message': msg}}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
    if cursor.fetchone():
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'DUPLICATE_USER', 'message': f'Username "{username}" already exists.'}}), 409

    pw_hash = generate_password_hash(password)
    cursor.execute('INSERT INTO users (username, password_hash, role, email) VALUES (?, ?, ?, ?)', (username, pw_hash, role, email))
    new_id = cursor.lastrowid
    conn.commit()
    conn.close()

    client_ip = request.remote_addr or 'unknown'
    log_security_event('USER_CREATED', 'Medium', f'Admin {session.get("username")} created user {username} with role {role}', client_ip)
    return jsonify({'ok': True, 'data': {'id': new_id, 'username': username, 'role': role}}), 201


@app.route('/api/users/<int:user_id>', methods=['PATCH'])
@role_required(ADMIN_ROLES)
def api_update_user_role(user_id):
    data = request.get_json(silent=True) or {}
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, username, role, email, session_version FROM users WHERE id = ?', (user_id,))
    target = cursor.fetchone()
    if not target:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'User not found.'}}), 404

    new_username = (data.get('username') if 'username' in data else target['username']).strip()
    new_email = (data.get('email') if 'email' in data else (target['email'] or '')).strip()
    new_role = (data.get('role') if 'role' in data else target['role']).strip()

    ok_u, u_msg = validate_username_format(new_username)
    if not ok_u:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'INVALID_USERNAME', 'message': u_msg}}), 400
    if new_role not in SOC_ROLE_PERMISSIONS:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'INVALID_ROLE', 'message': 'Role must be Admin, Analyst, or Viewer.'}}), 400
    if user_id == session.get('user_id') and new_role not in ADMIN_ROLES:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'SELF_DEMOTE_BLOCKED', 'message': 'You cannot demote your own active Admin account.'}}), 400

    cursor.execute('SELECT id FROM users WHERE username = ? AND id != ?', (new_username, user_id))
    if cursor.fetchone():
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'DUPLICATE_USER', 'message': f'Username "{new_username}" is already taken.'}}), 409

    # Bump session_version if role changed so demoted users lose elevated sessions immediately (ST-BB-005)
    new_ver = (target['session_version'] or 1) + (1 if new_role != target['role'] else 0)
    cursor.execute('UPDATE users SET username = ?, email = ?, role = ?, session_version = ? WHERE id = ?', (new_username, new_email, new_role, new_ver, user_id))
    conn.commit()
    conn.close()

    if user_id == session.get('user_id'):
        session['username'] = new_username
        session['session_version'] = new_ver

    client_ip = request.remote_addr or 'unknown'
    log_security_event('USER_UPDATED', 'Medium', f'Admin {session.get("username")} updated user {new_username} (Role: {new_role})', client_ip)
    return jsonify({'ok': True, 'data': {'id': user_id, 'username': new_username, 'email': new_email, 'role': new_role}})


@app.route('/api/users/<int:user_id>', methods=['DELETE'])
@role_required(['Admin', 'Administrator'])
def api_delete_user(user_id):
    if user_id == session.get('user_id'):
        return jsonify({'ok': False, 'error': {'code': 'SELF_DELETE_BLOCKED', 'message': 'You cannot delete your own active account.'}}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT username, role FROM users WHERE id = ?', (user_id,))
    target = cursor.fetchone()
    if not target:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'User not found.'}}), 404

    cursor.execute('DELETE FROM users WHERE id = ?', (user_id,))
    conn.commit()
    conn.close()

    client_ip = request.remote_addr or 'unknown'
    log_security_event('USER_DELETED', 'High', f'Admin {session.get("username")} deleted user {target["username"]} ({target["role"]})', client_ip)
    return jsonify({'ok': True, 'data': {'deleted_id': user_id}})

@app.route('/api/stats', methods=['GET'])
def get_stats():
    run_id_param = request.args.get('run_id')
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Get specified or latest run
    if run_id_param:
        cursor.execute('SELECT * FROM analysis_runs WHERE id = ?', (run_id_param,))
    else:
        cursor.execute('SELECT * FROM analysis_runs ORDER BY id DESC LIMIT 1')
    run = cursor.fetchone()
    
    if not run:
        conn.close()
        return jsonify({
            'has_data': False,
            'total_events': 0,
            'suspicious_events': 0,
            'critical_alerts': 0,
            'last_status': 'No Analysis Performed',
            'severity_breakdown': {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0},
            'events_over_time': {},
            'normal_vs_suspicious': {'Normal': 0, 'Suspicious': 0},
            'recent_activity': []
        })
    
    run_id = run['id']
    
    cursor.execute('SELECT COUNT(*) FROM log_events WHERE run_id = ?', (run_id,))
    total_events = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM log_events WHERE run_id = ? AND severity IN ('Critical', 'High', 'Medium')", (run_id,))
    suspicious_events = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM log_events WHERE run_id = ? AND severity = 'Critical'", (run_id,))
    critical_alerts = cursor.fetchone()[0]
    
    # Severity breakdown
    cursor.execute("SELECT severity, COUNT(*) as count FROM log_events WHERE run_id = ? GROUP BY severity", (run_id,))
    sev_rows = cursor.fetchall()
    severity_breakdown = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
    for row in sev_rows:
        if row['severity'] in severity_breakdown:
            severity_breakdown[row['severity']] = row['count']
            
    normal_count = total_events - suspicious_events
    normal_vs_suspicious = {'Normal': normal_count, 'Suspicious': suspicious_events}
    
    # Events over time
    cursor.execute("SELECT substr(COALESCE(normalized_timestamp, timestamp), 1, 13) as time_slot, COUNT(*) as count FROM log_events WHERE run_id = ? GROUP BY time_slot ORDER BY time_slot", (run_id,))
    time_rows = cursor.fetchall()
    events_over_time = {row['time_slot']: row['count'] for row in time_rows}
    
    # Recent activity
    cursor.execute("SELECT timestamp, source_ip, event_type, severity, detection_reason FROM log_events WHERE run_id = ? ORDER BY id DESC LIMIT 10", (run_id,))
    recent_rows = cursor.fetchall()
    recent_activity = [dict(row) for row in recent_rows]
    
    conn.close()
    
    return jsonify({
        'has_data': total_events > 0,
        'total_events': total_events,
        'suspicious_events': suspicious_events,
        'critical_alerts': critical_alerts,
        'last_status': run['status'],
        'filename': run['filename'],
        'severity_breakdown': severity_breakdown,
        'events_over_time': events_over_time,
        'normal_vs_suspicious': normal_vs_suspicious,
        'recent_activity': recent_activity
    })

@app.route('/api/logs', methods=['GET'])
def get_logs():
    search = request.args.get('search', '').strip()
    severity = request.args.get('severity', '').strip()
    page = max(1, request.args.get('page', 1, type=int) or 1)
    per_page = max(1, min(200, request.args.get('per_page', 50, type=int) or 50))
    run_id_param = request.args.get('run_id', type=int)
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    if run_id_param:
        cursor.execute('SELECT id FROM analysis_runs WHERE id = ?', (run_id_param,))
    else:
        cursor.execute('SELECT id FROM analysis_runs ORDER BY id DESC LIMIT 1')
    run = cursor.fetchone()
    if not run:
        conn.close()
        return jsonify({'logs': [], 'total': 0, 'page': page, 'per_page': per_page})
        
    run_id = run['id']
    
    query = 'SELECT * FROM log_events WHERE run_id = ?'
    params = [run_id]
    
    if search:
        query += ' AND (source_ip LIKE ? OR event_type LIKE ? OR username LIKE ? OR status LIKE ?)'
        term = f'%{search}%'
        params.extend([term, term, term, term])
        
    if severity and severity != 'All':
        query += ' AND severity = ?'
        params.append(severity)
        
    count_query = f'SELECT COUNT(*) FROM ({query})'
    cursor.execute(count_query, params)
    total_matching = cursor.fetchone()[0]
    
    query += ' ORDER BY id DESC LIMIT ? OFFSET ?'
    offset = (page - 1) * per_page
    params.extend([per_page, offset])
    
    cursor.execute(query, params)
    rows = cursor.fetchall()
    logs = [dict(row) for row in rows]
    
    conn.close()
    return jsonify({
        'logs': logs,
        'total': total_matching,
        'page': page,
        'per_page': per_page
    })

@app.route('/api/detections', methods=['GET'])
def get_detections():
    search = request.args.get('search', '').strip()
    severity = request.args.get('severity', '').strip()
    run_id_param = request.args.get('run_id')
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    if run_id_param:
        cursor.execute('SELECT id FROM analysis_runs WHERE id = ?', (run_id_param,))
    else:
        cursor.execute('SELECT id FROM analysis_runs ORDER BY id DESC LIMIT 1')
    run = cursor.fetchone()
    if not run:
        conn.close()
        return jsonify({'detections': []})
        
    run_id = run['id']
    query = 'SELECT * FROM detections WHERE run_id = ?'
    params = [run_id]
    
    if search:
        query += ' AND (source_ip LIKE ? OR rule_triggered LIKE ? OR evidence LIKE ?)'
        term = f'%{search}%'
        params.extend([term, term, term])
        
    if severity and severity != 'All':
        query += ' AND severity = ?'
        params.append(severity)
        
    query += ' ORDER BY id DESC'
    cursor.execute(query, params)
    rows = cursor.fetchall()
    detections = [dict(row) for row in rows]
    
    conn.close()
    return jsonify({'detections': detections})

# ==========================================
# MEMBER 3 API ENDPOINTS (PRD §3)
# ==========================================

@app.route('/api/investigations/<int:investigation_id>/analyze', methods=['POST'])
@role_required(ANALYST_ROLES)
def run_investigation_analysis(investigation_id):
    client_ip = request.remote_addr or 'unknown'
    if not check_rate_limit(f"{client_ip}:analyze", limit_seconds=0.05):
        return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': 'Too many rapid analysis requests.'}}), 429

    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Get latest analysis run or events for this investigation
    cursor.execute('SELECT * FROM analysis_runs WHERE investigation_id = ? ORDER BY id DESC LIMIT 1', (investigation_id,))
    run = cursor.fetchone()
    
    if not run:
        # Fallback to absolute latest run if no investigation-specific run exists
        cursor.execute('SELECT * FROM analysis_runs ORDER BY id DESC LIMIT 1')
        run = cursor.fetchone()
        
    if not run:
        conn.close()
        return jsonify({'ok': False, 'error': 'No events found to analyze for this investigation.'}), 404
        
    run_id = run['id']
    cursor.execute('SELECT * FROM log_events WHERE run_id = ?', (run_id,))
    rows = cursor.fetchall()
    records = [dict(r) for r in rows]
    
    if not records:
        conn.close()
        return jsonify({'ok': False, 'error': 'No valid log records found for analysis.'}), 400
        
    analysis_result = analyze_records(records)
    findings = analysis_result['findings']
    
    # Store new analysis run
    cursor.execute('''
        INSERT INTO analysis_runs (investigation_id, filename, total_records, valid_records, invalid_records, suspicious_count, rules_evaluated, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (investigation_id, run['filename'], len(records), len(records), 0, analysis_result['suspicious_count'], 3, 'Completed'))
    new_run_id = cursor.lastrowid
    
    # Map event IDs
    event_id_map = [r['id'] for r in rows]
    
    for find in findings:
        cursor.execute('''
            INSERT INTO findings (investigation_id, analysis_run_id, rule_id, rule_name, description, severity, status, detected_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (investigation_id, new_run_id, find['rule_id'], find['rule_name'], find['description'], find['severity'], find['status'], find['detected_at']))
        finding_id = cursor.lastrowid
        
        for evt_idx in find.get('supporting_event_ids', []):
            if 1 <= evt_idx <= len(event_id_map):
                real_event_id = event_id_map[evt_idx - 1]
                cursor.execute('INSERT INTO finding_events (finding_id, event_id) VALUES (?, ?)', (finding_id, real_event_id))
                
    conn.commit()
    conn.close()
    
    return jsonify({
        'ok': True,
        'data': {
            'analysis_run_id': new_run_id,
            'investigation_id': investigation_id,
            'events_analyzed': len(records),
            'rules_evaluated': 3,
            'findings_generated': len(findings),
            'status': 'Completed'
        }
    })

@app.route('/api/investigations/<int:investigation_id>/analysis-runs', methods=['GET'])
def get_analysis_runs(investigation_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM analysis_runs WHERE investigation_id = ? ORDER BY id DESC', (investigation_id,))
    rows = cursor.fetchall()
    runs = [dict(r) for r in rows]
    conn.close()
    return jsonify({'ok': True, 'data': runs})

@app.route('/api/investigations/<int:investigation_id>/findings', methods=['GET'])
def get_investigation_findings(investigation_id):
    severity = request.args.get('severity', '').strip()
    status = request.args.get('status', '').strip()
    rule = request.args.get('rule', '').strip()
    run_id = request.args.get('run_id', type=int)

    conn = get_db_connection()
    cursor = conn.cursor()

    if not run_id:
        cursor.execute('SELECT id FROM analysis_runs WHERE investigation_id = ? ORDER BY id DESC LIMIT 1', (investigation_id,))
        latest_run = cursor.fetchone()
        if latest_run:
            run_id = latest_run['id']

    query = 'SELECT * FROM findings WHERE investigation_id = ?'
    params = [investigation_id]

    if run_id:
        query += ' AND analysis_run_id = ?'
        params.append(run_id)
    
    if severity and severity != 'All':
        query += ' AND severity = ?'
        params.append(severity)
    if status and status != 'All':
        query += ' AND status = ?'
        params.append(status)
    if rule:
        query += ' AND (rule_id = ? OR rule_name LIKE ?)'
        params.extend([rule, f'%{rule}%'])
        
    query += ' ORDER BY id DESC'
    cursor.execute(query, params)
    rows = cursor.fetchall()
    findings = []
    for r in rows:
        f = dict(r)
        # Get supporting event IDs and source IP
        cursor.execute('''
            SELECT fe.event_id, le.source_ip 
            FROM finding_events fe 
            LEFT JOIN log_events le ON fe.event_id = le.id 
            WHERE fe.finding_id = ?
        ''', (f['id'],))
        ev_rows = cursor.fetchall()
        f['supporting_event_ids'] = [e['event_id'] for e in ev_rows]
        source_ips = [e['source_ip'] for e in ev_rows if e['source_ip']]
        f['source_ip'] = source_ips[0] if source_ips else '—'
        findings.append(f)
        
    conn.close()
    return jsonify({'ok': True, 'data': findings})

@app.route('/api/findings/<int:finding_id>', methods=['GET'])
def get_finding_details(finding_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM findings WHERE id = ?', (finding_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({'ok': False, 'error': 'Finding not found'}), 404
    if not _can_access_investigation_id(cursor, row['investigation_id']):
        conn.close()
        return jsonify({'ok': False, 'error': 'Access denied to this finding.'}), 403
        
    finding = dict(row)
    
    # Get supporting events
    cursor.execute('''
        SELECT e.* FROM log_events e
        JOIN finding_events fe ON e.id = fe.event_id
        WHERE fe.finding_id = ?
    ''', (finding_id,))
    finding['supporting_events'] = [dict(e) for e in cursor.fetchall()]
    finding['supporting_event_ids'] = [e['id'] for e in finding['supporting_events']]
    
    # Get notes
    cursor.execute('SELECT * FROM finding_notes WHERE finding_id = ? ORDER BY id DESC', (finding_id,))
    finding['notes'] = [dict(n) for n in cursor.fetchall()]
    
    conn.close()
    return jsonify({'ok': True, 'data': finding})

@app.route('/api/findings/<int:finding_id>/status', methods=['PATCH'])
@role_required(ANALYST_ROLES)
def update_finding_status(finding_id):
    data = request.get_json(silent=True) or {}
    new_status = data.get('status', '').strip()
    
    valid_statuses = ['New', 'Under Review', 'Resolved', 'False Positive']
    if new_status not in valid_statuses:
        return jsonify({'ok': False, 'error': f'Invalid status. Must be one of {valid_statuses}'}), 400
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM findings WHERE id = ?', (finding_id,))
    finding_row = cursor.fetchone()
    if not finding_row:
        conn.close()
        return jsonify({'ok': False, 'error': 'Finding not found'}), 404
    if not _can_access_investigation_id(cursor, finding_row['investigation_id']):
        conn.close()
        return jsonify({'ok': False, 'error': 'Access denied to this finding.'}), 403
        
    cursor.execute('UPDATE findings SET status = ? WHERE id = ?', (new_status, finding_id))
    conn.commit()
    conn.close()
    
    return jsonify({'ok': True, 'data': {'id': finding_id, 'status': new_status}})

@app.route('/api/findings/<int:finding_id>/notes', methods=['POST'])
@role_required(ANALYST_ROLES)
def add_finding_note(finding_id):
    data = request.get_json(silent=True) or {}
    note_text = (data.get('note_text') or '').strip()
    if len(note_text) > 2000:
        return jsonify({'ok': False, 'error': 'Note text cannot exceed 2000 characters.'}), 400
    
    if not note_text:
        return jsonify({'ok': False, 'error': 'Note text cannot be empty.'}), 400
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM findings WHERE id = ?', (finding_id,))
    finding_row = cursor.fetchone()
    if not finding_row:
        conn.close()
        return jsonify({'ok': False, 'error': 'Finding not found'}), 404
    if not _can_access_investigation_id(cursor, finding_row['investigation_id']):
        conn.close()
        return jsonify({'ok': False, 'error': 'Access denied to this finding.'}), 403
        
    cursor.execute('INSERT INTO finding_notes (finding_id, note_text) VALUES (?, ?)', (finding_id, note_text))
    note_id = cursor.lastrowid
    conn.commit()
    
    cursor.execute('SELECT * FROM finding_notes WHERE id = ?', (note_id,))
    note = dict(cursor.fetchone())
    conn.close()
    
    return jsonify({'ok': True, 'data': note})

# ==========================================
# FILE UPLOAD & SAMPLE ENDPOINTS
# ==========================================

@app.route('/api/upload', methods=['POST'])
@role_required(ANALYST_ROLES)
def upload_file():
    client_ip = request.remote_addr or 'unknown'
    if not check_rate_limit(f"{client_ip}:upload", limit_seconds=1.0):
        return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': 'Too many rapid upload requests.'}}), 429

    if 'file' not in request.files:
        return jsonify({'error': 'No file part in the request.'}), 400
        
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected.'}), 400
        
    if not allowed_file(file.filename):
        return jsonify({'error': 'Invalid file format. Only .csv files are permitted.'}), 400
        
    stored_path = None
    try:
        # Secure file storage outside public static/ with safe UUID filename (SECURITY-4 Section 2)
        stored_name = safe_filename(file.filename)
        target_path = os.path.join(cfg.UPLOAD_FOLDER, stored_name)

        # Path traversal verification via os.path.commonpath (ST-BB-018)
        if not is_within_directory(cfg.UPLOAD_FOLDER, target_path):
            return jsonify({'error': 'Invalid file destination path detected.'}), 400

        # Stream-save evidence file to disk (supports large datasets without OOM)
        file.save(target_path)
        stored_path = target_path
        file_size = os.path.getsize(target_path)
        if file_size == 0:
            os.remove(target_path)
            return jsonify({'error': 'Uploaded file is empty.'}), 400
        if file_size > cfg.MAX_CONTENT_LENGTH:
            os.remove(target_path)
            return jsonify({'error': f'File exceeds maximum upload size limit ({cfg.MAX_CONTENT_LENGTH // (1024 * 1024)}MB).'}), 400

        # Calculate SHA-256 evidence integrity hash in 1MB chunks
        sha256_hasher = hashlib.sha256()
        with open(target_path, 'rb') as f_hash:
            for chunk in iter(lambda: f_hash.read(1024 * 1024), b''):
                sha256_hasher.update(chunk)
        sha256_hash = sha256_hasher.hexdigest()

        # Parse CSV content safely via streaming (capped at 10,000 rows for fast analysis)
        with open(target_path, 'r', encoding='utf-8', errors='replace', newline='') as f_csv:
            parsed = process_csv_content(f_csv, max_rows=10000)
        valid_records = parsed['valid_records']
        total_records = parsed['total']
        invalid_count = parsed['invalid_count']
        
        if not valid_records:
            if stored_path and os.path.exists(stored_path):
                os.remove(stored_path)
            return jsonify({'error': 'No valid log records found in the uploaded CSV file.'}), 400
            
        analysis_result = analyze_records(valid_records)
        final_records = analysis_result['records']
        detections = analysis_result['detections']
        findings = analysis_result['findings']
        suspicious_count = analysis_result['suspicious_count']
        
        # Save to SQLite with transaction safety
        investigation_id = 1
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO analysis_runs (investigation_id, filename, total_records, valid_records, invalid_records, suspicious_count, status, sha256_hash, stored_filename, rules_evaluated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (investigation_id, os.path.basename(file.filename), total_records, len(final_records), invalid_count, suspicious_count, 'Completed', sha256_hash, stored_name, 3))
        run_id = cursor.lastrowid
        
        # Record in evidence integrity table
        cursor.execute('''
            INSERT INTO evidence (run_id, original_filename, stored_filename, file_path, file_size, sha256_hash, verification_status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (run_id, os.path.basename(file.filename), stored_name, target_path, file_size, sha256_hash, 'Verified'))

        
        event_id_map = []
        for rec in final_records:
            cursor.execute('''
                INSERT INTO log_events (run_id, timestamp, normalized_timestamp, source_ip, event_type, username, status, severity, detection_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (run_id, rec['timestamp'], rec['normalized_timestamp'], rec['source_ip'], rec['event_type'], rec['username'], rec['status'], rec['severity'], rec['detection_reason']))
            event_id_map.append(cursor.lastrowid)
            
        for det in detections:
            cursor.execute('''
                INSERT INTO detections (run_id, timestamp, source_ip, rule_triggered, severity, evidence, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (run_id, det['timestamp'], det['source_ip'], det['rule_triggered'], det['severity'], det['evidence'], det['status']))
            
        # Audit logs: EVIDENCE_UPLOADED & CSV_PROCESSED
        cursor.execute('''
            INSERT INTO audit_trail (run_id, action_type, description, related_record_type, related_record_id)
            VALUES (?, ?, ?, ?, ?)
        ''', (run_id, 'EVIDENCE_UPLOADED', f'Evidence file stored securely: {os.path.basename(file.filename)} (SHA256: {sha256_hash[:16]}...)', 'evidence', run_id))

        cursor.execute('''
            INSERT INTO audit_trail (run_id, action_type, description, related_record_type, related_record_id)
            VALUES (?, ?, ?, ?, ?)
        ''', (run_id, 'CSV_PROCESSED', f'Processed {total_records} rows ({len(final_records)} valid, {invalid_count} invalid)', 'analysis_runs', run_id))

            
        for find in findings:
            cursor.execute('''
                INSERT INTO findings (investigation_id, analysis_run_id, rule_id, rule_name, description, severity, status, detected_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (investigation_id, run_id, find['rule_id'], find['rule_name'], find['description'], find['severity'], find['status'], find['detected_at']))
            finding_id = cursor.lastrowid
            
            for evt_idx in find.get('supporting_event_ids', []):
                if 1 <= evt_idx <= len(event_id_map):
                    real_event_id = event_id_map[evt_idx - 1]
                    cursor.execute('INSERT INTO finding_events (finding_id, event_id) VALUES (?, ?)', (finding_id, real_event_id))
            
        conn.commit()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': 'Evidence stored securely and log analysis completed successfully.',
            'sha256': sha256_hash,
            'stats': {
                'total': total_records,
                'valid': len(final_records),
                'invalid': invalid_count,
                'suspicious': suspicious_count
            }
        })
        
    except Exception as e:
        # Atomic cleanup on error: prevent orphaned files (SECURITY-4 Section 2.2)
        if stored_path and os.path.exists(stored_path):
            try:
                os.remove(stored_path)
            except Exception:
                pass
        app.logger.exception('CSV upload failed: %s', e)
        return jsonify({'error': 'Unable to process the uploaded CSV file.'}), 400

@app.route('/api/simulate/scenarios', methods=['GET'])
def api_simulate_scenarios():
    return jsonify({'ok': True, 'data': SCENARIOS})


@app.route('/api/simulate', methods=['POST'])
@role_required(ANALYST_ROLES)
def api_simulate():
    client_ip = request.remote_addr or 'unknown'
    if not check_rate_limit(f"{client_ip}:simulate", limit_seconds=1.0):
        return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': 'Too many rapid requests.'}}), 429

    data = request.get_json(silent=True) or {}
    scenario = (data.get('scenario') or 'mixed').strip()
    event_count = data.get('count')
    if event_count is not None:
        try:
            event_count = max(20, min(500, int(event_count)))
        except (TypeError, ValueError):
            event_count = None

    try:
        raw_bytes, filename, sim_meta = generate_simulation_csv(scenario=scenario, event_count=event_count)

        upload_dir = cfg.UPLOAD_FOLDER if hasattr(cfg, 'UPLOAD_FOLDER') else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
        os.makedirs(upload_dir, exist_ok=True)
        file_path = os.path.join(upload_dir, filename)
        with open(file_path, 'wb') as f:
            f.write(raw_bytes)

        sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
        stream = io.StringIO(raw_bytes.decode('utf-8', errors='replace'))
        parsed = process_csv_content(stream)

        valid_records = parsed['valid_records']
        total_records = parsed['total']
        invalid_count = parsed['invalid_count']

        analysis_result = analyze_records(valid_records)
        final_records = analysis_result['records']
        detections = analysis_result['detections']
        findings = analysis_result['findings']
        suspicious_count = analysis_result['suspicious_count']

        investigation_id = 1
        conn = get_db_connection()
        cursor = conn.cursor()

        display_name = f"{filename} (Live Sim)"
        cursor.execute('''
            INSERT INTO analysis_runs (investigation_id, filename, total_records, valid_records, invalid_records, suspicious_count, status, sha256_hash, stored_filename, rules_evaluated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (investigation_id, display_name, total_records, len(final_records), invalid_count, suspicious_count, 'Completed', sha256_hash, filename, 3))
        run_id = cursor.lastrowid

        cursor.execute('''
            INSERT INTO evidence (run_id, original_filename, stored_filename, file_path, file_size, sha256_hash, verification_status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (run_id, display_name, filename, file_path, len(raw_bytes), sha256_hash, 'Verified'))

        event_id_map = []
        for rec in final_records:
            cursor.execute('''
                INSERT INTO log_events (run_id, timestamp, normalized_timestamp, source_ip, event_type, username, status, severity, detection_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (run_id, rec['timestamp'], rec['normalized_timestamp'], rec['source_ip'], rec['event_type'], rec['username'], rec['status'], rec['severity'], rec['detection_reason']))
            event_id_map.append(cursor.lastrowid)

        for det in detections:
            cursor.execute('''
                INSERT INTO detections (run_id, timestamp, source_ip, rule_triggered, severity, evidence, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (run_id, det['timestamp'], det['source_ip'], det['rule_triggered'], det['severity'], det['evidence'], det['status']))

        cursor.execute('''
            INSERT INTO audit_trail (run_id, action_type, description, related_record_type, related_record_id)
            VALUES (?, ?, ?, ?, ?)
        ''', (run_id, 'CSV_PROCESSED', f"Real-time simulation ({sim_meta['scenario_name']}) generated and analyzed.", 'analysis_runs', run_id))

        for find in findings:
            cursor.execute('''
                INSERT INTO findings (investigation_id, analysis_run_id, rule_id, rule_name, description, severity, status, detected_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (investigation_id, run_id, find['rule_id'], find['rule_name'], find['description'], find['severity'], find['status'], find['detected_at']))
            finding_id = cursor.lastrowid

            for evt_idx in find.get('supporting_event_ids', []):
                if 1 <= evt_idx <= len(event_id_map):
                    real_event_id = event_id_map[evt_idx - 1]
                    cursor.execute('INSERT INTO finding_events (finding_id, event_id) VALUES (?, ?)', (finding_id, real_event_id))

        conn.commit()
        conn.close()

        return jsonify({
            'success': True,
            'message': f"Live simulation ({sim_meta['scenario_name']}) generated and analyzed.",
            'sha256': sha256_hash,
            'run_id': run_id,
            'simulation': sim_meta,
            'stats': {
                'total': total_records,
                'valid': len(final_records),
                'invalid': invalid_count,
                'suspicious': suspicious_count
            }
        })
    except Exception as e:
        app.logger.exception('Simulation failed: %s', e)
        return jsonify({'error': 'Simulation could not be completed.'}), 400


@app.route('/api/load-sample', methods=['POST'])
@role_required(ANALYST_ROLES)
def load_sample():
    return api_simulate()

@app.route('/api/investigations', methods=['GET'])
@login_required
def get_investigations():
    search = request.args.get('search', '').strip()
    status = request.args.get('status', '').strip()
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    query = 'SELECT * FROM investigations WHERE 1=1'
    params = []
    
    if search:
        query += ' AND (title LIKE ? OR investigation_uid LIKE ?)'
        term = f'%{search}%'
        params.extend([term, term])
        
    if status and status != 'All':
        query += ' AND status = ?'
        params.append(status)
        
    query += ' ORDER BY id DESC'
    cursor.execute(query, params)
    rows = cursor.fetchall()
    
    investigations = []
    for row in rows:
        if not _can_access_investigation(row):
            continue
        inv = dict(row)
        # Get evidence count
        cursor.execute('SELECT COUNT(*) FROM evidence_files WHERE investigation_id = ?', (inv['id'],))
        inv['evidence_count'] = cursor.fetchone()[0]
        
        # Get findings count via analysis_runs
        cursor.execute('''
            SELECT COUNT(d.id) FROM detections d 
            JOIN analysis_runs ar ON d.run_id = ar.id 
            WHERE ar.investigation_id = ?
        ''', (inv['id'],))
        inv['findings_count'] = cursor.fetchone()[0]
        
        investigations.append(inv)
        
    conn.close()
    return jsonify({
        'ok': True,
        'data': {
            'investigations': investigations
        }
    })

@app.route('/api/investigations', methods=['POST'])
@role_required(ANALYST_ROLES)
def create_investigation():
    data = request.get_json(silent=True) or {}
    title = (data.get('title') or '').strip()
    description = (data.get('description') or '').strip()
    status = (data.get('status') or 'Open').strip()
    user_id = session.get('user_id')
    
    if not title:
        return jsonify({
            'ok': False,
            'error': {
                'code': 'INVALID_REQUEST',
                'message': 'Investigation title is required.'
            }
        }), 400
        
    valid_statuses = ['Open', 'In Progress', 'Completed', 'Archived']
    if status not in valid_statuses:
        status = 'Open'
        
    investigation_uid = f"INV-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute('''
            INSERT INTO investigations (investigation_uid, title, description, status, user_id)
            VALUES (?, ?, ?, ?, ?)
        ''', (investigation_uid, title, description, status, user_id))
        conn.commit()
        inv_id = cursor.lastrowid
        
        cursor.execute('SELECT * FROM investigations WHERE id = ?', (inv_id,))
        created_inv = dict(cursor.fetchone())
        created_inv['evidence_count'] = 0
        created_inv['findings_count'] = 0
        
        conn.close()
        return jsonify({
            'ok': True,
            'data': {
                'item': created_inv
            }
        }), 201
    except Exception as e:
        conn.close()
        app.logger.exception('Create investigation failed: %s', e)
        return jsonify({
            'ok': False,
            'error': {
                'code': 'DATABASE_ERROR',
                'message': 'Could not create investigation.'
            }
        }), 500

def _can_access_investigation(inv_row) -> bool:
    """Enforce object-level authorization on investigations (ST-BB-010)."""
    role = session.get('role')
    if role in ADMIN_ROLES:
        return True
    owner_id = inv_row['user_id'] if 'user_id' in inv_row.keys() else None
    return owner_id is None or owner_id == session.get('user_id')

def _can_access_investigation_id(cursor, inv_id) -> bool:
    """Enforce object-level authorization by investigation_id for child resources (ST-RT-002)."""
    if not inv_id:
        return True
    if session.get('role') in ADMIN_ROLES:
        return True
    cursor.execute('SELECT id, user_id FROM investigations WHERE id = ?', (inv_id,))
    inv_row = cursor.fetchone()
    if not inv_row:
        return False
    return _can_access_investigation(inv_row)

@app.route('/api/investigations/<int:id>', methods=['GET'])
@login_required
def get_investigation_details(id):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM investigations WHERE id = ?', (id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({
            'ok': False,
            'error': {
                'code': 'NOT_FOUND',
                'message': 'Investigation not found.'
            }
        }), 404
    if not _can_access_investigation(row):
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'You do not have access to this investigation.'}}), 403
        
    inv = dict(row)
    
    # Evidence count and list
    cursor.execute('SELECT * FROM evidence_files WHERE investigation_id = ? ORDER BY id DESC', (id,))
    evidence_rows = cursor.fetchall()
    inv['evidence_files'] = [dict(e) for e in evidence_rows]
    inv['evidence_count'] = len(evidence_rows)
    
    # Analysis runs and findings count
    cursor.execute('SELECT * FROM analysis_runs WHERE investigation_id = ? ORDER BY id DESC', (id,))
    run_rows = cursor.fetchall()
    inv['analysis_runs'] = [dict(r) for r in run_rows]
    
    cursor.execute('''
        SELECT COUNT(d.id) FROM detections d 
        JOIN analysis_runs ar ON d.run_id = ar.id 
        WHERE ar.investigation_id = ?
    ''', (id,))
    inv['findings_count'] = cursor.fetchone()[0]
    
    conn.close()
    return jsonify({
        'ok': True,
        'data': {
            'item': inv
        }
    })

@app.route('/api/investigations/<int:id>', methods=['PUT', 'PATCH'])
@role_required(ANALYST_ROLES)
def update_investigation(id):
    data = request.get_json(silent=True) or {}
    title = (data.get('title') or '').strip()
    description = (data.get('description') or '').strip()
    status = (data.get('status') or '').strip()
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM investigations WHERE id = ?', (id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({
            'ok': False,
            'error': {
                'code': 'NOT_FOUND',
                'message': 'Investigation not found.'
            }
        }), 404
    if not _can_access_investigation(row):
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'You do not have permission to modify this investigation.'}}), 403
        
    current = dict(row)
    new_title = title if title else current['title']
    new_desc = description if description else current['description']
    new_status = status if status in ['Open', 'In Progress', 'Completed', 'Archived'] else current['status']
    
    cursor.execute('''
        UPDATE investigations 
        SET title = ?, description = ?, status = ?, updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
    ''', (new_title, new_desc, new_status, id))
    conn.commit()
    
    cursor.execute('SELECT * FROM investigations WHERE id = ?', (id,))
    updated_inv = dict(cursor.fetchone())
    
    # counts
    cursor.execute('SELECT COUNT(*) FROM evidence_files WHERE investigation_id = ?', (id,))
    updated_inv['evidence_count'] = cursor.fetchone()[0]
    cursor.execute('''
        SELECT COUNT(d.id) FROM detections d 
        JOIN analysis_runs ar ON d.run_id = ar.id 
        WHERE ar.investigation_id = ?
    ''', (id,))
    updated_inv['findings_count'] = cursor.fetchone()[0]
    
    conn.close()
    return jsonify({
        'ok': True,
        'data': {
            'item': updated_inv
        }
    })

@app.route('/api/investigations/<int:id>/evidence', methods=['POST'])
@role_required(ANALYST_ROLES)
def upload_investigation_evidence(id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM investigations WHERE id = ?', (id,))
    inv = cursor.fetchone()
    if not inv:
        conn.close()
        return jsonify({
            'ok': False,
            'error': {
                'code': 'NOT_FOUND',
                'message': 'Investigation not found.'
            }
        }), 404
    if not _can_access_investigation(inv):
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'You do not have permission to upload evidence to this investigation.'}}), 403
        
    if 'file' not in request.files:
        conn.close()
        return jsonify({
            'ok': False,
            'error': {
                'code': 'INVALID_FILE',
                'message': 'No file part in the request.'
            }
        }), 400
        
    file = request.files['file']
    if file.filename == '':
        conn.close()
        return jsonify({
            'ok': False,
            'error': {
                'code': 'INVALID_FILE',
                'message': 'No file selected.'
            }
        }), 400
        
    if not file.filename.lower().endswith('.csv'):
        conn.close()
        return jsonify({
            'ok': False,
            'error': {
                'code': 'UNSUPPORTED_MEDIA_TYPE',
                'message': 'Invalid file format. Only CSV files are supported.'
            }
        }), 415
        
    # Check if empty file
    file.stream.seek(0, os.SEEK_END)
    file_size = file.stream.tell()
    file.stream.seek(0)
    
    if file_size == 0:
        conn.close()
        return jsonify({
            'ok': False,
            'error': {
                'code': 'INVALID_FILE',
                'message': 'The uploaded CSV file is empty.'
            }
        }), 400

    # Reject binary/null-byte payloads disguised as .csv
    sample_bytes = file.stream.read(4096)
    file.stream.seek(0)
    if b'\x00' in sample_bytes:
        conn.close()
        return jsonify({
            'ok': False,
            'error': {
                'code': 'UNSUPPORTED_MEDIA_TYPE',
                'message': 'Binary file content rejected. Only plain-text CSV files are allowed.'
            }
        }), 415
        
    try:
        # Calculate SHA-256 hash from original bytes
        sha256_hash = calculate_sha256_from_stream(file.stream)
        
        # Check duplicate upload in same investigation
        cursor.execute('SELECT id FROM evidence_files WHERE investigation_id = ? AND sha256_hash = ?', (id, sha256_hash))
        if cursor.fetchone():
            conn.close()
            return jsonify({
                'ok': False,
                'error': {
                    'code': 'DUPLICATE_FILE',
                    'message': 'An identical evidence file (matching SHA-256 hash) has already been uploaded to this investigation.'
                }
            }), 409
            
        original_filename = secure_filename(file.filename) or 'evidence.csv'
        stored_filename = f"{uuid.uuid4().hex}_{original_filename}"
        stored_path = os.path.join(EVIDENCE_DIR, stored_filename)
        if not is_within_directory(EVIDENCE_DIR, stored_path):
            conn.close()
            return jsonify({'ok': False, 'error': {'code': 'INVALID_PATH', 'message': 'Invalid evidence destination path.'}}), 400
        
        file.save(stored_path)
        
        # Save metadata in SQLite
        cursor.execute('''
            INSERT INTO evidence_files (investigation_id, original_filename, stored_filename, original_name, stored_name, file_size, size_bytes, sha256_hash, sha256, processing_status, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (id, original_filename, stored_filename, original_filename, stored_filename, file_size, file_size, sha256_hash, sha256_hash, 'Uploaded', 'Pending'))
        conn.commit()
        evidence_id = cursor.lastrowid
        
        cursor.execute('SELECT * FROM evidence_files WHERE id = ?', (evidence_id,))
        evidence_record = dict(cursor.fetchone())
        
        conn.close()
        return jsonify({
            'ok': True,
            'data': {
                'item': evidence_record
            }
        }), 201
        
    except Exception as e:
        conn.close()
        app.logger.exception('Evidence upload failed: %s', e)
        return jsonify({
            'ok': False,
            'error': {
                'code': 'INTERNAL_ERROR',
                'message': 'Could not store uploaded evidence file.'
            }
        }), 500

@app.route('/api/investigations/<int:id>/evidence', methods=['GET'])
@login_required
def get_investigation_evidence(id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM investigations WHERE id = ?', (id,))
    if not cursor.fetchone():
        conn.close()
        return jsonify({
            'ok': False,
            'error': {
                'code': 'NOT_FOUND',
                'message': 'Investigation not found.'
            }
        }), 404
        
    cursor.execute('SELECT * FROM evidence_files WHERE investigation_id = ? ORDER BY id DESC', (id,))
    rows = cursor.fetchall()
    evidence_list = []
    for row in rows:
        ev = dict(row)
        # Verify integrity on listing with path containment check (ST-BB-018)
        stored_path = os.path.join(EVIDENCE_DIR, os.path.basename(ev['stored_filename'] or ''))
        if ev['stored_filename'] and is_within_directory(EVIDENCE_DIR, stored_path) and os.path.exists(stored_path):
            current_hash = calculate_sha256_file(stored_path)
            ev['integrity_status'] = 'Integrity Verified' if current_hash == ev['sha256_hash'] else 'Integrity Mismatch'
        else:
            ev['integrity_status'] = 'Verification Failed (File Missing)'
        evidence_list.append(ev)
        
    conn.close()
    return jsonify({
        'ok': True,
        'data': {
            'evidence_files': evidence_list
        }
    })

@app.route('/api/evidence/<int:id>', methods=['GET'])
def get_evidence_details(id):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM evidence_files WHERE id = ?', (id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({
            'ok': False,
            'error': {
                'code': 'NOT_FOUND',
                'message': 'Evidence record not found.'
            }
        }), 404
    if not _can_access_investigation_id(cursor, row['investigation_id']):
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'Access denied.'}}), 403
        
    ev = dict(row)
    stored_path = os.path.join(EVIDENCE_DIR, os.path.basename(ev['stored_filename'] or ''))

    if ev['stored_filename'] and is_within_directory(EVIDENCE_DIR, stored_path) and os.path.exists(stored_path):
        recalculated_hash = calculate_sha256_file(stored_path)
        if recalculated_hash == ev['sha256_hash']:
            ev['integrity_status'] = 'Integrity Verified'
        else:
            ev['integrity_status'] = 'Integrity Mismatch'
    else:
        ev['integrity_status'] = 'Verification Failed (File Missing)'
        
    conn.close()
    return jsonify({
        'ok': True,
        'data': {
            'item': ev
        }
    })

@app.route('/api/download-template', methods=['GET'])
def download_template():
    template_content = "timestamp,source_ip,event_type,username,status\n2026-10-14 12:00:00,192.168.1.100,login_attempt,john_doe,success\n"
    return Response(
        template_content,
        mimetype="text/csv",
        headers={"Content-disposition": "attachment; filename=shadowtrace_template.csv"}
    )

# ─────────────────────────────────────────────────────────
# MEMBER 4 — Investigation Reports & Export + Audit Trail
# ─────────────────────────────────────────────────────────

@app.route('/api/runs', methods=['GET'])
def get_all_runs():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, investigation_id, filename, timestamp, status, total_records, suspicious_count FROM analysis_runs ORDER BY id DESC')
    rows = cursor.fetchall()
    runs = [dict(r) for r in rows]
    conn.close()
    return jsonify({'ok': True, 'data': runs})

@app.route('/api/runs/<int:run_id>/activate', methods=['POST'])
@login_required
def activate_run(run_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, filename, total_records, valid_records, invalid_records, suspicious_count, status, sha256_hash, timestamp FROM analysis_runs WHERE id = ?', (run_id,))
    run = cursor.fetchone()
    if not run:
        conn.close()
        return jsonify({'ok': False, 'error': f'Analysis Run #{run_id} not found.'}), 404
    
    run_dict = dict(run)
    conn.close()
    return jsonify({
        'ok': True,
        'message': f'Analysis Run #{run_id} loaded successfully.',
        'run': run_dict,
        'stats': {
            'total': run_dict.get('total_records', 0),
            'valid': run_dict.get('valid_records', 0),
            'invalid': run_dict.get('invalid_records', 0),
            'suspicious': run_dict.get('suspicious_count', 0)
        }
    })

# TASK 3 — Report Preview
@app.route('/api/investigations/<int:run_id>/report', methods=['GET'])
def report_preview(run_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM analysis_runs WHERE id = ?', (run_id,))
    run = cursor.fetchone()
    if not run:
        # Check if there are any runs at all
        cursor.execute('SELECT COUNT(*) FROM analysis_runs')
        total_runs = cursor.fetchone()[0]
        conn.close()
        if total_runs == 0:
            return jsonify({'ok': False, 'error': 'No analysis runs exist yet. Please upload a CSV log file or click "Load Sample Dataset" first.'}), 404
        return jsonify({'ok': False, 'error': f'Analysis Run #{run_id} not found. Please select a valid Run ID.'}), 404

    cursor.execute('SELECT COUNT(*) FROM log_events WHERE run_id = ?', (run_id,))
    event_count = cursor.fetchone()[0]

    cursor.execute('SELECT COUNT(*) FROM detections WHERE run_id = ?', (run_id,))
    findings_count = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM log_events WHERE run_id = ? AND severity = 'Critical'", (run_id,))
    critical_count = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM log_events WHERE run_id = ? AND severity = 'High'", (run_id,))
    high_count = cursor.fetchone()[0]

    conn.close()
    return jsonify({
        'ok': True,
        'data': {
            'investigation_id': run_id,
            'title': run['filename'],
            'status': run['status'],
            'analyzed_at': run['timestamp'],
            'total_records': run['total_records'],
            'valid_records': run['valid_records'],
            'invalid_records': run['invalid_records'],
            'suspicious_count': run['suspicious_count'],
            'event_count': event_count,
            'findings_count': findings_count,
            'critical_alerts': critical_count,
            'high_alerts': high_count,
        }
    })


# TASK 4 — PDF Report Generator
@app.route('/api/investigations/<int:run_id>/reports', methods=['POST'])
@role_required(ANALYST_ROLES)
def generate_report(run_id):
    client_ip = request.remote_addr or 'unknown'
    if not check_rate_limit(f"{client_ip}:pdf_report", limit_seconds=2.0):
        return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': 'Please wait a moment before generating another PDF report.'}}), 429

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute('SELECT * FROM analysis_runs WHERE id = ?', (run_id,))
    run = cursor.fetchone()
    if not run:
        cursor.execute('SELECT COUNT(*) FROM analysis_runs')
        total_runs = cursor.fetchone()[0]
        conn.close()
        if total_runs == 0:
            return jsonify({'ok': False, 'error': 'No analysis runs exist yet. Please upload a CSV log file or click "Load Sample Dataset" first.'}), 404
        return jsonify({'ok': False, 'error': f'Analysis Run #{run_id} not found.'}), 404

    cursor.execute('SELECT * FROM detections WHERE run_id = ?', (run_id,))
    detections = cursor.fetchall()

    cursor.execute("SELECT severity, COUNT(*) as cnt FROM log_events WHERE run_id = ? GROUP BY severity", (run_id,))
    sev_rows = cursor.fetchall()
    severity_breakdown = {r['severity']: r['cnt'] for r in sev_rows}

    # Audit log
    cursor.execute('''
        INSERT INTO audit_trail (run_id, action_type, description, related_record_type, related_record_id)
        VALUES (?, ?, ?, ?, ?)
    ''', (run_id, 'REPORT_GENERATED', f'PDF report generated for investigation run #{run_id}', 'analysis_runs', run_id))
    conn.commit()
    conn.close()

    # Build PDF in memory
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter,
                            topMargin=40, bottomMargin=40, leftMargin=50, rightMargin=50)
    styles = getSampleStyleSheet()
    story = []

    # Title
    story.append(Paragraph("ShadowTrace — Investigation Report", styles['Title']))
    story.append(Spacer(1, 6))
    story.append(Paragraph("The Three Bugs · Security Operations Console", styles['Normal']))
    story.append(Spacer(1, 20))

    # Investigation Info
    story.append(Paragraph("Investigation Details", styles['Heading2']))
    info_data = [
        ['Field', 'Value'],
        ['Investigation ID', str(run_id)],
        ['Filename', run['filename']],
        ['Analysis Status', run['status']],
        ['Analyzed At', run['timestamp']],
        ['Total Records', str(run['total_records'])],
        ['Valid Records', str(run['valid_records'])],
        ['Invalid Records', str(run['invalid_records'])],
        ['Suspicious Events', str(run['suspicious_count'])],
    ]
    info_table = Table(info_data, colWidths=[180, 320])
    info_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e3a5f')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 9),
        ('BACKGROUND', (0, 1), (0, -1), colors.HexColor('#f0f4f8')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
    ]))
    story.append(info_table)
    story.append(Spacer(1, 20))

    # Severity Breakdown
    story.append(Paragraph("Event Severity Summary", styles['Heading2']))
    sev_data = [['Severity', 'Count']]
    for sev in ['Critical', 'High', 'Medium', 'Low']:
        sev_data.append([sev, str(severity_breakdown.get(sev, 0))])
    sev_table = Table(sev_data, colWidths=[180, 320])
    sev_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e3a5f')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 9),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 20))

    # Threat Findings
    story.append(Paragraph("Threat Findings", styles['Heading2']))
    if detections:
        det_data = [['#', 'Rule Triggered', 'Severity', 'Source IP', 'Evidence']]
        for i, d in enumerate(detections, 1):
            evidence_text = d['evidence'][:55] + '...' if len(d['evidence']) > 55 else d['evidence']
            det_data.append([str(i), d['rule_triggered'], d['severity'], d['source_ip'], evidence_text])
        det_table = Table(det_data, colWidths=[20, 140, 60, 90, 185])
        det_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#7f1d1d')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#fff5f5')]),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        story.append(det_table)
    else:
        story.append(Paragraph("No threat findings recorded for this investigation.", styles['Normal']))

    story.append(Spacer(1, 20))
    story.append(Paragraph(
        f"Report generated by ShadowTrace — The Three Bugs Security Operations Console",
        styles['Normal']
    ))

    doc.build(story)
    buffer.seek(0)
    return send_file(
        buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f'shadowtrace_report_{run_id}.pdf'
    )


# TASK 5 — CSV Export: Events
@app.route('/api/investigations/<int:run_id>/exports/events', methods=['GET'])
@role_required(ANALYST_ROLES)
def export_events(run_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM analysis_runs WHERE id = ?', (run_id,))
    if not cursor.fetchone():
        conn.close()
        return jsonify({'ok': False, 'error': 'Investigation not found'}), 404

    cursor.execute('SELECT * FROM log_events WHERE run_id = ?', (run_id,))
    rows = cursor.fetchall()

    # Audit log
    cursor.execute('''
        INSERT INTO audit_trail (run_id, action_type, description, related_record_type, related_record_id)
        VALUES (?, ?, ?, ?, ?)
    ''', (run_id, 'EXPORT_EVENTS', f'Events CSV exported for run #{run_id}', 'log_events', run_id))
    conn.commit()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['id', 'run_id', 'timestamp', 'source_ip', 'event_type', 'username', 'status', 'severity', 'detection_reason'])
    for row in rows:
        # Prevent CSV formula injection (SECURITY-4 Section 9)
        writer.writerow([
            sanitize_csv_field(row['id']),
            sanitize_csv_field(row['run_id']),
            sanitize_csv_field(row['timestamp']),
            sanitize_csv_field(row['source_ip']),
            sanitize_csv_field(row['event_type']),
            sanitize_csv_field(row['username']),
            sanitize_csv_field(row['status']),
            sanitize_csv_field(row['severity']),
            sanitize_csv_field(row['detection_reason'])
        ])
    output.seek(0)
    return Response(output.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': f'attachment; filename=events_run_{run_id}.csv'})


# TASK 5 — CSV Export: Findings / Detections
@app.route('/api/investigations/<int:run_id>/exports/findings', methods=['GET'])
@role_required(ANALYST_ROLES)
def export_findings(run_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM analysis_runs WHERE id = ?', (run_id,))
    if not cursor.fetchone():
        conn.close()
        return jsonify({'ok': False, 'error': 'Investigation not found'}), 404

    cursor.execute('SELECT * FROM detections WHERE run_id = ?', (run_id,))
    rows = cursor.fetchall()

    cursor.execute('''
        INSERT INTO audit_trail (run_id, action_type, description, related_record_type, related_record_id)
        VALUES (?, ?, ?, ?, ?)
    ''', (run_id, 'EXPORT_FINDINGS', f'Findings CSV exported for run #{run_id}', 'detections', run_id))
    conn.commit()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['id', 'run_id', 'timestamp', 'source_ip', 'rule_triggered', 'severity', 'evidence', 'status'])
    for row in rows:
        # Prevent CSV formula injection (SECURITY-4 Section 9)
        writer.writerow([
            sanitize_csv_field(row['id']),
            sanitize_csv_field(row['run_id']),
            sanitize_csv_field(row['timestamp']),
            sanitize_csv_field(row['source_ip']),
            sanitize_csv_field(row['rule_triggered']),
            sanitize_csv_field(row['severity']),
            sanitize_csv_field(row['evidence']),
            sanitize_csv_field(row['status'])
        ])
    output.seek(0)
    return Response(output.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': f'attachment; filename=findings_run_{run_id}.csv'})


# TASK 5 — CSV Export: Evidence Metadata
@app.route('/api/investigations/<int:run_id>/exports/evidence', methods=['GET'])
@role_required(ANALYST_ROLES)
def export_evidence(run_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM analysis_runs WHERE id = ?', (run_id,))
    run = cursor.fetchone()
    if not run:
        conn.close()
        return jsonify({'ok': False, 'error': 'Investigation not found'}), 404

    cursor.execute('''
        INSERT INTO audit_trail (run_id, action_type, description, related_record_type, related_record_id)
        VALUES (?, ?, ?, ?, ?)
    ''', (run_id, 'EXPORT_EVIDENCE', f'Evidence metadata CSV exported for run #{run_id}', 'analysis_runs', run_id))
    conn.commit()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['id', 'filename', 'uploaded_at', 'total_records', 'valid_records', 'invalid_records', 'suspicious_count', 'status', 'sha256_hash'])
    sha = run['sha256_hash'] if 'sha256_hash' in run.keys() else 'N/A'
    writer.writerow([
        sanitize_csv_field(run['id']),
        sanitize_csv_field(run['filename']),
        sanitize_csv_field(run['timestamp']),
        sanitize_csv_field(run['total_records']),
        sanitize_csv_field(run['valid_records']),
        sanitize_csv_field(run['invalid_records']),
        sanitize_csv_field(run['suspicious_count']),
        sanitize_csv_field(run['status']),
        sanitize_csv_field(sha)
    ])
    output.seek(0)
    return Response(output.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': f'attachment; filename=evidence_run_{run_id}.csv'})


# TASK 6 — Audit Trail: Get Activity History
@app.route('/api/investigations/<int:run_id>/activity', methods=['GET'])
@role_required(ANALYST_ROLES)
def get_activity(run_id):
    action_type = request.args.get('action_type', '').strip()
    date_from   = request.args.get('date_from', '').strip()
    date_to     = request.args.get('date_to', '').strip()

    conn = get_db_connection()
    cursor = conn.cursor()

    query = 'SELECT * FROM audit_trail WHERE run_id = ?'
    params = [run_id]

    if action_type:
        query += ' AND action_type = ?'
        params.append(action_type)
    if date_from:
        date_from_val = f'{date_from} 00:00:00' if len(date_from) == 10 else date_from
        query += ' AND timestamp >= ?'
        params.append(date_from_val)
    if date_to:
        date_to_val = f'{date_to} 23:59:59' if len(date_to) == 10 else date_to
        query += ' AND timestamp <= ?'
        params.append(date_to_val)

    query += ' ORDER BY timestamp DESC, id DESC'
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()

    return jsonify({'ok': True, 'total': len(rows), 'data': [dict(r) for r in rows]})


# TASK 6 — Audit Trail: Get all activity (all runs)
@app.route('/api/activity', methods=['GET'])
@role_required(ANALYST_ROLES)
def get_all_activity():
    client_ip = request.remote_addr or 'unknown'
    if not check_rate_limit(f"{client_ip}:activity", limit_seconds=0.15):
        return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': 'Too many rapid requests.'}}), 429

    action_type = request.args.get('action_type', '').strip()
    date_from   = request.args.get('date_from', '').strip()
    date_to     = request.args.get('date_to', '').strip()
    limit       = max(1, min(1000, request.args.get('limit', 1000, type=int) or 1000))

    conn = get_db_connection()
    cursor = conn.cursor()

    query = 'SELECT * FROM audit_trail WHERE 1=1'
    params = []

    if action_type:
        query += ' AND action_type = ?'
        params.append(action_type)
    if date_from:
        date_from_val = f'{date_from} 00:00:00' if len(date_from) == 10 else date_from
        query += ' AND timestamp >= ?'
        params.append(date_from_val)
    if date_to:
        date_to_val = f'{date_to} 23:59:59' if len(date_to) == 10 else date_to
        query += ' AND timestamp <= ?'
        params.append(date_to_val)

    query += ' ORDER BY timestamp DESC, id DESC LIMIT ?'
    params.append(limit)
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()
    return jsonify({'ok': True, 'total': len(rows), 'data': [dict(r) for r in rows]})


# ─────────────────────────────────────────────────────────
# SECURITY-4 — Operational & Integrity Endpoints
# ─────────────────────────────────────────────────────────

# SHA-256 Evidence Verification (SECURITY-4 Section 3 & 15, ST-RT-005 POST-only)
@app.route('/api/investigations/<int:run_id>/verify-integrity', methods=['POST'])
@role_required(ANALYST_ROLES)
def verify_evidence_integrity(run_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM evidence WHERE run_id = ? ORDER BY id DESC LIMIT 1', (run_id,))
    ev = cursor.fetchone()
    
    if not ev:
        cursor.execute('SELECT * FROM analysis_runs WHERE id = ?', (run_id,))
        run = cursor.fetchone()
        if not run:
            cursor.execute('SELECT COUNT(*) FROM analysis_runs')
            total_runs = cursor.fetchone()[0]
            conn.close()
            if total_runs == 0:
                return jsonify({'ok': False, 'error': 'No analysis runs exist yet. Please upload a CSV log file or load sample data first.'}), 404
            return jsonify({'ok': False, 'error': f'Analysis Run #{run_id} not found.'}), 404
        recorded_hash = run['sha256_hash'] if 'sha256_hash' in run.keys() else None
        stored_file = run['stored_filename'] if 'stored_filename' in run.keys() else None
        file_path = os.path.join(cfg.UPLOAD_FOLDER, stored_file) if stored_file else None
    else:
        recorded_hash = ev['sha256_hash']
        stored_file = ev['stored_filename']
        file_path = ev['file_path']

    if not recorded_hash or not file_path:
        conn.close()
        return jsonify({
            'ok': True,
            'investigation_id': run_id,
            'status': 'NO_FILE_RECORD',
            'verified': False,
            'message': 'No physical file stored for this run.'
        })

    # Verify stored file_path stays within allowed evidence/upload directories (ST-BB-018)
    if not (is_within_directory(cfg.UPLOAD_FOLDER, file_path) or is_within_directory(EVIDENCE_DIR, file_path)):
        conn.close()
        return jsonify({
            'ok': False,
            'investigation_id': run_id,
            'status': 'INVALID_PATH',
            'verified': False,
            'message': 'Stored evidence path failed containment validation.'
        }), 400

    if not os.path.exists(file_path):
        conn.close()
        return jsonify({
            'ok': False,
            'investigation_id': run_id,
            'status': 'FILE_MISSING',
            'verified': False,
            'message': 'Recorded evidence file could not be found on storage disk.'
        }), 404

    # Use chunked streaming hash to avoid loading large files into RAM (ST-BB-009)
    current_hash = calculate_sha256_file(file_path)

    is_matched = (current_hash.lower() == recorded_hash.lower())
    status_str = 'VERIFIED_MATCH' if is_matched else 'HASH_MISMATCH'

    # Record integrity check in audit trail
    cursor.execute('''
        INSERT INTO audit_trail (run_id, action_type, description, related_record_type, related_record_id)
        VALUES (?, ?, ?, ?, ?)
    ''', (run_id, 'INTEGRITY_CHECK', f'Evidence SHA-256 verification: {status_str}', 'evidence', run_id))
    conn.commit()
    conn.close()

    return jsonify({
        'ok': True,
        'investigation_id': run_id,
        'status': status_str,
        'verified': is_matched,
        'recorded_sha256': recorded_hash,
        'computed_sha256': current_hash,
        'message': 'Evidence integrity verified: file matches recorded SHA-256 hash.' if is_matched else 'WARNING: Hash mismatch! File content has changed from upload time.'
    })


# Safe SQLite Database Backup (Admin Only + Cooldown — ST-BB-001, ST-BB-009)
@app.route('/api/admin/backup', methods=['POST'])
@role_required(ADMIN_ROLES)
def trigger_backup():
    client_ip = request.remote_addr or 'unknown'
    if not check_rate_limit(f"{client_ip}:admin_backup", limit_seconds=30.0):
        return jsonify({'ok': False, 'error': {'code': 'RATE_LIMIT_EXCEEDED', 'message': 'Backup cooldown active. Please wait 30 seconds.'}}), 429
    try:
        from database import backup_db
        dest = backup_db()
        filename = os.path.basename(dest)
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO audit_trail (run_id, action_type, description, related_record_type, related_record_id)
            VALUES (NULL, 'DATABASE_BACKUP', ?, 'database', NULL)
        ''', (f'Database backup created: {filename}',))
        conn.commit()
        conn.close()
        
        return jsonify({
            'ok': True,
            'message': 'Secure database backup created successfully.',
            'backup_file': filename
        })
    except Exception as e:
        app.logger.exception('Database backup failed: %s', e)
        return jsonify({'ok': False, 'error': 'Database backup failed.'}), 500


# ================= MEMBER 2 SPECIFIC API ENDPOINTS =================

@app.route('/api/evidence/<int:evidence_id>/process', methods=['POST'])
@role_required(ANALYST_ROLES)
def process_evidence_endpoint(evidence_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM evidence_files WHERE id = ?', (evidence_id,))
    evidence = cursor.fetchone()
    
    if not evidence:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'Evidence file not found.'}}), 404
        
    investigation_id = evidence['investigation_id']
    stored_name = os.path.basename(evidence['stored_name'] or evidence['stored_filename'] or '')
    
    upload_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance', 'uploads')
    file_path = None
    if stored_name:
        for base_dir in (EVIDENCE_DIR, cfg.UPLOAD_FOLDER, upload_dir):
            cand = os.path.join(base_dir, stored_name)
            if is_within_directory(base_dir, cand) and os.path.exists(cand):
                file_path = cand
                break

    if not file_path:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'FILE_NOT_FOUND', 'message': 'Physical evidence file missing on server.'}}), 404
            
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            parsed = process_csv_content(f)
            
        total_rows = parsed['total']
        valid_records = parsed['valid_records']
        invalid_count = parsed['invalid_count']
        duplicate_count = parsed['duplicate_count']
        processing_status = parsed['processing_status']
        
        cursor.execute('''
            INSERT INTO processing_runs (investigation_id, evidence_id, total_rows, valid_rows, invalid_rows, duplicate_rows, processing_status, completed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ''', (investigation_id, evidence_id, total_rows, len(valid_records), invalid_count, duplicate_count, processing_status))
        
        analysis_result = analyze_records(valid_records)
        final_records = analysis_result['records']
        detections = analysis_result['detections']
        suspicious_count = analysis_result['suspicious_count']
        
        cursor.execute('''
            INSERT INTO analysis_runs (investigation_id, evidence_id, filename, total_records, valid_records, invalid_records, suspicious_count, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (investigation_id, evidence_id, evidence['original_name'], total_rows, len(final_records), invalid_count, suspicious_count, 'Completed'))
        run_id = cursor.lastrowid
        
        for rec in final_records:
            cursor.execute('''
                INSERT INTO log_events (run_id, investigation_id, evidence_id, source_row_number, timestamp, normalized_timestamp, source_ip, event_type, username, status, severity, detection_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (run_id, investigation_id, evidence_id, rec['source_row_number'], rec['timestamp'], rec['normalized_timestamp'], rec['source_ip'], rec['event_type'], rec['username'], rec['status'], rec['severity'], rec['detection_reason']))
            
        for det in detections:
            cursor.execute('''
                INSERT INTO detections (run_id, timestamp, source_ip, rule_triggered, severity, evidence, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (run_id, det['timestamp'], det['source_ip'], det['rule_triggered'], det['severity'], det['evidence'], det['status']))
            
        cursor.execute('UPDATE evidence_files SET total_rows = ?, valid_rows = ?, invalid_rows = ?, status = ? WHERE id = ?',
                       (total_rows, len(valid_records), invalid_count, processing_status, evidence_id))
        
        conn.commit()
        conn.close()
        
        return jsonify({
            'ok': True,
            'data': {
                'evidence_id': evidence_id,
                'investigation_id': investigation_id,
                'total_rows': total_rows,
                'valid_rows': len(valid_records),
                'invalid_rows': invalid_count,
                'duplicate_rows': duplicate_count,
                'processing_status': processing_status,
                'invalid_details': parsed['invalid_rows']
            }
        })
    except Exception as e:
        conn.close()
        app.logger.exception('Evidence processing failed: %s', e)
        return jsonify({'ok': False, 'error': {'code': 'PROCESSING_ERROR', 'message': 'Unable to process evidence file.'}}), 400

@app.route('/api/investigations/<int:investigation_id>/events', methods=['GET'])
def get_investigation_events(investigation_id):
    username = request.args.get('username', '').strip()
    source_ip = request.args.get('source_ip', '').strip()
    event_type = request.args.get('event_type', '').strip()
    status = request.args.get('status', '').strip()
    evidence_id = request.args.get('evidence_id', type=int)
    start_date = request.args.get('start_date', '').strip()
    end_date = request.args.get('end_date', '').strip()
    sort_order = request.args.get('sort', 'oldest').strip().lower()
    page = max(1, request.args.get('page', 1, type=int) or 1)
    per_page = max(1, min(200, request.args.get('per_page', 50, type=int) or 50))
    
    conn = get_db_connection()
    cursor = conn.cursor()

    if not _can_access_investigation_id(cursor, investigation_id):
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'Access denied to this investigation.'}}), 403
    
    query = 'SELECT * FROM log_events WHERE investigation_id = ?'
    params = [investigation_id]
    
    cursor.execute('SELECT COUNT(*) FROM log_events WHERE investigation_id = ?', (investigation_id,))
    if cursor.fetchone()[0] == 0:
        cursor.execute('SELECT id FROM analysis_runs ORDER BY id DESC LIMIT 1')
        run = cursor.fetchone()
        if run:
            query = 'SELECT * FROM log_events WHERE run_id = ?'
            params = [run['id']]
            
    if username:
        query += ' AND username LIKE ?'
        params.append(f'%{username}%')
    if source_ip:
        query += ' AND source_ip LIKE ?'
        params.append(f'%{source_ip}%')
    if event_type:
        query += ' AND event_type LIKE ?'
        params.append(f'%{event_type}%')
    if status and status != 'All':
        query += ' AND status = ?'
        params.append(status)
    if evidence_id:
        query += ' AND evidence_id = ?'
        params.append(evidence_id)
    if start_date:
        query += ' AND COALESCE(normalized_timestamp, timestamp) >= ?'
        params.append(start_date)
    if end_date:
        query += ' AND COALESCE(normalized_timestamp, timestamp) <= ?'
        params.append(end_date)
        
    count_query = f'SELECT COUNT(*) FROM ({query})'
    cursor.execute(count_query, params)
    total = cursor.fetchone()[0]
    
    if sort_order == 'newest':
        query += ' ORDER BY COALESCE(normalized_timestamp, timestamp) DESC, id DESC'
    else:
        query += ' ORDER BY COALESCE(normalized_timestamp, timestamp) ASC, id ASC'
        
    query += ' LIMIT ? OFFSET ?'
    offset = (page - 1) * per_page
    params.extend([per_page, offset])
    
    cursor.execute(query, params)
    rows = cursor.fetchall()
    events = [dict(row) for row in rows]
    conn.close()
    
    return jsonify({
        'ok': True,
        'data': {
            'events': events,
            'total': total,
            'page': page,
            'per_page': per_page
        }
    })

@app.route('/api/events/<int:event_id>', methods=['GET'])
def get_event_detail(event_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM log_events WHERE id = ?', (event_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'Event not found.'}}), 404
    ev_inv_id = row['investigation_id'] if 'investigation_id' in row.keys() else None
    if not _can_access_investigation_id(cursor, ev_inv_id):
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'Access denied.'}}), 403
    conn.close()
        
    return jsonify({
        'ok': True,
        'data': dict(row)
    })

@app.route('/api/evidence/<int:evidence_id>/processing-summary', methods=['GET'])
def get_processing_summary(evidence_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT investigation_id FROM evidence_files WHERE id = ?', (evidence_id,))
    ev_owner = cursor.fetchone()
    if ev_owner and not _can_access_investigation_id(cursor, ev_owner['investigation_id']):
        conn.close()
        return jsonify({'ok': False, 'error': {'code': 'FORBIDDEN', 'message': 'Access denied.'}}), 403
    cursor.execute('SELECT * FROM processing_runs WHERE evidence_id = ? ORDER BY id DESC LIMIT 1', (evidence_id,))
    row = cursor.fetchone()
    
    if not row:
        cursor.execute('SELECT * FROM evidence_files WHERE id = ?', (evidence_id,))
        ev = cursor.fetchone()
        conn.close()
        if not ev:
            return jsonify({'ok': False, 'error': {'code': 'NOT_FOUND', 'message': 'Evidence not found.'}}), 404
        return jsonify({
            'ok': True,
            'data': {
                'evidence_id': evidence_id,
                'total_rows': ev['total_rows'],
                'valid_rows': ev['valid_rows'],
                'invalid_rows': ev['invalid_rows'],
                'duplicate_rows': 0,
                'processing_status': ev['status']
            }
        })
        
    conn.close()
    return jsonify({
        'ok': True,
        'data': dict(row)
    })

if __name__ == '__main__':
    # Bind strictly to localhost when running Flask's built-in server; use Waitress/Gunicorn in production (ST-BB-018)
    app.run(debug=cfg.DEBUG, use_reloader=False, host='127.0.0.1', port=5000)
