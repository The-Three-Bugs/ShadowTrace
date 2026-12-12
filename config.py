"""
config.py — ShadowTrace Application Configuration
Member 4 Security: Separates dev/prod settings, no hardcoded secrets.
"""
import os
import secrets
from datetime import timedelta


_ALLOWED_DOTENV_KEYS = frozenset({
    'FLASK_ENV',
    'SECRET_KEY',
    'FLASK_SECRET_KEY',
    'DATABASE_PATH',
    'UPLOAD_FOLDER',
    'REPORTS_FOLDER',
    'BACKUPS_FOLDER',
    'MAX_CONTENT_LENGTH',
    'SMTP_EMAIL',
    'SMTP_APP_PASSWORD',
    'SHADOWTRACE_OTP_KEY',
    'BREVO_API_KEY',
    'RESEND_API_KEY',
    'ADMIN_INITIAL_PASSWORD',
})


def _load_dotenv():
    """Load whitelisted key=value pairs from local .env file safely (no symlinks)."""
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env')
    if os.path.islink(env_path) or not os.path.isfile(env_path):
        return
    try:
        with open(env_path, 'r', encoding='utf-8') as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, value = line.split('=', 1)
                key = key.strip()
                if key not in _ALLOWED_DOTENV_KEYS:
                    continue
                value = value.strip().strip('"').strip("'")
                if value:
                    os.environ.setdefault(key, value)
    except OSError:
        pass


_load_dotenv()


class Config:
    """Base configuration shared by all environments."""
    # Secret key: read from environment, never hardcoded
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)

    # Database: stored in instance/ which is outside public static/
    DATABASE_PATH = os.environ.get(
        'DATABASE_PATH',
        os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance', 'shadowtrace.db')
    )

    # Upload storage: outside static/ to prevent direct URL access
    UPLOAD_FOLDER = os.environ.get(
        'UPLOAD_FOLDER',
        os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
    )

    # Generated PDF reports: outside static/
    REPORTS_FOLDER = os.environ.get(
        'REPORTS_FOLDER',
        os.path.join(os.path.dirname(os.path.abspath(__file__)), 'reports')
    )

    # Backups: outside static/
    BACKUPS_FOLDER = os.environ.get(
        'BACKUPS_FOLDER',
        os.path.join(os.path.dirname(os.path.abspath(__file__)), 'backups')
    )

    # Upload size limit: 16 MB (ST-BB-009)
    MAX_CONTENT_LENGTH = int(os.environ.get('MAX_CONTENT_LENGTH', 16 * 1024 * 1024))

    # Allowed file extensions for uploads
    ALLOWED_EXTENSIONS = {'csv'}

    # Session cookie & lifetime security (ST-BB-005)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)


class DevelopmentConfig(Config):
    """Development-only settings. Never use in production."""
    DEBUG = True
    TESTING = False
    SESSION_COOKIE_SECURE = False  # Allow HTTP on localhost


class ProductionConfig(Config):
    """
    Production settings.
    Set FLASK_ENV=production in environment.
    Debug MUST be off. HTTPS MUST be enabled externally (nginx/caddy).
    """
    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True   # Cookies only sent over HTTPS
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Strict'
    PREFERRED_URL_SCHEME = 'https'


# Select config based on environment variable
config_map = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
}

def get_config():
    env = os.environ.get('FLASK_ENV', 'development').lower()
    return config_map.get(env, DevelopmentConfig)
