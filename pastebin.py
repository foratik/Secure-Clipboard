import base64
import binascii
import re
from contextlib import closing
from io import BytesIO
from threading import Lock
from time import monotonic
import sqlite3
import secrets
import os
import json
from functools import wraps
from datetime import datetime, timedelta
from flask import Flask, Request, render_template, request, redirect, url_for, flash, send_from_directory, session, jsonify, g, abort
from werkzeug.security import check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from cryptography.fernet import Fernet

class ClipboardRequest(Request):
    # The request is bounded, so keep multipart uploads out of temporary files.
    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        return BytesIO()


app = Flask(__name__)
app.request_class = ClipboardRequest

# Load a local .env file placed next to this script (if present).
# This will NOT fetch remote content; it only reads a local file named ".env" next to pastebin.py.
def load_local_env(env_filename='.env'):
    env_path = os.path.join(os.path.dirname(__file__), env_filename)
    if not os.path.exists(env_path):
        return
    try:
        with open(env_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' not in line:
                    continue
                key, val = line.split('=', 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                # Do not overwrite existing environment variables
                if key and key not in os.environ:
                    os.environ[key] = val
    except Exception:
        pass

load_local_env()

MAX_FILE_BYTES = 2_000_000
MAX_TEXT_BYTES = 256 * 1024
MAX_CLIENT_METADATA_BYTES = 512 * 1024
MAX_ATTACHMENT_STORAGE = 128 * 1024 * 1024
app.config.update(MAX_FILE_BYTES=MAX_FILE_BYTES, MAX_TEXT_BYTES=MAX_TEXT_BYTES,
                  MAX_CLIENT_METADATA_BYTES=MAX_CLIENT_METADATA_BYTES)
CODE_DIGIT_TRANSLATION = str.maketrans('۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩', '01234567890123456789')
CODE_PATTERN = re.compile(r'(?:[0-9]{6}|[A-Za-z0-9_-]{32})')
app.config.update(
    MAX_CONTENT_LENGTH=3 * 1024 * 1024,
    MAX_FORM_MEMORY_SIZE=720 * 1024,
    MAX_FORM_PARTS=12,
    SESSION_COOKIE_SECURE=os.getenv('CLIPBOARD_HTTPS') == '1',
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    TRUSTED_HOSTS=os.getenv('CLIPBOARD_HOSTS', '').split(',') if os.getenv('CLIPBOARD_HOSTS') else None,
)
# Enable only behind a proxy which replaces both forwarded headers.
if os.getenv('CLIPBOARD_TRUST_PROXY') == '1':
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

DB_NAME = "clipboard.db"
KEY_FILE = "encryption.key"
APP_SECRET_FILE = "app_secret.key"

RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS = 40
RATE_LIMIT_BUCKETS = {}
RATE_LIMIT_LOCK = Lock()
ADMIN_ALLOWED_IPS = {
    ip.strip()
    for ip in os.environ.get('ADMIN_ALLOWED_IPS', '127.0.0.1,::1').split(',')
    if ip.strip()
}

# Admin configuration - load from local .env if present.
# SECRET PATH (required to make admin non-guessable). Set e.g. ADMIN_SECRET_PATH=qs8eYzT2
ADMIN_SECRET_PATH = os.environ.get('ADMIN_SECRET_PATH', '').strip()
# Admin username and password (store these in the local .env next to the project)
ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME', '').strip()
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', '').strip()

# If you prefer token-based access, you can still use ADMIN_ACCESS_TOKEN in .env
ADMIN_ACCESS_TOKEN = os.environ.get('ADMIN_ACCESS_TOKEN', '').strip()

def to_farsi_filter(text):
    if not text:
        return text
    mapping = {
        '0': '۰', '1': '۱', '2': '۲', '3': '۳', '4': '۴',
        '5': '۵', '6': '۶', '7': '۷', '8': '۸', '9': '۹'
    }
    return str(text).translate(str.maketrans(mapping))

app.jinja_env.filters['to_farsi'] = to_farsi_filter

def load_or_generate_key():
    if os.path.exists(KEY_FILE):
        return open(KEY_FILE, "rb").read()
    else:
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)
        return key

def load_or_generate_app_secret():
    env_secret = os.environ.get('APP_SECRET_KEY')
    if env_secret:
        return env_secret

    if os.path.exists(APP_SECRET_FILE):
        with open(APP_SECRET_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()

    new_secret = secrets.token_urlsafe(64)
    with open(APP_SECRET_FILE, "w", encoding="utf-8") as f:
        f.write(new_secret)
    return new_secret

app.secret_key = load_or_generate_app_secret()

cipher_suite = Fernet(load_or_generate_key())

def get_csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token

app.jinja_env.globals['csrf_token'] = get_csrf_token

@app.context_processor
def inject_admin_visibility():
    return {
        'admin_dashboard_visible': is_admin_ip_allowed(),
    }

def get_client_ip():
    return request.remote_addr or 'unknown'


def is_admin_ip_allowed():
    enabled = (ADMIN_USERNAME and ADMIN_PASSWORD) or ADMIN_ACCESS_TOKEN
    return bool(enabled) and get_client_ip() in ADMIN_ALLOWED_IPS


def require_admin_access(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not is_admin_ip_allowed():
            return 'Forbidden', 403

        if not session.get('admin_authenticated'):
            return redirect(url_for('admin_login'))

        return view_func(*args, **kwargs)

    return wrapped

def is_rate_limited(scope):
    now = monotonic()
    window_start = now - RATE_LIMIT_WINDOW_SECONDS
    bucket_key = (scope, get_client_ip())
    with RATE_LIMIT_LOCK:
        if len(RATE_LIMIT_BUCKETS) >= 5000 and bucket_key not in RATE_LIMIT_BUCKETS:
            stale_keys = [key for key, times in RATE_LIMIT_BUCKETS.items() if times[-1] < window_start]
            for key in stale_keys:
                del RATE_LIMIT_BUCKETS[key]
            if len(RATE_LIMIT_BUCKETS) >= 5000:
                return True

        bucket = [t for t in RATE_LIMIT_BUCKETS.get(bucket_key, []) if t >= window_start]
        if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
            return True

        RATE_LIMIT_BUCKETS[bucket_key] = bucket + [now]
        return False


@app.before_request
def secure_request():
    g.csp_nonce = secrets.token_urlsafe(24)
    if request.endpoint in {'index', 'view_clip', 'admin_login'}:
        if (request.method == 'POST' or request.endpoint == 'view_clip') and is_rate_limited(request.endpoint):
            abort(429)
    if request.method != 'POST':
        return

    session_token = session.get('_csrf_token')
    sent_token = request.headers.get('X-CSRF-Token')
    if session_token and sent_token is None:
        sent_token = request.form.get('csrf_token')
    if not sent_token or not session_token or not secrets.compare_digest(
        sent_token.encode('utf-8'), session_token.encode('utf-8')
    ):
        abort(403)


@app.errorhandler(413)
def request_too_large(_error):
    return 'حجم فایل یا متن از حد مجاز بیشتر است.', 413


def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS clips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    code TEXT UNIQUE NOT NULL,
                    content_encrypted TEXT NOT NULL,
                    password_hash TEXT,
                    expire_at DATETIME,
                    is_one_time BOOLEAN DEFAULT 0,
                    is_client_encrypted BOOLEAN DEFAULT 0,
                    was_viewed BOOLEAN DEFAULT 0,
                    creator_ip TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )''')

    # Separate table to log one-time clip creations for statistics (without storing content)
    c.execute('''CREATE TABLE IF NOT EXISTS one_time_clips_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    is_client_encrypted BOOLEAN DEFAULT 0,
                    creator_ip TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    viewed_at DATETIME
                )''')

    columns = [row[1] for row in c.execute("PRAGMA table_info(clips)").fetchall()]
    if 'is_client_encrypted' not in columns:
        c.execute('ALTER TABLE clips ADD COLUMN is_client_encrypted BOOLEAN DEFAULT 0')
    if 'creator_ip' not in columns:
        c.execute('ALTER TABLE clips ADD COLUMN creator_ip TEXT')
    if 'was_viewed' not in columns:
        c.execute('ALTER TABLE clips ADD COLUMN was_viewed BOOLEAN DEFAULT 0')

    c.execute('CREATE INDEX IF NOT EXISTS idx_clips_created_at ON clips(created_at)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_clips_creator_ip ON clips(creator_ip)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_one_time_log_created_at ON one_time_clips_log(created_at)')

    if 'attachment_encrypted' not in columns:
        c.execute('ALTER TABLE clips ADD COLUMN attachment_encrypted BLOB')
    c.execute('CREATE INDEX IF NOT EXISTS idx_clips_expire_at ON clips(expire_at)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_clips_with_attachment ON clips(id) WHERE attachment_encrypted IS NOT NULL')

    conn.commit()
    conn.close()

def get_db_connection():
    conn = sqlite3.connect(DB_NAME, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA secure_delete=ON')
    return conn

def calculate_expire_time(duration_str):
    now = datetime.now()
    if duration_str == '5m':
        return now + timedelta(minutes=5)
    elif duration_str == '10m':
        return now + timedelta(minutes=10)
    elif duration_str == '30m':
        return now + timedelta(minutes=30)
    elif duration_str == '1h':
        return now + timedelta(hours=1)
    elif duration_str == '12h':
        return now + timedelta(hours=12)
    elif duration_str == '1d':
        return now + timedelta(days=1)
    elif duration_str == '1w':
        return now + timedelta(weeks=1)
    elif duration_str == '1M':
        return now + timedelta(days=30)
    return None

def is_valid_client_payload(payload_text, has_attachment):
    try:
        payload = json.loads(payload_text)
        if not isinstance(payload, dict) or set(payload) != {'v', 'alg', 'kdf', 'iter', 'salt', 'iv', 'ct'}:
            return False
        if type(payload['v']) is not int or payload['v'] != (2 if has_attachment else 1):
            return False
        if payload['alg'] != 'AES-GCM' or payload['kdf'] != 'PBKDF2' or payload['iter'] != 250000:
            return False

        salt, iv, ciphertext = (
            base64.b64decode(payload[key], validate=True) for key in ('salt', 'iv', 'ct')
        )
        limit = MAX_CLIENT_METADATA_BYTES if has_attachment else MAX_TEXT_BYTES
        return len(salt) == 16 and len(iv) == 12 and 16 < len(ciphertext) <= limit + 16
    except (TypeError, ValueError, RecursionError, binascii.Error):
        return False


def safe_filename(name):
    name = name.replace('\\', '/').rsplit('/', 1)[-1]
    name = ''.join(char for char in name if char.isprintable()).strip().strip('. ')
    return name[:160] or 'attachment'


def purge_expired(conn):
    now = datetime.now().isoformat(sep=' ')
    conn.execute('DELETE FROM clips WHERE expire_at <= ?', (now,))


@app.cli.command('purge-expired')
def purge_expired_command():
    with closing(get_db_connection()) as conn:
        with conn:
            purge_expired(conn)
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')


def parse_db_datetime(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None

def parse_date_filter(value, end_of_day=False):
    if not value:
        return None
    try:
        base_date = datetime.strptime(value, '%Y-%m-%d')
        if end_of_day:
            return base_date + timedelta(days=1)
        return base_date
    except ValueError:
        return None

def get_stats_range():
    end_date = parse_date_filter(request.args.get('end_date'), end_of_day=True)
    start_date = parse_date_filter(request.args.get('start_date'))

    if not end_date:
        end_date = datetime.now() + timedelta(days=1)
    if not start_date:
        start_date = end_date - timedelta(days=7)

    if start_date > end_date:
        start_date, end_date = end_date - timedelta(days=7), end_date

    return start_date, end_date

def fetch_admin_stats(start_dt, end_dt):
    conn = get_db_connection()
    start_value = start_dt.isoformat(sep=' ')
    end_value = end_dt.isoformat(sep=' ')

    summary = conn.execute(
        '''SELECT
               COUNT(*) AS total_clips,
               SUM(CASE WHEN is_one_time = 1 THEN 1 ELSE 0 END) AS one_time_clips,
               SUM(CASE WHEN is_client_encrypted = 1 THEN 1 ELSE 0 END) AS client_encrypted_clips,
               COUNT(DISTINCT creator_ip) AS unique_creator_ips
           FROM clips
           WHERE created_at >= ? AND created_at < ?''',
        (start_value, end_value)
    ).fetchone()

    # Count one-time clips that were already viewed and deleted from logs
    one_time_viewed = conn.execute(
        '''SELECT COUNT(*) AS viewed_one_time FROM one_time_clips_log
           WHERE created_at >= ? AND created_at < ?''',
        (start_value, end_value)
    ).fetchone()

    daily_rows = conn.execute(
        '''SELECT date(created_at) AS bucket, COUNT(*) AS total
           FROM clips
           WHERE created_at >= ? AND created_at < ?
           GROUP BY bucket
           ORDER BY bucket''',
        (start_value, end_value)
    ).fetchall()

    # Add one-time clips from log to daily stats
    daily_log_rows = conn.execute(
        '''SELECT date(created_at) AS bucket, COUNT(*) AS total
           FROM one_time_clips_log
           WHERE created_at >= ? AND created_at < ?
           GROUP BY bucket
           ORDER BY bucket''',
        (start_value, end_value)
    ).fetchall()

    hourly_rows = conn.execute(
        '''SELECT strftime('%H', created_at) AS bucket, COUNT(*) AS total
           FROM clips
           WHERE created_at >= ? AND created_at < ?
           GROUP BY bucket
           ORDER BY bucket''',
        (start_value, end_value)
    ).fetchall()

    ip_rows = conn.execute(
        '''SELECT COALESCE(creator_ip, 'unknown') AS ip_address, COUNT(*) AS total
           FROM clips
           WHERE created_at >= ? AND created_at < ?
           GROUP BY ip_address
           ORDER BY total DESC, ip_address ASC
           LIMIT 15''',
        (start_value, end_value)
    ).fetchall()

    # Also get IP stats from one-time log
    ip_log_rows = conn.execute(
        '''SELECT COALESCE(creator_ip, 'unknown') AS ip_address, COUNT(*) AS total
           FROM one_time_clips_log
           WHERE created_at >= ? AND created_at < ?
           GROUP BY ip_address''',
        (start_value, end_value)
    ).fetchall()

    # Merge IP stats from both tables
    ip_totals = {}
    for row in ip_rows:
        ip_totals[row['ip_address']] = row['total']
    for row in ip_log_rows:
        ip_totals[row['ip_address']] = ip_totals.get(row['ip_address'], 0) + row['total']
    
    # Sort by total DESC
    top_ips_sorted = sorted(ip_totals.items(), key=lambda x: x[1], reverse=True)[:15]

    total_count = summary['total_clips'] or 0
    total_one_time_viewed = one_time_viewed['viewed_one_time'] or 0
    total_one_time = (summary['one_time_clips'] or 0) + total_one_time_viewed
    # Total clips includes both active and deleted one-time clips
    total_count_all = total_count + total_one_time_viewed
    
    # Count server-encrypted clips (non-client-encrypted clips)
    server_encrypted = conn.execute(
        '''SELECT COUNT(*) AS count FROM clips
           WHERE created_at >= ? AND created_at < ? AND is_client_encrypted = 0''',
        (start_value, end_value)
    ).fetchone()['count'] or 0

    conn.close()

    daily_labels = [row['bucket'] for row in daily_rows]
    daily_values = [row['total'] for row in daily_rows]
    
    # Merge daily log data into daily values
    daily_log_map = {row['bucket']: row['total'] for row in daily_log_rows}
    for i, label in enumerate(daily_labels):
        if label in daily_log_map:
            daily_values[i] += daily_log_map[label]
    
    # Add any date-only entries from log that aren't in clips
    for row in daily_log_rows:
        if row['bucket'] not in daily_labels:
            daily_labels.append(row['bucket'])
            daily_values.append(row['total'])
    
    # Sort by date
    if daily_labels:
        sorted_pairs = sorted(zip(daily_labels, daily_values))
        daily_labels, daily_values = zip(*sorted_pairs)
        daily_labels, daily_values = list(daily_labels), list(daily_values)
    
    hourly_map = {row['bucket']: row['total'] for row in hourly_rows}
    hourly_labels = [f'{i:02d}' for i in range(24)]
    hourly_values = [hourly_map.get(f'{i:02d}', 0) for i in range(24)]

    return {
        'summary': {
            'total_clips': total_count_all,
            'one_time_clips': total_one_time,
            'client_encrypted_clips': summary['client_encrypted_clips'] or 0,
            'server_encrypted_clips': server_encrypted,
            'unique_creator_ips': summary['unique_creator_ips'] or 0,
        },
        'daily': {
            'labels': daily_labels,
            'values': daily_values,
        },
        'hourly': {
            'labels': hourly_labels,
            'values': hourly_values,
        },
        'top_ips': [
            {
                'ip_address': ip_addr,
                'total': total,
                'share': round((total / total_count_all) * 100, 2) if total_count_all else 0,
            }
            for ip_addr, total in top_ips_sorted
        ],
    }

def handle_clip_view(code, password_input=None, is_submit=False):
    with closing(get_db_connection()) as conn, conn:
        clip = conn.execute('SELECT * FROM clips WHERE code = ?', (code,)).fetchone()
        if not clip:
            return None, False, 'کد وارد شده معتبر نیست.'

        expiry = parse_db_datetime(clip['expire_at'])
        if expiry and datetime.now() >= expiry:
            conn.execute('DELETE FROM clips WHERE id = ?', (clip['id'],))
            return None, False, 'این کلیپ منقضی شده است.'

        if clip['password_hash']:
            if not is_submit:
                return None, True, None
            if not password_input or not check_password_hash(clip['password_hash'], password_input):
                return None, True, 'رمز عبور اشتباه است.'

        attachment = clip['attachment_encrypted']
        if attachment is not None and clip['is_one_time'] and not is_submit:
            return {'confirm_one_time_file': True}, False, None

        if clip['is_client_encrypted']:
            result = {'client_encrypted_payload': clip['content_encrypted']}
        else:
            result = {'clip_content': cipher_suite.decrypt(clip['content_encrypted']).decode('utf-8')}
            if attachment is not None:
                name, attachment = cipher_suite.decrypt(attachment).split(b'\0', 1)
                result['attachment_name'] = name.decode('utf-8')

        if attachment is not None:
            result['attachment_data'] = base64.b64encode(attachment).decode('ascii')

        if clip['is_one_time']:
            deleted = conn.execute('DELETE FROM clips WHERE id = ?', (clip['id'],)).rowcount
            if not deleted:
                return None, False, 'کد وارد شده معتبر نیست.'
            conn.execute(
                'INSERT INTO one_time_clips_log (is_client_encrypted, creator_ip, created_at, viewed_at) '
                'VALUES (?, ?, ?, ?)',
                (clip['is_client_encrypted'], clip['creator_ip'], clip['created_at'], datetime.now().isoformat(sep=' ')),
            )
        return result, False, None


@app.route('/favicon.ico')
def favicon():
    return send_from_directory(os.path.join(app.root_path, 'static'), 'favicon.ico', mimetype='image/vnd.microsoft.icon')

@app.route('/', methods=['GET', 'POST'])
def index():
    active_tab = 'create'
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'create':
            content = request.form.get('content', '')
            duration = request.form.get('duration', '5m')
            expiry = calculate_expire_time(duration)
            is_one_time = request.form.get('one_time') == 'on'
            is_client_encrypted = request.form.get('is_client_encrypted') == '1'
            files = [file for file in request.files.getlist('attachment') if file.filename]
            if len(files) > 1 or not expiry:
                abort(400)

            attachment = None
            if files:
                limit = MAX_FILE_BYTES + (16 if is_client_encrypted else 0)
                data = files[0].stream.read(limit + 1)
                if len(data) > limit:
                    abort(413)
                if is_client_encrypted:
                    if len(data) < 16:
                        abort(400)
                    attachment = data
                else:
                    name = safe_filename(files[0].filename).encode('utf-8')
                    attachment = cipher_suite.encrypt(name + b'\0' + data)

            if not content and attachment is None:
                flash('متن یا فایل را وارد کنید.', 'error')
                return redirect(url_for('index'))

            if is_client_encrypted:
                if not is_valid_client_payload(content, attachment is not None):
                    abort(400)
                encrypted_content = content
            else:
                plain_content = content.encode('utf-8')
                if len(plain_content) > MAX_TEXT_BYTES:
                    abort(413)
                encrypted_content = cipher_suite.encrypt(plain_content)

            code = secrets.token_urlsafe(24) if attachment is not None else str(secrets.randbelow(1000000)).zfill(6)
            try:
                with closing(get_db_connection()) as conn, conn:
                    purge_expired(conn)
                    if attachment is not None:
                        used = conn.execute(
                            'SELECT COALESCE(SUM(length(attachment_encrypted) + length(content_encrypted)), 0) '
                            'FROM clips WHERE attachment_encrypted IS NOT NULL'
                        ).fetchone()[0]
                        if used + len(attachment) + len(encrypted_content) > MAX_ATTACHMENT_STORAGE:
                            abort(503, 'ظرفیت پیوست‌ها پر است. کمی بعد دوباره تلاش کنید.')
                    conn.execute(
                        'INSERT INTO clips (code, content_encrypted, expire_at, is_one_time, is_client_encrypted, '
                        'creator_ip, attachment_encrypted) VALUES (?, ?, ?, ?, ?, ?, ?)',
                        (code, encrypted_content, expiry.isoformat(sep=' '), is_one_time, is_client_encrypted,
                         get_client_ip(), attachment),
                    )
            except sqlite3.IntegrityError:
                flash('خطا در ایجاد کد، لطفاً دوباره تلاش کنید.', 'error')
                return redirect(url_for('index'))
            return render_template('index.html', created_code=code)

        if action == 'view':
            active_tab = 'view'
            mode = request.form.get('view_mode')
            code = request.form.get('code', '').strip()
            if mode == 'text':
                digits = request.form.getlist('code_digit')
                if len(digits) == 6 and all(re.fullmatch(r'[0-9۰-۹٠-٩]', digit) for digit in digits):
                    code = ''.join(digits).translate(CODE_DIGIT_TRANSLATION)
                else:
                    code = ''
            if not CODE_PATTERN.fullmatch(code) or (mode == 'file' and len(code) != 32):
                flash('کد وارد شده معتبر نیست.', 'error')
                return render_template('index.html', active_tab=active_tab, view_mode=mode)
            return redirect(url_for('view_clip', code=code), code=303)

    return render_template('index.html', active_tab=active_tab)

def admin_login():
    if not is_admin_ip_allowed():
        return 'Forbidden', 403

    # If neither username/password nor token is configured, block access to avoid accidental exposure
    if not (ADMIN_USERNAME and ADMIN_PASSWORD) and not ADMIN_ACCESS_TOKEN:
        return 'Forbidden', 403

    if request.method == 'POST':
        # prefer username/password if provided
        if ADMIN_USERNAME and ADMIN_PASSWORD:
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '').strip()
            if secrets.compare_digest(username, ADMIN_USERNAME) and secrets.compare_digest(password, ADMIN_PASSWORD):
                session['admin_authenticated'] = True
                return redirect(url_for('admin_dashboard'))
            flash('نام کاربری یا رمز عبور اشتباه است.', 'error')
        else:
            token = request.form.get('token', '').strip()
            if ADMIN_ACCESS_TOKEN and secrets.compare_digest(token, ADMIN_ACCESS_TOKEN):
                session['admin_authenticated'] = True
                return redirect(url_for('admin_dashboard'))
            flash('توکن مدیریتی نادرست است.', 'error')

    return render_template('admin_login.html')

@require_admin_access
def admin_logout():
    session.pop('admin_authenticated', None)
    return redirect(url_for('admin_login'))

@require_admin_access
def admin_dashboard():
    start_dt, end_dt = get_stats_range()
    dashboard_data = fetch_admin_stats(start_dt, end_dt)
    return render_template(
        'admin_dashboard.html',
        dashboard_data=dashboard_data,
        start_date=start_dt.date().isoformat(),
        end_date=(end_dt - timedelta(days=1)).date().isoformat(),
        admin_token_enabled=bool(ADMIN_ACCESS_TOKEN),
    )

@require_admin_access
def admin_api_stats():
    start_dt, end_dt = get_stats_range()
    return jsonify(fetch_admin_stats(start_dt, end_dt))

@app.route('/<code>', methods=['GET', 'POST'])
def view_clip(code):
    if not CODE_PATTERN.fullmatch(code) or request.method == 'HEAD':
        abort(404)

    is_submit = request.method == 'POST'
    password = request.form.get('password_view', '') if is_submit else None
    content, requires_password, error = handle_clip_view(code, password, is_submit)
    if error:
        flash(error, 'error')
    if requires_password:
        return render_template('index.html', direct_code=code, requires_password=True)
    return render_template('index.html', direct_code=code, **(content or {})), 404 if error else 200


@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    if request.endpoint not in {'static', 'favicon', 'local_chart_js'}:
        response.headers['Cache-Control'] = 'no-store'
    nonce = getattr(g, 'csp_nonce', '')
    response.headers['Content-Security-Policy'] = (
        "default-src 'none'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        "style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    if app.config['SESSION_COOKIE_SECURE'] and request.is_secure:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000'
    return response


# Serve a local copy of Chart.js if provided next to the project (chart.umd.min.js),
# otherwise fall back to a copy inside the static folder named 'chart.umd.min.js'.
@app.route('/static/chart.umd.min.js')
def local_chart_js():
    local_file = os.path.join(os.path.dirname(__file__), 'chart.umd.min.js')
    if os.path.exists(local_file):
        return send_from_directory(os.path.dirname(__file__), 'chart.umd.min.js', mimetype='application/javascript')
    # fallback to static folder
    return send_from_directory(os.path.join(app.root_path, 'static'), 'chart.umd.min.js', mimetype='application/javascript')


# Register admin routes under the secret path (or '/admin' fallback)
admin_base = f"/{ADMIN_SECRET_PATH}" if ADMIN_SECRET_PATH else '/admin'
app.add_url_rule(f"{admin_base}/login", endpoint='admin_login', view_func=admin_login, methods=['GET', 'POST'])
app.add_url_rule(f"{admin_base}/logout", endpoint='admin_logout', view_func=admin_logout)
app.add_url_rule(f"{admin_base}", endpoint='admin_dashboard', view_func=admin_dashboard)
app.add_url_rule(f"{admin_base}/api/stats", endpoint='admin_api_stats', view_func=admin_api_stats)

if __name__ == '__main__':
    init_db()
    context = ('cert.pem', 'key.pem')
    if os.path.exists(context[0]) and os.path.exists(context[1]):
        app.run(debug=False, host='127.0.0.1', port=5091, ssl_context=context)
    else:
        app.run(debug=False, host='127.0.0.1', port=5090)

