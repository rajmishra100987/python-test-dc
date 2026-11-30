# -*- coding: utf-8 -*-
"""
Python port of 'New dc server by raj mishra'
Backend: fbchat-muqit (group chats only, NO E2EE)
Cookies: c_user + xs (fr optional) | Domain: .messenger.com
"""
import os, sys, json, time, hmac, hashlib, base64, secrets, tempfile
import asyncio, threading, logging, warnings
from datetime import datetime
from flask import Flask, request, jsonify, make_response

# ---------- Silence all logs ----------
logging.disable(logging.CRITICAL)
warnings.filterwarnings("ignore")
app = Flask(__name__)
app.logger.disabled = True
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024

try:
    from fbchat_muqit import Client as FBClient
    HAS_FBCHAT = True
except ImportError:
    FBClient = None
    HAS_FBCHAT = False

COOKIE_DOMAIN = os.environ.get('COOKIE_DOMAIN', '.messenger.com')
PORT = int(os.environ.get('PORT', 3000))
DB_FILE = './tasks.json'
JSONBIN_BIN_ID = os.environ.get('JSONBIN_BIN_ID', '')
JSONBIN_API_KEY = os.environ.get('JSONBIN_API_KEY', '')

SESSION_SECRET = (os.environ.get('SESSION_SECRET') or secrets.token_hex(32)).encode()
USER_CREDS = {'username': os.environ.get('APP_USER', 'vampire rulex owner'),
              'password': os.environ.get('APP_PASSWORD', 'raj mishra')}
ADMIN_CREDS = {'username': os.environ.get('ADMIN_USER', 'vampire owner raj'),
               'password': os.environ.get('ADMIN_PASSWORD', 'madhu mishra')}

MAX_ACTIVE_TASKS = 1000
CONNECT_TIMEOUT_MS = 25000
SEND_TIMEOUT_MS = 15000
PRIMARY_RETRIES = 3
BACKUP_RETRIES = 2
BACKOFF_STEPS_MS = [15000, 30000, 60000, 120000, 300000]
SEND_RETRY_BACKOFF_MS = [3000, 6000, 12000, 30000, 60000]
SAVE_MIN_INTERVAL_MS = 30000
SAVE_DEBOUNCE_MS = 5000
MAX_LOG_LINES = 35
RESTORE_STAGGER_MS = 250

active_tasks = {}
_tasks_lock = threading.Lock()
_state = {'shutting_down': False, 'save_timer': None,
          'save_in_progress': False, 'last_save_at': 0, 'save_dirty': False}

# ============ Background asyncio loop ============
_bg_loop = None
_bg_thread = None

def _ensure_bg_loop():
    global _bg_loop, _bg_thread
    if _bg_loop is not None:
        return _bg_loop
    _bg_loop = asyncio.new_event_loop()
    def _runner():
        asyncio.set_event_loop(_bg_loop)
        _bg_loop.run_forever()
    _bg_thread = threading.Thread(target=_runner, daemon=True, name='async-bg')
    _bg_thread.start()
    return _bg_loop

def submit_async(coro):
    return asyncio.run_coroutine_threadsafe(coro, _ensure_bg_loop())

def run_async(coro, timeout=None):
    return submit_async(coro).result(timeout=timeout)

# ============ Helpers ============
def timing_safe_equal(a, b):
    a_b = str(a or '').encode('utf-8')
    b_b = str(b or '').encode('utf-8')
    if len(a_b) != len(b_b):
        return False
    return hmac.compare_digest(a_b, b_b)

def b64url_encode(data):
    if isinstance(data, str):
        data = data.encode('utf-8')
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')

def b64url_decode(s):
    if isinstance(s, str):
        s = s.encode('ascii')
    pad = 4 - (len(s) % 4)
    if pad != 4:
        s += b'=' * pad
    return base64.urlsafe_b64decode(s)

def sign_token(payload):
    exp = int(time.time() * 1000) + 24 * 60 * 60 * 1000
    data = dict(payload); data['exp'] = exp
    data_str = b64url_encode(json.dumps(data))
    sig = b64url_encode(hmac.new(SESSION_SECRET, data_str.encode(), hashlib.sha256).digest())
    return f"{data_str}.{sig}"

def verify_token(token):
    try:
        if not token or not isinstance(token, str) or '.' not in token:
            return None
        data, sig = token.split('.', 1)
        expected = b64url_encode(hmac.new(SESSION_SECRET, data.encode(), hashlib.sha256).digest())
        if not timing_safe_equal(sig, expected):
            return None
        parsed = json.loads(b64url_decode(data))
        if not isinstance(parsed.get('exp'), (int, float)):
            return None
        if time.time() * 1000 > parsed['exp']:
            return None
        return parsed
    except Exception:
        return None

def get_session_role(req):
    auth = req.headers.get('Authorization', '')
    bearer = auth[7:].strip() if auth.startswith('Bearer ') else ''
    token = bearer or req.cookies.get('dc_session', '')
    v = verify_token(token)
    return v.get('role') if v else None

def require_user_auth(fn):
    def wrapper(*a, **kw):
        if get_session_role(request) not in ('user', 'admin'):
            return jsonify(success=False, error='Unauthorized. Please login first.'), 401
        return fn(*a, **kw)
    wrapper.__name__ = fn.__name__
    return wrapper

def require_admin_auth(fn):
    def wrapper(*a, **kw):
        if get_session_role(request) != 'admin':
            return jsonify(success=False, error='Admin access required.'), 403
        return fn(*a, **kw)
    wrapper.__name__ = fn.__name__
    return wrapper

def parse_raw_cookies(cookie_string):
    out = {}
    if not cookie_string or not cookie_string.strip():
        return out
    for part in cookie_string.split(';'):
        part = part.strip()
        if not part or '=' not in part:
            continue
        k, v = part.split('=', 1)
        if k.strip():
            out[k.strip()] = v.strip()
    return out

def extract_uid(cookie_string):
    p = parse_raw_cookies(cookie_string)
    return p.get('c_user') or p.get('uid') or None

def mask_cookie_preview(s):
    if not s or not s.strip():
        return 'None'
    uid = extract_uid(s)
    ln = len(s.strip())
    return f"c_user={uid} ({ln} chars)" if uid else f"Configured ({ln} chars)"

def push_log(task, msg):
    if not task or 'logs' not in task:
        return
    task['logs'].append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")
    if len(task['logs']) > MAX_LOG_LINES:
        task['logs'] = task['logs'][-MAX_LOG_LINES:]

def format_clock(ts):
    if not ts:
        return '-'
    try:
        return datetime.fromtimestamp(ts / 1000).strftime('%H:%M:%S')
    except Exception:
        return '-'

def uptime_string(start_ts):
    diff = max(0, int(time.time() * 1000) - int(start_ts or time.time() * 1000))
    d = diff // 86400000; h = (diff % 86400000) // 3600000; m = (diff % 3600000) // 60000
    return f"{d}d {h}h {m}m"

def backoff_for(fail_count):
    if fail_count <= 0:
        return BACKOFF_STEPS_MS[0]
    return BACKOFF_STEPS_MS[min(fail_count - 1, len(BACKOFF_STEPS_MS) - 1)]

async def interruptible_sleep(ms):
    step = 1000
    for elapsed in range(0, ms, step):
        if _state['shutting_down']:
            return False
        await asyncio.sleep(min(step, ms - elapsed) / 1000.0)
    return not _state['shutting_down']

async def with_timeout(coro, ms, label):
    try:
        return await asyncio.wait_for(coro, timeout=ms / 1000.0)
    except asyncio.TimeoutError:
        raise Exception(f"{label} timeout {ms}ms")

# ============ fbchat-muqit wrappers ============
def _write_cookies_file(cookie_string, domain=COOKIE_DOMAIN):
    cookies = parse_raw_cookies(cookie_string)
    if not cookies.get('c_user') or not cookies.get('xs'):
        raise Exception('Cookies wrong: c_user ya xs cookie missing hai')

    cookie_list = []
    for name, value in cookies.items():
        cookie_list.append({
            "name": name,
            "value": value,
            "domain": domain,
            "path": "/",
            "secure": True,
            "httpOnly": True,
        })

    fd, path = tempfile.mkstemp(suffix='.json', prefix='fbck_')
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(cookie_list, f)

    return path, cookies['c_user'], cookie_list

async def _client_connect(client):
    if hasattr(client, '__aenter__'):
        await client.__aenter__()
    elif hasattr(client, 'connect'):
        await client.connect()
    else:
        raise Exception('Client connect method not available')

async def _client_disconnect(client):
    if not client:
        return
    try:
        if hasattr(client, '__aexit__'):
            await client.__aexit__(None, None, None)
        elif hasattr(client, 'disconnect'):
            await client.disconnect()
    except Exception:
        pass

async def _client_send(client, thread_id, text):
    for name in ('send_message', 'sendMessage'):
        if hasattr(client, name):
            method = getattr(client, name)
            try:
                return await method(text=text, thread_id=str(thread_id))
            except TypeError:
                try:
                    return await method(text, str(thread_id))
                except TypeError:
                    return await method(str(thread_id), text)
    raise Exception('send_message/sendMessage method client par nahi mila')

async def _client_get_name(client):
    for attr in ('name', 'user_name', 'userName', 'displayName'):
        if hasattr(client, attr):
            try:
                v = getattr(client, attr)
                if v:
                    return str(v)
            except Exception:
                pass
    return ''

async def _client_threads(client):
    for name in ('fetch_threads', 'get_thread_list', 'fetch_thread_list',
                 'fetchThreads', 'getThreadList', 'list_threads'):
        if not hasattr(client, name):
            continue
        method = getattr(client, name)
        try:
            try:
                result = await with_timeout(method(50, None, ['INBOX']), 15000, name)
            except TypeError:
                try:
                    result = await with_timeout(method(50), 15000, name)
                except TypeError:
                    result = await with_timeout(method(), 15000, name)
            items = result if isinstance(result, list) else (
                getattr(result, 'threads', None) or
                getattr(result, 'data', None) or []
            )
            out = []
            for item in items:
                if isinstance(item, dict):
                    tid = item.get('id') or item.get('thread_id') or item.get('threadID') or ''
                    nm  = item.get('name') or item.get('thread_name') or 'Unnamed'
                    isg = bool(item.get('is_group') or item.get('isGroup'))
                else:
                    tid = getattr(item, 'id', '') or getattr(item, 'thread_id', '')
                    nm  = getattr(item, 'name', 'Unnamed')
                    isg = bool(getattr(item, 'is_group', False))
                if tid:
                    out.append({'uid': str(tid), 'name': str(nm), 'isGroup': isg})
            return {'supported': True, 'threads': out,
                    'note': f'{len(out)} non-E2EE chats/groups mile.' if out else 'Koi chat/group nahi mila.'}
        except Exception:
            continue
    return {'supported': False, 'threads': [],
            'note': 'Installed fbchat-muqit mein thread-list method expose nahi mila; Group/User UID manually daal do.'}

async def create_connected_client(cookie_string):
    if not HAS_FBCHAT:
        raise Exception('fbchat-muqit install nahi hai: pip install fbchat-muqit')
    path, uid, cookie_list = _write_cookies_file(cookie_string, COOKIE_DOMAIN)
    client = None
    last_err = None

    init_attempts = [
        lambda: FBClient(cookies_file_path=path),
        lambda: FBClient(cookie_path=path),
        lambda: FBClient(cookies=cookie_list),
    ]

    for make_client in init_attempts:
        try:
            client = make_client()
            await with_timeout(_client_connect(client), CONNECT_TIMEOUT_MS, 'connect')
            return client, str(uid), path
        except TypeError as e:
            last_err = e
            await _client_disconnect(client)
            client = None
            continue
        except Exception as e:
            last_err = e
            await _client_disconnect(client)
            client = None
            break

    try:
        os.unlink(path)
    except OSError:
        pass
    raise Exception(f'Cookies wrong ya login fail ({type(last_err).__name__}): {last_err}')

# ============ SAVE / LOAD ============
def schedule_save(force=False):
    _state['save_dirty'] = True
    if force:
        if _state['save_timer']:
            _state['save_timer'].cancel()
            _state['save_timer'] = None
        return do_save()
    if _state['save_timer']:
        return
    wait_ms = max(SAVE_DEBOUNCE_MS, SAVE_MIN_INTERVAL_MS - (int(time.time()*1000) - _state['last_save_at']))
    t = threading.Timer(wait_ms / 1000.0, _timer_save)
    _state['save_timer'] = t
    t.daemon = True
    t.start()

def _timer_save():
    _state['save_timer'] = None
    do_save()

def do_save():
    if _state['save_in_progress']:
        _state['save_dirty'] = True
        return
    _state['save_in_progress'] = True
    _state['save_dirty'] = False
    _state['last_save_at'] = int(time.time() * 1000)
    out = {}
    with _tasks_lock:
        for tid, t in active_tasks.items():
            if t.get('status') != 'running':
                continue
            out[tid] = {
                'cookies': t.get('cookies', ''),
                'backupCookies': t.get('backupCookies', ''),
                'threadId': t.get('threadId', ''),
                'hatersName': t.get('hatersName', ''),
                'messages': t.get('messages', []),
                'delaySec': t.get('delaySec', 10),
                'status': 'running',
                'startTime': t.get('startTime', 0),
                'lastMessage': t.get('lastMessage', ''),
                'lastSentAt': t.get('lastSentAt', 0),
                'nextMessageAt': t.get('nextMessageAt', 0),
                'accountUid': t.get('accountUid', ''),
                'accountName': t.get('accountName', ''),
                'logs': (t.get('logs') or [])[-MAX_LOG_LINES:],
                'activeCookieSource': t.get('activeCookieSource', 'primary'),
            }
    try:
        payload = json.dumps(out)
        if JSONBIN_BIN_ID and JSONBIN_API_KEY:
            import urllib.request
            req = urllib.request.Request(
                f"https://api.jsonbin.io/v3/b/{JSONBIN_BIN_ID}",
                data=payload.encode('utf-8'), method='PUT',
                headers={'Content-Type': 'application/json', 'X-Master-Key': JSONBIN_API_KEY},
            )
            urllib.request.urlopen(req, timeout=15).read()
        else:
            with open(DB_FILE, 'w', encoding='utf-8') as f:
                f.write(json.dumps(out, indent=2, ensure_ascii=False))
    except Exception:
        pass
    finally:
        _state['save_in_progress'] = False
        if _state['save_dirty'] and not _state['shutting_down']:
            schedule_save(False)

def load_tasks():
    try:
        data = None
        if JSONBIN_BIN_ID and JSONBIN_API_KEY:
            import urllib.request
            req = urllib.request.Request(
                f"https://api.jsonbin.io/v3/b/{JSONBIN_BIN_ID}/latest",
                headers={'X-Master-Key': JSONBIN_API_KEY},
            )
            data = json.loads(urllib.request.urlopen(req, timeout=15).read()).get('record')
        elif os.path.exists(DB_FILE):
            with open(DB_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
        if not isinstance(data, dict):
            return
        to_restore = []
        for tid, td in data.items():
            if len(active_tasks) >= MAX_ACTIVE_TASKS:
                break
            if not td or td.get('status') != 'running':
                continue
            raw_c = td.get('cookies', '')
            t = {
                'cookies': raw_c,
                'backupCookies': td.get('backupCookies', ''),
                'threadId': str(td.get('threadId', '')),
                'hatersName': td.get('hatersName', ''),
                'messages': td.get('messages') or ['Hello'],
                'delaySec': max(2, int(td.get('delaySec') or 10)),
                'logs': (td.get('logs') or [])[-MAX_LOG_LINES:],
                'status': 'running',
                'startTime': td.get('startTime') or int(time.time() * 1000),
                'lastMessage': td.get('lastMessage', ''),
                'lastSentAt': td.get('lastSentAt', 0),
                'nextMessageAt': int(time.time() * 1000) + 2000,
                'accountUid': td.get('accountUid') or extract_uid(raw_c) or '',
                'accountName': td.get('accountName', ''),
                'activeCookieSource': td.get('activeCookieSource', 'primary'),
                'forceReconnect': False,
                'client': None,
                'cookiesPath': None,
                'connectFailCount': 0,
                'sendFailCount': 0,
            }
            active_tasks[tid] = t
            push_log(t, '♻️ Auto-restored after restart.')
            to_restore.append(tid)
        for i, tid in enumerate(to_restore):
            if _state['shutting_down']:
                break
            if i > 0:
                time.sleep(RESTORE_STAGGER_MS / 1000.0)
            submit_async(run_persistent_task(tid))
    except Exception:
        pass

# ============ HEALTH & AUTH ============
@app.route('/', methods=['HEAD'])
def head_root():
    return '', 200

@app.route('/ping', methods=['GET'])
def ping():
    return 'Pong'

@app.route('/health', methods=['GET'])
def health():
    import resource
    rss_mb = None
    try:
        rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0 * 10) / 10
    except Exception:
        rss_mb = None
    return jsonify(status='ONLINE', name='New dc server by raj mishra',
                   uptime=round(time.time() - _start_time),
                   isShuttingDown=_state['shutting_down'],
                   maxActiveTasks=MAX_ACTIVE_TASKS,
                   activeTasks=len(active_tasks), rssMB=rss_mb)

_start_time = time.time()

def _json_form():
    return (request.get_json(silent=True) or request.form or {})

@app.route('/api/login', methods=['POST'])
def api_login():
    b = _json_form()
    username = str(b.get('username', '')).strip()
    password = str(b.get('password', ''))
    role = None
    if timing_safe_equal(username, USER_CREDS['username']) and timing_safe_equal(password, USER_CREDS['password']):
        role = 'user'
    elif timing_safe_equal(username, ADMIN_CREDS['username']) and timing_safe_equal(password, ADMIN_CREDS['password']):
        role = 'admin'
    if not role:
        return jsonify(success=False, error='Username ya password galat hai.'), 401
    token = sign_token({'role': role})
    resp = make_response(jsonify(success=True, role=role, token=token))
    resp.set_cookie('dc_session', token, max_age=86400, path='/', samesite='Lax')
    return resp

@app.route('/api/admin/login', methods=['POST'])
def api_admin_login():
    b = _json_form()
    username = str(b.get('username', '')).strip()
    password = str(b.get('password', ''))
    if not (timing_safe_equal(username, ADMIN_CREDS['username']) and timing_safe_equal(password, ADMIN_CREDS['password'])):
        return jsonify(success=False, error='Admin username ya password galat hai.'), 401
    token = sign_token({'role': 'admin'})
    resp = make_response(jsonify(success=True, role='admin', token=token))
    resp.set_cookie('dc_session', token, max_age=86400, path='/', samesite='Lax')
    return resp

@app.route('/api/logout', methods=['POST'])
def api_logout():
    resp = make_response(jsonify(success=True))
    resp.set_cookie('dc_session', '', max_age=0, path='/', samesite='Lax')
    return resp

# ============ COOKIE CHECK / EXTRACT ============
@app.route('/api/check-cookies', methods=['POST'])
@require_user_auth
def check_cookies():
    raw = str(_json_form().get('cookies', '')).strip()
    if not raw:
        return jsonify(success=False, error='Cookies wrong: empty input.'), 400
    async def _go():
        client, uid, path = await create_connected_client(raw)
        name = await _client_get_name(client)
        await _client_disconnect(client)
        try: os.unlink(path)
        except: pass
        return uid, name
    try:
        uid, name = run_async(_go(), timeout=40)
        return jsonify(success=True, valid=True, uid=uid, name=name or 'Not exposed by client',
                       message=f'Cookies valid hain! UID: {uid}')
    except Exception as e:
        return jsonify(success=False, valid=False, error=str(e)), 400

@app.route('/api/extract-chats', methods=['POST'])
@require_user_auth
def extract_chats():
    raw = str(_json_form().get('cookies', '')).strip()
    if not raw:
        return jsonify(success=False, error='Cookies wrong: empty input.'), 400
    async def _go():
        client, uid, path = await create_connected_client(raw)
        try:
            info = await _client_threads(client)
        finally:
            await _client_disconnect(client)
            try: os.unlink(path)
            except: pass
        return uid, info
    try:
        uid, info = run_async(_go(), timeout=45)
        return jsonify(success=True, uid=uid, supported=info['supported'],
                       note=info['note'], threads=info['threads'])
    except Exception as e:
        return jsonify(success=False, error=str(e)), 400

# ============ START TASK ============
@app.route('/start-task', methods=['POST'])
@require_user_auth
def start_task():
    try:
        if len(active_tasks) >= MAX_ACTIVE_TASKS:
            return jsonify(success=False, error=f'Max limit ({MAX_ACTIVE_TASKS}) reached.'), 429
        b = _json_form()
        cookies = str(b.get('cookies', '')).strip()
        backup = str(b.get('backupCookies', '')).strip()
        thread_id = str(b.get('threadId', '')).strip()
        haters = str(b.get('hatersName', '')).strip()
        messages_raw = str(b.get('messages', '')).strip()
        delay = int(b.get('delay') or 10)

        if not cookies: return jsonify(success=False, error='Cookies required'), 400
        if not thread_id: return jsonify(success=False, error='Thread ID required'), 400
        if not messages_raw: return jsonify(success=False, error='Messages required'), 400

        msg_list = [m.strip() for m in messages_raw.split('\n') if m.strip()]
        if not msg_list:
            return jsonify(success=False, error='No valid messages'), 400

        task_id = secrets.token_hex(4)
        while task_id in active_tasks:
            task_id = secrets.token_hex(4)

        if backup and backup == cookies:
            backup = ''

        task = {
            'cookies': cookies, 'backupCookies': backup,
            'threadId': thread_id, 'hatersName': haters,
            'messages': msg_list, 'delaySec': max(2, delay),
            'logs': [], 'status': 'running',
            'startTime': int(time.time() * 1000),
            'lastMessage': '-', 'lastSentAt': 0,
            'nextMessageAt': int(time.time() * 1000),
            'accountUid': extract_uid(cookies) or '',
            'accountName': '', 'activeCookieSource': 'primary',
            'forceReconnect': False, 'client': None, 'cookiesPath': None,
            'connectFailCount': 0, 'sendFailCount': 0,
        }
        push_log(task, f'Task {task_id} created for UID/Thread {thread_id}.')
        if backup: push_log(task, '🛡️ Backup cookies enabled.')
        active_tasks[task_id] = task

        schedule_save(force=True)
        submit_async(run_persistent_task(task_id))
        return jsonify(success=True, taskId=task_id)
    except Exception as e:
        return jsonify(success=False, error=str(e)), 500

# ============ UPDATE COOKIES ============
@app.route('/update-cookies/<task_id>', methods=['POST'])
@require_user_auth
def update_cookies(task_id):
    t = active_tasks.get(task_id)
    if not t or t.get('status') != 'running':
        return jsonify(success=False, message='Task not found or not running.'), 404
    b = _json_form()
    nc = str(b.get('newCookies', '') or '').strip()
    nb = b.get('newBackup', None)
    if nc:
        t['cookies'] = nc
        t['accountUid'] = extract_uid(nc) or t.get('accountUid', '')
    if nb is not None:
        nb = str(nb).strip()
        if nb and nb == t['cookies']:
            nb = ''
        t['backupCookies'] = nb
    t['forceReconnect'] = True
    t['activeCookieSource'] = 'primary'
    t['connectFailCount'] = 0
    push_log(t, '🔄 Cookies updated. Reconnecting...')
    schedule_save(force=True)
    return jsonify(success=True, message='Cookies updated! Bot next cycle mein nayi cookies use karega.')

# ============ PERSISTENT TASK RUNNER ============
async def run_persistent_task(task_id):
    t = active_tasks.get(task_id)
    if not t:
        return
    msg_index = 0
    loop_count = 1

    async def try_connect(raw):
        client, uid, path = await create_connected_client(raw)
        name = await _client_get_name(client)
        return client, uid, name, path

    async def do_disconnect():
        c = t.get('client'); t['client'] = None
        if c:
            await _client_disconnect(c)
        p = t.get('cookiesPath'); t['cookiesPath'] = None
        if p:
            try: os.unlink(p)
            except: pass

    while (task_id in active_tasks and t.get('status') == 'running'
           and not _state['shutting_down']):
        try:
            if t.get('forceReconnect'):
                t['forceReconnect'] = False
                await do_disconnect()

            if not t.get('client'):
                connected = False

                # PRIMARY
                for i in range(1, PRIMARY_RETRIES + 1):
                    if task_id not in active_tasks or t.get('status') != 'running' or _state['shutting_down']:
                        return
                    push_log(t, f'🔌 [PRIMARY] Attempt {i}/{PRIMARY_RETRIES}...')
                    schedule_save(False)
                    try:
                        client, uid, name, path = await try_connect(t['cookies'])
                        t['client'] = client; t['cookiesPath'] = path
                        t['accountUid'] = uid or extract_uid(t['cookies']) or ''
                        t['accountName'] = name or ''
                        t['activeCookieSource'] = 'primary'
                        t['connectFailCount'] = 0
                        push_log(t, f'✅ Primary connected! (UID: {t["accountUid"] or "N/A"})')
                        schedule_save(True)
                        connected = True
                        break
                    except Exception as e:
                        push_log(t, f'⚠️ Primary {i}/{PRIMARY_RETRIES} failed: {e}')
                        schedule_save(False)
                        if i < PRIMARY_RETRIES:
                            if not await interruptible_sleep(5000):
                                return

                # BACKUP
                if not connected and t.get('backupCookies'):
                    push_log(t, '🔄 Primary fail. Backup try...')
                    schedule_save(False)
                    for i in range(1, BACKUP_RETRIES + 1):
                        if task_id not in active_tasks or t.get('status') != 'running' or _state['shutting_down']:
                            return
                        push_log(t, f'🔌 [BACKUP] Attempt {i}/{BACKUP_RETRIES}...')
                        schedule_save(False)
                        try:
                            client, uid, name, path = await try_connect(t['backupCookies'])
                            t['client'] = client; t['cookiesPath'] = path
                            t['accountUid'] = uid or extract_uid(t['backupCookies']) or ''
                            t['accountName'] = name or ''
                            t['activeCookieSource'] = 'backup'
                            t['connectFailCount'] = 0
                            push_log(t, f'✅ Backup connected! (UID: {t["accountUid"] or "N/A"})')
                            schedule_save(True)
                            connected = True
                            break
                        except Exception as e:
                            push_log(t, f'⚠️ Backup {i}/{BACKUP_RETRIES} failed: {e}')
                            schedule_save(False)
                            if i < BACKUP_RETRIES:
                                if not await interruptible_sleep(5000):
                                    return

                if not connected:
                    t['connectFailCount'] += 1
                    t['activeCookieSource'] = 'primary'
                    wait = backoff_for(t['connectFailCount'])
                    t['nextMessageAt'] = int(time.time() * 1000) + wait
                    push_log(t, f'🔁 Connect retry #{t["connectFailCount"]} in {round(wait/1000)}s...')
                    schedule_save(False)
                    if not await interruptible_sleep(wait):
                        return
                    continue

            # SEND
            msgs = t.get('messages') or ['Hello']
            if msg_index >= len(msgs):
                msg_index = 0
            raw_msg = msgs[msg_index] or 'Hello'
            final_msg = f"{t['hatersName']} {raw_msg}" if t.get('hatersName') else raw_msg
            try:
                await with_timeout(_client_send(t['client'], t['threadId'], final_msg),
                                   SEND_TIMEOUT_MS, 'sendMessage')
                now = int(time.time() * 1000)
                t['lastMessage'] = final_msg
                t['lastSentAt'] = now
                t['nextMessageAt'] = now + t['delaySec'] * 1000
                src = t['activeCookieSource'].upper()
                push_log(t, f'🚀 [{src}] Sent: {final_msg}')
                t['sendFailCount'] = 0
                msg_index += 1
                if msg_index >= len(msgs):
                    msg_index = 0; loop_count += 1
                    push_log(t, f'🔄 Round {loop_count} started...')
                schedule_save(False)
                if not await interruptible_sleep(t['delaySec'] * 1000):
                    return
            except Exception as e:
                t['sendFailCount'] += 1
                push_log(t, f'⚠️ Send error: {e}. Auto-reconnecting...')
                schedule_save(False)
                await do_disconnect()
                idx = min(t['sendFailCount'] - 1, len(SEND_RETRY_BACKOFF_MS) - 1)
                wait = SEND_RETRY_BACKOFF_MS[idx]
                t['nextMessageAt'] = int(time.time() * 1000) + wait
                if not await interruptible_sleep(wait):
                    return
        except Exception as e:
            push_log(t, f'🛠️ Recovered: {e}')
            await do_disconnect()
            t['nextMessageAt'] = int(time.time() * 1000) + 5000
            if not await interruptible_sleep(5000):
                return

    await do_disconnect()

# ============ LOGS & STOP ============
@app.route('/logs/<task_id>', methods=['GET'])
@require_user_auth
def logs(task_id):
    t = active_tasks.get(task_id)
    if not t:
        return jsonify(success=False, message='Task not found.')
    src = '🍪 BACKUP' if t.get('activeCookieSource') == 'backup' else '🍪 PRIMARY'
    return jsonify(success=True, status=t.get('status'), uptime=uptime_string(t.get('startTime')),
                   activeCookieSource=src, logs=t.get('logs') or [])

@app.route('/stop-task/<task_id>', methods=['POST'])
@require_user_auth
def stop_task(task_id):
    t = active_tasks.get(task_id)
    if not t:
        return jsonify(success=False, message='Task not found.'), 404
    t['status'] = 'stopped'
    async def _kill():
        c = t.get('client')
        if c:
            await _client_disconnect(c)
        p = t.get('cookiesPath')
        if p:
            try: os.unlink(p)
            except: pass
    submit_async(_kill())
    active_tasks.pop(task_id, None)
    schedule_save(force=True)
    return jsonify(success=True, message=f'Task {task_id} stopped and deleted!')

# ============ ADMIN TASKS ============
@app.route('/api/admin/tasks', methods=['GET'])
@require_admin_auth
def admin_tasks():
    now = int(time.time() * 1000)
    tasks = []
    with _tasks_lock:
        for tid, t in active_tasks.items():
            if t.get('status') != 'running':
                continue
            active_raw = t['backupCookies'] if t.get('activeCookieSource') == 'backup' else t['cookies']
            active_uid = extract_uid(active_raw) or t.get('accountUid') or 'N/A'
            remain = max(0, int((t.get('nextMessageAt', 0) - now) / 1000)) if t.get('nextMessageAt') else 0
            tasks.append({
                'taskId': tid, 'status': t.get('status'),
                'groupUid': t.get('threadId'),
                'hatersName': t.get('hatersName') or '-',
                'startTimeFormatted': format_clock(t.get('startTime')),
                'uptime': uptime_string(t.get('startTime')),
                'activeCookieSource': t.get('activeCookieSource', 'primary'),
                'primaryCookieSummary': mask_cookie_preview(t.get('cookies', '')),
                'backupCookieSummary': mask_cookie_preview(t['backupCookies']) if t.get('backupCookies') else 'None',
                'accountUid': active_uid,
                'accountName': t.get('accountName') or 'N/A',
                'lastMessage': t.get('lastMessage') or '-',
                'lastSentAtFormatted': format_clock(t.get('lastSentAt')),
                'nextMessageAtFormatted': format_clock(t.get('nextMessageAt')),
                'nextInSec': remain, 'delaySec': t.get('delaySec'),
            })
    import resource
    try:
        rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0 * 10) / 10
    except Exception:
        rss_mb = None
    return jsonify(success=True, totalRunning=len(tasks), rssMB=rss_mb, tasks=tasks)

# ============ DASHBOARD ============
DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="hi"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>New dc server by raj mishra</title>
<style>
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#2a1423;padding:18px;margin:0;min-height:100vh;background:radial-gradient(circle at 12% 15%,rgba(255,255,255,.96) 0,rgba(255,255,255,0) 44%),radial-gradient(circle at 88% 18%,rgba(255,158,199,.75) 0,rgba(255,158,199,0) 48%),radial-gradient(circle at 75% 85%,rgba(255,214,229,.92) 0,rgba(255,214,229,0) 52%),linear-gradient(135deg,#fff9fb 0,#ffe3ed 38%,#fff2f6 70%,#ffd1e3 100%);background-attachment:fixed}.wrap{max-width:960px;margin:auto}.card{position:relative;background:linear-gradient(165deg,rgba(255,255,255,.9),rgba(255,242,247,.85));border:2px solid #fff;border-radius:24px;padding:24px;box-shadow:0 20px 45px rgba(219,74,129,.18),inset 0 2px 3px #fff}.hdr{text-align:center;margin-bottom:20px}.hdr h1{margin:0;font-size:24px;font-weight:800;background:linear-gradient(90deg,#be185d,#ec4899,#9d174d);-webkit-background-clip:text;-webkit-text-fill-color:transparent}.dev-badge{display:inline-block;margin-top:8px;padding:6px 15px;border-radius:999px;background:linear-gradient(135deg,#fff,#ffe6ef);border:1.5px solid rgba(236,72,153,.35);color:#9d174d;font-size:12px;font-weight:700}.tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:18px;justify-content:center}.tab-btn{padding:10px 14px;border-radius:12px;border:1.5px solid rgba(236,72,153,.28);background:linear-gradient(180deg,#fff,#fff0f5);color:#5c223c;font-weight:700;cursor:pointer;font-size:13px}.tab-btn.active{background:linear-gradient(135deg,#ff4d8d,#d9266d);color:#fff;border-color:#ff85b3}label{display:block;margin-top:12px;font-size:13px;font-weight:700;color:#4a192f}input,textarea{width:100%;padding:11px 13px;margin-top:6px;border-radius:12px;border:1.5px solid rgba(244,114,182,.45);background:#fff;color:#2a1423;font-size:14px}textarea{height:76px;resize:vertical}.fb{margin-top:6px;background:#fff5f9;border:1.5px dashed #ec4899;padding:11px;border-radius:12px;text-align:center;cursor:pointer}.fb input{display:none}.fl{color:#be185d;font-size:12px;font-weight:700}.btn{width:100%;padding:13px;border:none;border-radius:12px;font-weight:700;font-size:14px;cursor:pointer;margin-top:14px;color:#fff}.btn-pink{background:linear-gradient(135deg,#ff4d8d,#db2777)}.btn-blue{background:linear-gradient(135deg,#f472b6,#c026d3)}.btn-red{background:linear-gradient(135deg,#fb7185,#e11d48)}.btn-purple{background:linear-gradient(135deg,#a855f7,#db2777)}.con{background:#1c0b15;color:#86efac;padding:13px;border-radius:12px;height:210px;overflow-y:auto;font-family:monospace;font-size:12px;margin-top:12px}.sb{display:inline-block;padding:5px 12px;border-radius:999px;font-size:12px;font-weight:700;margin-top:10px;background:#ffe4ef;color:#9d174d}.sb.ok{background:#dcfce7;color:#166534}.sb.err{background:#fee2e2;color:#991b1b}.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}.box{background:rgba(255,255,255,.82);border:1.5px solid #fff;border-radius:16px;padding:15px;margin-top:14px}.admin-card{background:#fff;border:1.5px solid rgba(236,72,153,.35);border-radius:14px;padding:14px;margin-top:12px}.admin-meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:8px;font-size:12px;color:#4a192f;margin-top:8px}.chat-item{display:flex;justify-content:space-between;align-items:center;background:#fff;border:1px solid rgba(236,72,153,.25);padding:9px 12px;border-radius:10px;margin-top:8px;font-size:12px}.hidden{display:none!important}
</style></head><body><div class="wrap"><div class="card">
<div class="hdr"><h1>⚡ New dc server by raj mishra ⚡</h1><div class="dev-badge">Developer: vampire rulex owner raj mishra</div></div>
<div id="loginScreen"><h3 style="margin:0 0 6px;text-align:center;color:#5c1636">🔐 Member Login</h3>
<label>Username</label><input type="text" id="lu" placeholder="Enter username">
<label>Password</label><input type="password" id="lp" placeholder="Enter password">
<button type="button" id="loginBtn" class="btn btn-pink">Login</button>
<div id="loginErr" style="color:#be123c;font-weight:700;font-size:13px;margin-top:10px;text-align:center"></div></div>

<div id="appScreen" class="hidden">
<div class="tabs">
<button type="button" class="tab-btn active" id="tabBotBtn">🚀 24/7 Task Runner</button>
<button type="button" class="tab-btn" id="tabToolsBtn">🍪 Cookie Check & UID Extractor</button>
<button type="button" class="tab-btn" id="tabAdminBtn">👑 Admin Panel</button>
<button type="button" class="tab-btn" id="logoutBtn">🚪 Logout</button>
</div>

<div id="tab-bot">
<label>Primary Cookies (Required):</label><textarea id="t_cookies" placeholder="c_user=...; xs=...;"></textarea>
<label>Backup Cookies (Optional):</label><textarea id="t_backup" placeholder="Primary fail hone par backup cookies..."></textarea>
<div class="grid2">
<div><label>Target Group / User UID:</label><input type="text" id="t_thread" placeholder="Group/User ID"></div>
<div><label>Haters Name (Prefix):</label><input type="text" id="t_haters" placeholder="Optional"></div>
</div>
<label>Messages:</label>
<div class="fb" id="fileBox"><span class="fl" id="fl">📁 Upload Messages File (.txt)</span><input type="file" id="mf" accept=".txt"></div>
<textarea id="mb" placeholder="Hello&#10;Test"></textarea>
<label>Delay (Seconds):</label><input type="number" id="t_delay" value="10" min="2">
<button type="button" id="startBtn" class="btn btn-pink">🚀 Start 24/7 Task</button>

<div class="box"><h3 style="margin:0 0 8px;color:#5c1636">🔍 Task Control</h3>
<label>Task ID:</label><input type="text" id="tid" placeholder="Paste Task ID">
<div class="grid2">
<button type="button" id="checkBtn" class="btn btn-blue">👁️ Check Live Logs</button>
<button type="button" id="delBtn" class="btn btn-red">🗑️ Stop & Delete</button>
</div>
<label>Update Primary Cookies:</label><textarea id="nc" placeholder="Nayi primary cookies" style="height:50px"></textarea>
<label>Update Backup Cookies:</label><textarea id="nb" placeholder="Nayi backup cookies" style="height:50px"></textarea>
<button type="button" id="updBtn" class="btn btn-purple">🔄 Update Cookies</button>
<div id="si" class="sb hidden"></div><div class="con" id="cl">Waiting...</div></div>
</div>

<div id="tab-tools" class="hidden"><div class="box">
<h3 style="margin:0 0 6px;color:#5c1636">🍪 Cookie Checker & Non-E2EE Chat/Group UID Extractor</h3>
<label>Messenger Cookies:</label><textarea id="toolCookies" placeholder="c_user=...; xs=...;"></textarea>
<div class="grid2">
<button type="button" id="chkCookieBtn" class="btn btn-blue">✅ Check Cookies & UID</button>
<button type="button" id="extChatBtn" class="btn btn-purple">💬 Extract Chats/Groups</button>
</div>
<div id="toolResult" class="con" style="height:220px;color:#e2e8f0">Ready...</div>
<div id="extractedList"></div>
</div></div>

<div id="tab-admin" class="hidden">
<div id="adminLoginBox" class="box">
<h3 style="margin:0 0 6px;color:#5c1636">👑 Admin Login</h3>
<label>Admin Username</label><input type="text" id="au" placeholder="Admin username">
<label>Admin Password</label><input type="password" id="ap" placeholder="Admin password">
<button type="button" id="adminLoginBtn" class="btn btn-purple">Unlock Admin Panel</button>
<div id="adminErr" style="color:#be123c;font-weight:700;font-size:13px;margin-top:8px"></div></div>
<div id="adminDashboardBox" class="hidden">
<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
<h3 style="margin:0;color:#5c1636">📊 Live Running Tasks Monitor</h3>
<div id="adminStats" class="sb ok">Loading...</div></div>
<div id="adminTasksContainer"></div></div>
</div>

</div></div></div>
<script>
(function(){
var authToken='';try{authToken=sessionStorage.getItem('dc_tok')||'';}catch(e){}
var adminUnlocked=false;var iv=null;var adminIv=null;
function authHeaders(){var h={'Content-Type':'application/json'};if(authToken)h['Authorization']='Bearer '+authToken;return h;}
function escapeHtml(s){return String(s||'').replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function switchTab(n){['bot','tools','admin'].forEach(function(t){document.getElementById('tab-'+t).classList.toggle('hidden',t!==n);});
document.getElementById('tabBotBtn').classList.toggle('active',n==='bot');
document.getElementById('tabToolsBtn').classList.toggle('active',n==='tools');
document.getElementById('tabAdminBtn').classList.toggle('active',n==='admin');
if(n==='admin'&&adminUnlocked)showAdminDash();}
async function doUserLogin(){var e=document.getElementById('loginErr');
var u=document.getElementById('lu').value.trim(),p=document.getElementById('lp').value;
if(!u||!p){e.innerText='Username aur Password dono daaliye.';return;}
e.innerText='Logging in...';
try{var r=await fetch('/api/login',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});
var j=await r.json();
if(r.ok&&j.success){authToken=j.token||'';try{sessionStorage.setItem('dc_tok',authToken);}catch(er){}
if(j.role==='admin')adminUnlocked=true;e.innerText='';
document.getElementById('loginScreen').classList.add('hidden');
document.getElementById('appScreen').classList.remove('hidden');
if(adminUnlocked)showAdminDash();}else{e.innerText=j.error||'Username ya password galat hai.';}
}catch(er){e.innerText='Error: '+er.message;}}
document.getElementById('loginBtn').onclick=doUserLogin;
document.getElementById('lp').onkeydown=function(e){if(e.key==='Enter')doUserLogin();};
document.getElementById('logoutBtn').onclick=function(){
fetch('/api/logout',{method:'POST',credentials:'same-origin',headers:authHeaders()}).catch(function(){});
authToken='';adminUnlocked=false;try{sessionStorage.removeItem('dc_tok');}catch(e){}
if(iv)clearInterval(iv);if(adminIv)clearInterval(adminIv);
document.getElementById('appScreen').classList.add('hidden');
document.getElementById('loginScreen').classList.remove('hidden');};
document.getElementById('tabBotBtn').onclick=function(){switchTab('bot');};
document.getElementById('tabToolsBtn').onclick=function(){switchTab('tools');};
document.getElementById('tabAdminBtn').onclick=function(){switchTab('admin');};
document.getElementById('fileBox').onclick=function(){document.getElementById('mf').click();};
document.getElementById('mf').onchange=function(e){var f=e.target.files[0];if(!f)return;
document.getElementById('fl').innerText='📄 '+f.name;
var r=new FileReader();r.onload=function(x){document.getElementById('mb').value=x.target.result;};r.readAsText(f);};
function checkLogs(){var id=document.getElementById('tid').value.trim();if(!id)return alert('Task ID daaliye!');
if(iv)clearInterval(iv);
var poll=async function(){try{var r=await fetch('/logs/'+encodeURIComponent(id),{credentials:'same-origin',headers:authHeaders()});
var d=await r.json();var cl=document.getElementById('cl'),si=document.getElementById('si');
if(d.success){si.classList.remove('hidden');si.className='sb '+(d.status==='running'?'ok':'err');
si.innerHTML='🟢 '+d.status.toUpperCase()+' | ⏱️ '+d.uptime+' | '+d.activeCookieSource;
cl.innerHTML=d.logs.join('<br>');cl.scrollTop=cl.scrollHeight;}else{si.classList.add('hidden');cl.innerHTML=d.message||'Not found!';}}catch(e){}};
poll();iv=setInterval(poll,2000);}
document.getElementById('startBtn').onclick=async function(){
var p={cookies:document.getElementById('t_cookies').value,backupCookies:document.getElementById('t_backup').value,
threadId:document.getElementById('t_thread').value,hatersName:document.getElementById('t_haters').value,
messages:document.getElementById('mb').value,delay:document.getElementById('t_delay').value};
var r=await fetch('/start-task',{method:'POST',credentials:'same-origin',headers:authHeaders(),body:JSON.stringify(p)});
var j=await r.json();
if(j.success){alert('Task ID: '+j.taskId+' — Ise save karein!');document.getElementById('tid').value=j.taskId;checkLogs();}
else{alert('Error: '+(j.error||'Unknown'));}};
document.getElementById('checkBtn').onclick=checkLogs;
document.getElementById('delBtn').onclick=async function(){var id=document.getElementById('tid').value.trim();
if(!id)return alert('Task ID daaliye!');if(!confirm('STOP aur DELETE karein?'))return;
var r=await fetch('/stop-task/'+encodeURIComponent(id),{method:'POST',credentials:'same-origin',headers:authHeaders()});
var j=await r.json();alert(j.message||j.error);
if(iv)clearInterval(iv);document.getElementById('cl').innerHTML='Deleted.';document.getElementById('si').classList.add('hidden');};
document.getElementById('updBtn').onclick=async function(){var id=document.getElementById('tid').value.trim();
var nc=document.getElementById('nc').value.trim();var nb=document.getElementById('nb').value.trim();
if(!id)return alert('Task ID daaliye!');if(!nc&&!nb)return alert('Cookies daaliye!');
var r=await fetch('/update-cookies/'+encodeURIComponent(id),{method:'POST',credentials:'same-origin',headers:authHeaders(),
body:JSON.stringify({newCookies:nc,newBackup:nb})});
var j=await r.json();alert(j.message||j.error);
if(j.success){document.getElementById('nc').value='';document.getElementById('nb').value='';}};
document.getElementById('chkCookieBtn').onclick=async function(){var cookies=document.getElementById('toolCookies').value.trim();
var out=document.getElementById('toolResult');document.getElementById('extractedList').innerHTML='';
out.style.color='#38bdf8';out.innerHTML='Checking cookies & login...';
var r=await fetch('/api/check-cookies',{method:'POST',credentials:'same-origin',headers:authHeaders(),body:JSON.stringify({cookies:cookies})});
var j=await r.json();
if(j.success&&j.valid){out.style.color='#4ade80';out.innerHTML='✅ VALID COOKIES<br>Login Status: Connected<br>Account UID: '+j.uid+'<br>Account Name: '+j.name;}
else{out.style.color='#f87171';out.innerHTML='❌ INVALID / WRONG COOKIES<br>'+(j.error||'Cookies wrong hain.');}};
document.getElementById('extChatBtn').onclick=async function(){var cookies=document.getElementById('toolCookies').value.trim();
var out=document.getElementById('toolResult');var listEl=document.getElementById('extractedList');listEl.innerHTML='';
out.style.color='#38bdf8';out.innerHTML='Logging in & extracting chats/groups...';
var r=await fetch('/api/extract-chats',{method:'POST',credentials:'same-origin',headers:authHeaders(),body:JSON.stringify({cookies:cookies})});
var j=await r.json();
if(!j.success){out.style.color='#f87171';out.innerHTML='❌ ERROR: '+(j.error||'Cookies wrong hain.');return;}
out.style.color='#4ade80';out.innerHTML='✅ Login UID: '+j.uid+'<br>'+j.note;
if(Array.isArray(j.threads)&&j.threads.length){listEl.innerHTML=j.threads.map(function(t){
return '<div class="chat-item"><span><b>'+escapeHtml(t.name)+'</b> ('+(t.isGroup?'Group':'Chat')+')</span><span>UID: <code>'+escapeHtml(t.uid)+'</code></span></div>';}).join('');}};
async function doAdminLogin(){var e=document.getElementById('adminErr');
var u=document.getElementById('au').value.trim(),p=document.getElementById('ap').value;
e.innerText='Checking admin login...';
try{var r=await fetch('/api/admin/login',{method:'POST',credentials:'same-origin',headers:authHeaders(),body:JSON.stringify({username:u,password:p})});
var j=await r.json();
if(r.ok&&j.success){if(j.token){authToken=j.token;try{sessionStorage.setItem('dc_tok',authToken);}catch(er){}}
adminUnlocked=true;e.innerText='';showAdminDash();}else{e.innerText=j.error||'Admin login failed';}
}catch(er){e.innerText='Error: '+er.message;}}
document.getElementById('adminLoginBtn').onclick=doAdminLogin;
document.getElementById('ap').onkeydown=function(e){if(e.key==='Enter')doAdminLogin();};
function showAdminDash(){document.getElementById('adminLoginBox').classList.add('hidden');
document.getElementById('adminDashboardBox').classList.remove('hidden');
if(adminIv)clearInterval(adminIv);loadAdminTasks();adminIv=setInterval(loadAdminTasks,2500);}
async function loadAdminTasks(){try{var r=await fetch('/api/admin/tasks',{credentials:'same-origin',headers:authHeaders()});
var j=await r.json();if(!j.success)return;
document.getElementById('adminStats').innerText='Running: '+j.totalRunning+' | RSS: '+(j.rssMB||'?')+' MB';
var box=document.getElementById('adminTasksContainer');
if(!j.tasks.length){box.innerHTML='<div class="box" style="color:#7c3a58;font-size:13px">Abhi koi running task nahi hai.</div>';return;}
box.innerHTML=j.tasks.map(function(t){return '<div class="admin-card">'+
'<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">'+
'<b style="color:#5c1636">Task ID: <code>'+escapeHtml(t.taskId)+'</code></b>'+
'<button type="button" class="btn btn-red" data-del-id="'+escapeHtml(t.taskId)+'" style="width:auto;padding:6px 12px;margin:0;font-size:12px">Delete Task</button>'+
'</div><div class="admin-meta">'+
'<div><b>Group UID:</b> '+escapeHtml(t.groupUid)+'</div>'+
'<div><b>Start:</b> '+escapeHtml(t.startTimeFormatted)+'</div>'+
'<div><b>Uptime:</b> '+escapeHtml(t.uptime)+'</div>'+
'<div><b>Cookie Source:</b> '+escapeHtml(t.activeCookieSource.toUpperCase())+'</div>'+
'<div><b>Account UID:</b> '+escapeHtml(t.accountUid)+'</div>'+
'<div><b>Account Name:</b> '+escapeHtml(t.accountName)+'</div>'+
'<div><b>Primary:</b> '+escapeHtml(t.primaryCookieSummary)+'</div>'+
'<div><b>Backup:</b> '+escapeHtml(t.backupCookieSummary)+'</div>'+
'<div><b>Last Sent:</b> '+escapeHtml(t.lastSentAtFormatted)+'</div>'+
'<div><b>Next In:</b> '+t.nextInSec+'s</div>'+
'</div><div style="margin-top:8px;font-size:12px;color:#15803d;font-weight:700"><b>Last Msg:</b> '+escapeHtml(t.lastMessage)+'</div></div>';}).join('');
box.querySelectorAll('[data-del-id]').forEach(function(b){b.onclick=async function(){
var id=b.getAttribute('data-del-id');if(!confirm('Task '+id+' delete karna hai?'))return;
await fetch('/stop-task/'+encodeURIComponent(id),{method:'POST',credentials:'same-origin',headers:authHeaders()});
loadAdminTasks();};});}catch(e){}}
})();
</script></body></html>"""

@app.route('/', methods=['GET'])
def dashboard():
    return DASHBOARD_HTML, 200, {'Content-Type': 'text/html; charset=utf-8'}

# ============ SHUTDOWN ============
def _graceful_shutdown():
    if _state['shutting_down']:
        return
    _state['shutting_down'] = True
    for t in list(active_tasks.values()):
        t['status'] = 'stopped'
    try: do_save()
    except Exception: pass
    if _bg_loop:
        try: _bg_loop.call_soon_threadsafe(_bg_loop.stop)
        except Exception: pass

import atexit, signal
atexit.register(_graceful_shutdown)
signal.signal(signal.SIGINT, lambda *a: (_graceful_shutdown(), sys.exit(0)))
signal.signal(signal.SIGTERM, lambda *a: (_graceful_shutdown(), sys.exit(0)))

# ============ BOOT ============
if __name__ == '__main__':
    _ensure_bg_loop()
    load_tasks()
    app.run(host='0.0.0.0', port=PORT, debug=False, use_reloader=False, threaded=True)
