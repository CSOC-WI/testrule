#!/usr/bin/env python3
"""SIEM Rule Testing Bot - Backend API Server"""

import datetime
import errno
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import tempfile
import threading
import time
from functools import wraps
from urllib.parse import urlparse

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
import requests as http_requests

app = Flask(__name__, static_folder='static')

# Restrict CORS only to explicitly configured origins (same-origin by default)
ALLOWED_ORIGINS = [
    o.strip() for o in os.environ.get('ALLOWED_ORIGINS', '').split(',') if o.strip()
]
if ALLOWED_ORIGINS:
    CORS(app, resources={r'/api/*': {'origins': ALLOWED_ORIGINS}})

# Optional API token authentication (set SIEM_API_TOKEN env var to enforce)
API_TOKEN = os.environ.get('SIEM_API_TOKEN', '').strip()
ALLOW_LOOPBACK_TARGETS = os.environ.get('ALLOW_LOOPBACK_TARGETS', 'false').lower() == 'true'

SECRET_MASK = '********'
ALLOWED_METHODS = {'SSH', 'HTTPS', 'HTTP', 'TCP', 'UDP', 'LDAP'}
ALLOWED_PRIORITIES = {'P1', 'P2', 'P3'}
ALLOWED_SCHEDULE_MODES = {'quarterly', 'monthly', 'weekly', 'daily', 'interval'}
ALLOWED_DISCORD_HOSTS = {
    'discord.com',
    'discordapp.com',
    'ptb.discord.com',
    'canary.discord.com',
}
HOSTNAME_RE = re.compile(r'^[a-zA-Z0-9](?:[a-zA-Z0-9._-]{0,251}[a-zA-Z0-9])?$')

# ============================================================
# State Management
# ============================================================
CONFIG_FILE = 'config.json'
RESULTS_FILE = 'test_results.json'
SCHEDULE_FILE = 'schedule_config.json'
RULES_FILE = 'rules_config.json'
DEFAULT_RULES_FILE = 'rules_default.json'

file_lock = threading.Lock()


def load_json(path, default=None):
    with file_lock:
        if os.path.exists(path):
            with open(path, 'r', encoding='utf-8') as f:
                return json.load(f)
    return default if default is not None else {}


def save_json(path, data):
    """Thread-safe JSON write with atomic replace (falls back to in-place for Docker bind mounts)."""
    payload = json.dumps(data, ensure_ascii=False, indent=2)
    directory = os.path.dirname(os.path.abspath(path)) or '.'
    with file_lock:
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix='.tmp_', dir=directory)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, path)
            tmp_path = None
        except OSError as e:
            if e.errno == errno.EBUSY:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(payload)
                    f.flush()
                    os.fsync(f.fileno())
            else:
                raise
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass


def load_rules():
    return load_json(RULES_FILE, [])


# ============================================================
# Security Headers & Auth
# ============================================================
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )
    return response


def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if API_TOKEN:
            provided = request.headers.get('X-API-Key', '').strip()
            if not provided:
                auth_header = request.headers.get('Authorization', '')
                if auth_header.startswith('Bearer '):
                    provided = auth_header[7:].strip()
            if not provided or not hmac.compare_digest(provided, API_TOKEN):
                return jsonify({'error': 'Unauthorized'}), 401
        return f(*args, **kwargs)
    return decorated


# ============================================================
# Input Validation & SSRF Protections
# ============================================================
def validate_discord_webhook(url: str) -> tuple:
    """Ensure webhook URL is a valid HTTPS Discord webhook endpoint."""
    if not url:
        return True, ''
    if not isinstance(url, str) or len(url) > 512:
        return False, 'Invalid Discord webhook URL length'
    parsed = urlparse(url.strip())
    if parsed.scheme != 'https':
        return False, 'Discord webhook must use HTTPS'
    if (parsed.hostname or '').lower() not in ALLOWED_DISCORD_HOSTS:
        return False, 'Discord webhook host must be discord.com'
    if not parsed.path.startswith('/api/webhooks/'):
        return False, 'Discord webhook path must start with /api/webhooks/'
    return True, ''


def _is_blocked_ip(ip_obj) -> tuple:
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True, f'Target IP {ip_obj} is in a restricted range'
    if ip_obj.is_loopback and not ALLOW_LOOPBACK_TARGETS:
        return True, 'Loopback target IPs are not allowed'
    return False, ''


def validate_target_host(host: str) -> tuple:
    """Validate IP address or hostname and block metadata/loopback SSRF targets."""
    if not isinstance(host, str):
        return False, 'Target host must be a string'
    host = host.strip()
    if not host or len(host) > 253:
        return False, 'Invalid target host length'
    if any(ch in host for ch in ('/', '\\', '@', '?', '#', ' ', '\t', '\r', '\n', ':')):
        return False, f'Invalid characters in target host: {host}'

    lower = host.lower()
    if lower in ('localhost', 'localhost.localdomain') and not ALLOW_LOOPBACK_TARGETS:
        return False, 'Loopback target host is not allowed'

    try:
        ip_obj = ipaddress.ip_address(host)
        blocked, reason = _is_blocked_ip(ip_obj)
        if blocked:
            return False, reason
        return True, ''
    except ValueError:
        if not HOSTNAME_RE.match(host):
            return False, f'Invalid hostname format: {host}'
        return True, ''


def sanitize_http_path(path: str) -> tuple:
    """Validate optional HTTP path to prevent request smuggling or host override."""
    if not path:
        return True, ''
    if not isinstance(path, str) or len(path) > 512:
        return False, 'Invalid HTTP path'
    path = path.strip()
    if any(ch in path for ch in ('\r', '\n', ' ', '\t')):
        return False, 'HTTP path contains invalid whitespace/control characters'
    if path.startswith('//') or '://' in path or '@' in path:
        return False, 'HTTP path must be a relative path'
    if not path.startswith('/'):
        path = '/' + path
    return True, path


def clamp_int(value, default, min_val, max_val):
    try:
        v = int(value)
    except (ValueError, TypeError):
        return default
    return max(min_val, min(max_val, v))


def clamp_float(value, default, min_val, max_val):
    try:
        v = float(value)
    except (ValueError, TypeError):
        return default
    return max(min_val, min(max_val, v))


# Global test state
test_state = {
    'running': False,
    'current_rule': None,
    'current_ip': None,
    'progress': 0,
    'total': 0,
    'start_time': None,
    'results': [],
    'session_id': None,
    'cancelled': False,
}
test_lock = threading.Lock()

# ============================================================
# Default Config
# ============================================================
DEFAULT_CONFIG = {
    'target_ips': ['192.168.1.1', '192.168.1.2'],
    'rule_ip_map': {},
    'test_count': 1,
    'timeout': 5,
    'delay_between_tests': 1,
    'verify_ssl': True,
    'enabled_rules': list(range(1, 31)),
    'discord_webhook': '',
    'line_token': '',
    'discord_enabled': False,
    'line_enabled': False,
    'notify_on_pass': False,
    'notify_on_fail': True,
    'schedule_enabled': False,
    'schedule_cron': '0 8 * * *',
    'schedule_interval_minutes': 60,
    'schedule_mode': 'interval',
}


def get_effective_config():
    """Load config merged with defaults and environment variable fallbacks."""
    config = load_json(CONFIG_FILE, {})
    merged = dict(DEFAULT_CONFIG)
    if isinstance(config, dict):
        merged.update(config)
    if not merged.get('discord_webhook') and os.environ.get('DISCORD_WEBHOOK_URL'):
        merged['discord_webhook'] = os.environ['DISCORD_WEBHOOK_URL'].strip()
    if not merged.get('line_token') and os.environ.get('LINE_NOTIFY_TOKEN'):
        merged['line_token'] = os.environ['LINE_NOTIFY_TOKEN'].strip()
    return merged


# ============================================================
# Notification Functions
# ============================================================
def send_discord(webhook_url: str, message: str, color: int = 0x00FF00, title: str = "SIEM Test"):
    """Send Discord embed notification"""
    if not webhook_url:
        return False
    valid, err = validate_discord_webhook(webhook_url)
    if not valid:
        print(f"Discord notify blocked: {err}")
        return False
    try:
        payload = {
            "embeds": [{
                "title": title,
                "description": message,
                "color": color,
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "footer": {"text": "SIEM Rule Tester Bot"}
            }]
        }
        resp = http_requests.post(webhook_url, json=payload, timeout=10, allow_redirects=False)
        return resp.status_code in [200, 204]
    except Exception as e:
        print(f"Discord notify error: {e}")
        return False


def send_line(token: str, message: str):
    """Send LINE Notify message"""
    if not token:
        return False
    try:
        headers = {'Authorization': f'Bearer {token}'}
        data = {'message': f'\n{message}'}
        resp = http_requests.post(
            'https://notify-api.line.me/api/notify',
            headers=headers, data=data, timeout=10, allow_redirects=False
        )
        return resp.status_code == 200
    except Exception as e:
        print(f"LINE notify error: {e}")
        return False


def send_notification(config: dict, rule: dict, ip: str, status: str, error_msg: str = '', response_time: float = 0):
    """Send notifications based on config"""
    should_notify = (status == 'PASS' and config.get('notify_on_pass')) or \
                    (status == 'FAIL' and config.get('notify_on_fail'))
    if not should_notify:
        return

    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    icon = '✅' if status == 'PASS' else '❌'
    msg_lines = [
        f"{icon} **SIEM Rule Test Result**",
        f"📋 Rule #{rule['id']}: {rule['name']}",
        f"🎯 Target IP: {ip}",
        f"📊 Status: **{status}**",
        f"⏱️ Response Time: {response_time:.2f}s",
        f"🕐 Time: {now}",
    ]
    if error_msg:
        msg_lines.append(f"⚠️ Error: {error_msg}")

    msg = '\n'.join(msg_lines)
    color = 0x00FF7F if status == 'PASS' else 0xFF4444
    title = f"{'✅ PASS' if status == 'PASS' else '❌ FAIL'} - Rule #{rule['id']}"

    if config.get('discord_enabled') and config.get('discord_webhook'):
        threading.Thread(
            target=send_discord,
            args=(config['discord_webhook'], msg, color, title),
            daemon=True
        ).start()

    if config.get('line_enabled') and config.get('line_token'):
        line_msg = f"{icon} SIEM Rule Test\nRule #{rule['id']}: {rule['name']}\nIP: {ip}\nStatus: {status}\nTime: {response_time:.2f}s\n{now}"
        if error_msg:
            line_msg += f"\nError: {error_msg}"
        threading.Thread(
            target=send_line,
            args=(config['line_token'], line_msg),
            daemon=True
        ).start()


# ============================================================
# Test Engine
# ============================================================
def _resolve_and_verify_host(ip: str) -> tuple:
    """Validate target host and check resolved IPs against blocked ranges."""
    valid, err = validate_target_host(ip)
    if not valid:
        return False, err
    try:
        infos = socket.getaddrinfo(ip, None, proto=socket.IPPROTO_TCP)
        for info in infos:
            addr = info[4][0]
            ip_obj = ipaddress.ip_address(addr)
            blocked, reason = _is_blocked_ip(ip_obj)
            if blocked:
                return False, reason
    except socket.gaierror:
        # Let the actual connection attempt report DNS error
        pass
    return True, ''


def test_tcp_connect(ip: str, port: int, timeout: int = 5) -> tuple:
    """Test TCP connectivity"""
    start = time.time()
    ok, err = _resolve_and_verify_host(ip)
    if not ok:
        return False, err, 0.0
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        s.close()
        elapsed = time.time() - start
        if result == 0:
            return True, None, elapsed
        else:
            return False, f"Port {port} closed or filtered (code: {result})", elapsed
    except socket.timeout:
        return False, f"Timeout connecting to {ip}:{port}", time.time() - start
    except Exception as e:
        return False, str(e), time.time() - start


def test_http_endpoint(ip: str, port: int, timeout: int = 5, rule: dict = None, verify_ssl: bool = True) -> tuple:
    """Test HTTP/HTTPS endpoint with custom path support"""
    start = time.time()
    ok, err = _resolve_and_verify_host(ip)
    if not ok:
        return False, err, 0.0

    protocol = 'https' if port == 443 else 'http'
    custom_path = ''
    if rule:
        raw_path = (rule.get('path') or rule.get('custom_path') or '').strip()
        valid_path, sanitized = sanitize_http_path(raw_path)
        if not valid_path:
            return False, sanitized, 0.0
        custom_path = sanitized

    if port not in [80, 443]:
        url = f"{protocol}://{ip}:{port}{custom_path}"
    else:
        url = f"{protocol}://{ip}{custom_path}"

    try:
        resp = http_requests.get(
            url, timeout=timeout,
            verify=verify_ssl,
            allow_redirects=False,
            headers={
                'User-Agent': 'SIEM-Rule-Tester/1.0',
                'X-Test-Rule': str(rule['id']) if rule else '0',
            }
        )
        elapsed = time.time() - start
        if resp.status_code < 600:
            return True, f"HTTP {resp.status_code}", elapsed
        else:
            return False, f"HTTP {resp.status_code}", elapsed
    except http_requests.exceptions.SSLError:
        elapsed = time.time() - start
        return True, "HTTPS (SSL certificate error - service reachable)", elapsed
    except http_requests.exceptions.ConnectionError as e:
        elapsed = time.time() - start
        return False, f"Connection error: {str(e)[:100]}", elapsed
    except http_requests.exceptions.Timeout:
        return False, f"Timeout after {timeout}s", time.time() - start
    except Exception as e:
        return False, str(e)[:100], time.time() - start


def test_ssh_connectivity(ip: str, timeout: int = 5) -> tuple:
    """Test SSH port availability"""
    return test_tcp_connect(ip, 22, timeout)


def test_rule(rule: dict, ip: str, config: dict) -> dict:
    """Execute a single rule test against a target IP"""
    timeout = clamp_int(config.get('timeout', 5), 5, 1, 60)
    verify_ssl = bool(config.get('verify_ssl', True))
    port = clamp_int(rule.get('port', 80), 80, 0, 65535)
    method = rule.get('method', 'HTTP')
    start_time = time.time()

    result = {
        'rule_id': rule['id'],
        'rule_name': rule['name'],
        'ip': ip,
        'status': 'UNKNOWN',
        'error': None,
        'response_time': 0,
        'timestamp': datetime.datetime.now().isoformat(),
        'method': method,
        'port': port,
        'category': rule.get('category', ''),
        'priority': rule.get('priority', 'P2'),
        'details': '',
    }

    try:
        if port == 0:
            success, error, elapsed = test_tcp_connect(ip, 80, timeout)
        elif method in ['HTTPS', 'HTTP']:
            success, error, elapsed = test_http_endpoint(ip, port, timeout, rule, verify_ssl=verify_ssl)
        elif method == 'SSH':
            success, error, elapsed = test_ssh_connectivity(ip, timeout)
        elif method == 'TCP':
            success, error, elapsed = test_tcp_connect(ip, port, timeout)
        elif method == 'UDP':
            success, error, elapsed = test_tcp_connect(ip, port, timeout)
        elif method == 'LDAP':
            success, error, elapsed = test_tcp_connect(ip, 389, timeout)
        else:
            success, error, elapsed = test_tcp_connect(ip, port, timeout)

        result['response_time'] = round(elapsed, 3)
        result['status'] = 'PASS' if success else 'FAIL'
        result['error'] = error if not success else None
        result['details'] = f"Tested {method} on {ip}:{port}" if port > 0 else f"Tested connectivity to {ip}"

    except Exception as e:
        result['status'] = 'ERROR'
        result['error'] = str(e)
        result['response_time'] = round(time.time() - start_time, 3)

    return result


def run_test_session(config: dict, session_id: str):
    """Run a full test session across all rules and IPs"""
    global test_state
    rules = load_rules()
    enabled_rules = config.get('enabled_rules', list(range(1, 31)))
    global_ips = config.get('target_ips', [])
    rule_ip_map = config.get('rule_ip_map', {})
    test_count = clamp_int(config.get('test_count', 1), 1, 1, 100)
    delay = clamp_float(config.get('delay_between_tests', 1), 1.0, 0.0, 30.0)

    active_rules = [r for r in rules if r['id'] in enabled_rules]

    total_tests = 0
    for r in active_rules:
        ips_for_rule = rule_ip_map.get(str(r['id']), global_ips)
        if not ips_for_rule:
            ips_for_rule = global_ips
        total_tests += len(ips_for_rule) * test_count

    completed = 0
    session_results = []

    all_ips = set(global_ips)
    for v in rule_ip_map.values():
        if isinstance(v, list):
            all_ips.update(v)

    with test_lock:
        test_state.update({
            'running': True,
            'progress': 0,
            'total': total_tests,
            'start_time': datetime.datetime.now().isoformat(),
            'results': [],
            'session_id': session_id,
            'cancelled': False,
        })

    if config.get('discord_enabled') and config.get('discord_webhook'):
        msg = (
            f"🚀 **SIEM Test Session Started**\n"
            f"📋 Rules: {len(active_rules)}\n"
            f"🎯 Unique IPs: {len(all_ips)}\n"
            f"🔄 Test Count: {test_count}\n"
            f"📊 Total Tests: {total_tests}"
        )
        threading.Thread(target=send_discord, args=(config['discord_webhook'], msg, 0x5865F2, "🚀 Test Session Started"), daemon=True).start()

    for rule in active_rules:
        r_id_str = str(rule['id'])
        ips_for_rule = rule_ip_map.get(r_id_str)
        if not ips_for_rule:
            ips_for_rule = global_ips

        for ip in ips_for_rule:
            for attempt in range(test_count):
                with test_lock:
                    if test_state.get('cancelled'):
                        test_state['running'] = False
                        return

                    test_state['current_rule'] = f"Rule #{rule['id']}: {rule['name']}"
                    test_state['current_ip'] = ip
                    test_state['progress'] = completed

                result = test_rule(rule, ip, config)
                result['attempt'] = attempt + 1

                session_results.append(result)
                completed += 1

                with test_lock:
                    test_state['results'] = session_results[:]
                    test_state['progress'] = completed

                send_notification(config, rule, ip, result['status'], result.get('error', ''), result['response_time'])

                time.sleep(delay)

    all_results = load_json(RESULTS_FILE, {'sessions': []})
    all_results['sessions'].append({
        'session_id': session_id,
        'timestamp': datetime.datetime.now().isoformat(),
        'config_snapshot': {
            'target_ips': global_ips,
            'rule_ip_map': rule_ip_map,
            'test_count': test_count,
            'enabled_rules': enabled_rules,
        },
        'results': session_results,
        'summary': {
            'total': len(session_results),
            'pass': len([r for r in session_results if r['status'] == 'PASS']),
            'fail': len([r for r in session_results if r['status'] == 'FAIL']),
            'error': len([r for r in session_results if r['status'] == 'ERROR']),
        }
    })
    if len(all_results['sessions']) > 50:
        all_results['sessions'] = all_results['sessions'][-50:]
    save_json(RESULTS_FILE, all_results)

    summary = all_results['sessions'][-1]['summary']
    pass_rate = (summary['pass'] / summary['total'] * 100) if summary['total'] > 0 else 0
    color = 0x00FF7F if pass_rate >= 80 else (0xFFAA00 if pass_rate >= 50 else 0xFF4444)

    if config.get('discord_enabled') and config.get('discord_webhook'):
        msg = (
            f"📊 **Test Session Complete**\n"
            f"✅ Pass: {summary['pass']}\n"
            f"❌ Fail: {summary['fail']}\n"
            f"⚠️ Error: {summary['error']}\n"
            f"📈 Pass Rate: {pass_rate:.1f}%"
        )
        threading.Thread(target=send_discord, args=(config['discord_webhook'], msg, color, "📊 Test Complete"), daemon=True).start()

    if config.get('line_enabled') and config.get('line_token'):
        line_msg = f"📊 SIEM Test Complete\n✅ Pass: {summary['pass']}\n❌ Fail: {summary['fail']}\n⚠️ Error: {summary['error']}\nPass Rate: {pass_rate:.1f}%"
        threading.Thread(target=send_line, args=(config['line_token'], line_msg), daemon=True).start()

    with test_lock:
        test_state['running'] = False
        test_state['progress'] = completed
        test_state['current_rule'] = None
        test_state['current_ip'] = None


# ============================================================
# Scheduler & Pre-Test Notifications
# ============================================================
scheduler_thread = None
scheduler_stop = threading.Event()
scheduler_lock = threading.Lock()


def send_pre_test_notification(config: dict, sched_config: dict, next_run_ts: float):
    """Send advance alert before the scheduled test session begins"""
    rules = load_rules()
    enabled_rules = config.get('enabled_rules', list(range(1, len(rules) + 1)))
    active_rules = [r for r in rules if r['id'] in enabled_rules]
    global_ips = config.get('target_ips', [])
    rule_ip_map = config.get('rule_ip_map', {})

    all_ips = set(global_ips)
    for v in rule_ip_map.values():
        if isinstance(v, list):
            all_ips.update(v)

    next_run_dt = datetime.datetime.fromtimestamp(next_run_ts)
    next_run_str = next_run_dt.strftime('%Y-%m-%d %H:%M:%S')
    mode = sched_config.get('mode', 'quarterly')
    mode_names = {
        'quarterly': 'รอบ 3 เดือน (Quarterly Audit)',
        'monthly': 'รอบรายเดือน (Monthly)',
        'weekly': 'รอบรายสัปดาห์ (Weekly)',
        'daily': 'รอบรายวัน (Daily)',
        'interval': f"ทุกๆ {sched_config.get('interval_minutes', 60)} นาที"
    }
    mode_name = mode_names.get(mode, mode)

    advance_min = clamp_int(sched_config.get('pre_notify_advance_minutes', 1440), 1440, 5, 43200)
    if advance_min >= 1440:
        advance_text = f"{advance_min // 1440} วัน"
    elif advance_min >= 60:
        advance_text = f"{advance_min // 60} ชั่วโมง"
    else:
        advance_text = f"{advance_min} นาที"

    if config.get('discord_enabled') and config.get('discord_webhook'):
        discord_msg = (
            f"⏰ **[แจ้งเตือนล่วงหน้า] กำหนดการทดสอบ SIEM Rules ใกล้ถึงเวลาแล้ว**\n\n"
            f"📢 ระบบ SIEM Rule Tester Bot จะเริ่มการทดสอบอัตโนมัติในอีก **{advance_text}**\n"
            f"📅 **เวลาที่จะเริ่มทดสอบ:** `{next_run_str}`\n"
            f"⚙️ **โหมดการทดสอบ:** {mode_name}\n"
            f"📋 **จำนวน Rules ที่จะทดสอบ:** `{len(active_rules)}` Rules\n"
            f"🎯 **จำนวน Target IPs:** `{len(all_ips)}` IPs\n"
            f"ℹ️ กรุณาตรวจสอบสถานะ Network / Log Source ปลายทาง"
        )
        threading.Thread(
            target=send_discord,
            args=(config['discord_webhook'], discord_msg, 0xFFAA00, "⏰ แจ้งเตือนล่วงหน้า: SIEM Test Upcoming"),
            daemon=True
        ).start()

    if config.get('line_enabled') and config.get('line_token'):
        line_msg = (
            f"\n⏰ [แจ้งเตือนล่วงหน้า] SIEM Test Upcoming\n"
            f"ระบบจะเริ่มทดสอบอัตโนมัติในอีก {advance_text}\n"
            f"📅 เวลาเริ่ม: {next_run_str}\n"
            f"⚙️ โหมด: {mode_name}\n"
            f"📋 Rules: {len(active_rules)} ข้อ | IPs: {len(all_ips)} เครื่อง"
        )
        threading.Thread(
            target=send_line,
            args=(config['line_token'], line_msg),
            daemon=True
        ).start()


def calculate_next_run(sched_config: dict, from_time: float = None) -> float:
    """Calculate the next timestamp for a schedule run"""
    if from_time is None:
        from_time = time.time()

    mode = sched_config.get('mode', 'quarterly')

    if mode == 'quarterly':
        days = clamp_int(sched_config.get('quarterly_days', 90), 90, 1, 365)
        return from_time + (days * 86400)
    elif mode == 'monthly':
        days = clamp_int(sched_config.get('monthly_days', 30), 30, 1, 90)
        return from_time + (days * 86400)
    elif mode == 'weekly':
        return from_time + (7 * 86400)
    elif mode == 'daily':
        return from_time + 86400
    else:
        interval_min = clamp_int(sched_config.get('interval_minutes', 60), 60, 5, 10080)
        return from_time + (interval_min * 60)


def scheduler_worker():
    """Background scheduler loop supporting quarterly schedules & pre-test alerts"""
    while not scheduler_stop.is_set():
        try:
            sched_config = load_json(SCHEDULE_FILE, {})
            if sched_config.get('enabled'):
                now = time.time()
                next_run = sched_config.get('next_run', 0)

                if not next_run or next_run <= 0:
                    next_run = calculate_next_run(sched_config, now)
                    sched_config['next_run'] = next_run
                    sched_config['pre_notified'] = False
                    save_json(SCHEDULE_FILE, sched_config)

                pre_notify_enabled = sched_config.get('pre_notify_enabled', True)
                pre_notified = sched_config.get('pre_notified', False)
                advance_sec = clamp_int(sched_config.get('pre_notify_advance_minutes', 1440), 1440, 5, 43200) * 60

                if pre_notify_enabled and not pre_notified and (now >= next_run - advance_sec) and (now < next_run):
                    config = get_effective_config()
                    send_pre_test_notification(config, sched_config, next_run)
                    sched_config['pre_notified'] = True
                    save_json(SCHEDULE_FILE, sched_config)

                if now >= next_run:
                    config = get_effective_config()
                    session_id = secrets.token_hex(4)
                    sched_config['last_run'] = now
                    sched_config['next_run'] = calculate_next_run(sched_config, now)
                    sched_config['pre_notified'] = False
                    save_json(SCHEDULE_FILE, sched_config)

                    t = threading.Thread(target=run_test_session, args=(config, f"SCHED-{session_id}"), daemon=True)
                    t.start()
        except Exception as e:
            print(f"Scheduler worker error: {e}")

        scheduler_stop.wait(15)


def start_scheduler():
    global scheduler_thread
    with scheduler_lock:
        if scheduler_thread is not None and scheduler_thread.is_alive():
            return
        if not os.path.exists(CONFIG_FILE):
            save_json(CONFIG_FILE, DEFAULT_CONFIG)
        scheduler_stop.clear()
        scheduler_thread = threading.Thread(target=scheduler_worker, daemon=True)
        scheduler_thread.start()


# Start background scheduler once when running under WSGI (e.g. gunicorn)
if os.environ.get('DISABLE_SCHEDULER', 'false').lower() != 'true':
    start_scheduler()


# ============================================================
# API Routes
# ============================================================
@app.route('/')
def index():
    return send_from_directory('static', 'index.html')


@app.route('/api/rules', methods=['GET'])
@require_auth
def get_rules():
    return jsonify(load_rules())


@app.route('/api/rules/update', methods=['POST'])
@require_auth
def update_rule():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'Invalid JSON payload'}), 400
    rule_id = data.get('id')
    if rule_id is None:
        return jsonify({'error': 'Rule ID is required'}), 400

    if 'method' in data and data['method'] not in ALLOWED_METHODS:
        return jsonify({'error': f"Invalid method. Allowed: {sorted(ALLOWED_METHODS)}"}), 400
    if 'priority' in data and data['priority'] not in ALLOWED_PRIORITIES:
        return jsonify({'error': f"Invalid priority. Allowed: {sorted(ALLOWED_PRIORITIES)}"}), 400
    if 'path' in data:
        valid_path, sanitized_path = sanitize_http_path(data.get('path', ''))
        if not valid_path:
            return jsonify({'error': sanitized_path}), 400
        data['path'] = sanitized_path

    rules = load_rules()
    updated = False
    for r in rules:
        if r['id'] == rule_id:
            for key, max_len in [
                ('name', 200),
                ('description', 2000),
                ('category', 100),
                ('condition', 500),
                ('device', 200),
                ('test_type', 50),
                ('path', 512),
            ]:
                if key in data and isinstance(data[key], str):
                    r[key] = data[key][:max_len]
            if 'priority' in data:
                r['priority'] = data['priority']
            if 'method' in data:
                r['method'] = data['method']
            if 'port' in data:
                r['port'] = clamp_int(data['port'], 80, 0, 65535)
            updated = True
            break

    if not updated:
        return jsonify({'error': f'Rule #{rule_id} not found'}), 404

    save_json(RULES_FILE, rules)
    return jsonify({'success': True, 'rules': rules})


@app.route('/api/rules/add', methods=['POST'])
@require_auth
def add_rule():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'Invalid JSON payload'}), 400

    method = data.get('method', 'TCP')
    priority = data.get('priority', 'P2')
    if method not in ALLOWED_METHODS:
        return jsonify({'error': f"Invalid method. Allowed: {sorted(ALLOWED_METHODS)}"}), 400
    if priority not in ALLOWED_PRIORITIES:
        return jsonify({'error': f"Invalid priority. Allowed: {sorted(ALLOWED_PRIORITIES)}"}), 400

    valid_path, sanitized_path = sanitize_http_path(data.get('path', ''))
    if not valid_path:
        return jsonify({'error': sanitized_path}), 400

    rules = load_rules()
    if len(rules) >= 500:
        return jsonify({'error': 'Maximum rule limit reached (500)'}), 400

    next_id = max([r['id'] for r in rules], default=0) + 1
    port_val = clamp_int(data.get('port', 80), 80, 0, 65535)

    new_rule = {
        'id': next_id,
        'name': str(data.get('name', f'Custom Rule #{next_id}'))[:200],
        'description': str(data.get('description', ''))[:2000],
        'category': str(data.get('category', 'Custom'))[:100],
        'priority': priority,
        'method': method,
        'port': port_val,
        'test_type': str(data.get('test_type', 'tcp'))[:50],
        'condition': str(data.get('condition', 'Custom rule condition'))[:500],
        'device': str(data.get('device', 'Target Device'))[:200],
        'path': sanitized_path,
    }
    rules.append(new_rule)
    save_json(RULES_FILE, rules)
    return jsonify({'success': True, 'rule': new_rule, 'rules': rules})


@app.route('/api/rules/delete', methods=['POST'])
@require_auth
def delete_rule():
    data = request.get_json(silent=True) or {}
    rule_id = data.get('id')
    rules = load_rules()
    rules = [r for r in rules if r['id'] != rule_id]
    save_json(RULES_FILE, rules)
    return jsonify({'success': True, 'rules': rules})


@app.route('/api/rules/reset-defaults', methods=['POST'])
@require_auth
def reset_default_rules():
    if os.path.exists(DEFAULT_RULES_FILE):
        default_rules = load_json(DEFAULT_RULES_FILE, [])
        if default_rules:
            save_json(RULES_FILE, default_rules)
            return jsonify({'success': True, 'rules': default_rules})
    return jsonify({'error': 'Default rules backup not found'}), 404


@app.route('/api/config', methods=['GET', 'POST'])
@require_auth
def config_api():
    if request.method == 'GET':
        config = get_effective_config()
        safe_config = dict(config)
        # Mask stored secrets so they are not exposed verbatim via API
        if safe_config.get('discord_webhook'):
            safe_config['discord_webhook'] = SECRET_MASK
        if safe_config.get('line_token'):
            safe_config['line_token'] = SECRET_MASK
        return jsonify(safe_config)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Invalid JSON payload'}), 400

    existing = get_effective_config()
    updated = dict(existing)

    # Validate target_ips
    if 'target_ips' in data:
        if not isinstance(data['target_ips'], list) or len(data['target_ips']) > 500:
            return jsonify({'error': 'target_ips must be a list of at most 500 hosts'}), 400
        cleaned_ips = []
        for ip in data['target_ips']:
            valid, err = validate_target_host(ip)
            if not valid:
                return jsonify({'error': err}), 400
            cleaned_ips.append(ip.strip())
        updated['target_ips'] = cleaned_ips

    # Validate rule_ip_map
    if 'rule_ip_map' in data:
        if not isinstance(data['rule_ip_map'], dict):
            return jsonify({'error': 'rule_ip_map must be an object'}), 400
        cleaned_map = {}
        for k, v in data['rule_ip_map'].items():
            if not isinstance(v, list) or len(v) > 200:
                return jsonify({'error': f'Invalid IP list for rule {k}'}), 400
            cleaned_list = []
            for ip in v:
                valid, err = validate_target_host(ip)
                if not valid:
                    return jsonify({'error': err}), 400
                cleaned_list.append(ip.strip())
            cleaned_map[str(k)] = cleaned_list
        updated['rule_ip_map'] = cleaned_map

    if 'enabled_rules' in data:
        if not isinstance(data['enabled_rules'], list):
            return jsonify({'error': 'enabled_rules must be a list'}), 400
        updated['enabled_rules'] = [int(x) for x in data['enabled_rules'] if str(x).isdigit()]

    if 'test_count' in data:
        updated['test_count'] = clamp_int(data['test_count'], 1, 1, 100)
    if 'timeout' in data:
        updated['timeout'] = clamp_int(data['timeout'], 5, 1, 60)
    if 'delay_between_tests' in data:
        updated['delay_between_tests'] = clamp_float(data['delay_between_tests'], 1.0, 0.0, 30.0)
    if 'verify_ssl' in data:
        updated['verify_ssl'] = bool(data['verify_ssl'])

    # Secrets: preserve existing if mask sentinel is sent back
    if 'discord_webhook' in data:
        val = str(data['discord_webhook'] or '').strip()
        if val != SECRET_MASK:
            valid, err = validate_discord_webhook(val)
            if not valid:
                return jsonify({'error': err}), 400
            updated['discord_webhook'] = val

    if 'line_token' in data:
        val = str(data['line_token'] or '').strip()
        if val != SECRET_MASK:
            updated['line_token'] = val[:512]

    for bool_key in ('discord_enabled', 'line_enabled', 'notify_on_pass', 'notify_on_fail', 'schedule_enabled'):
        if bool_key in data:
            updated[bool_key] = bool(data[bool_key])

    save_json(CONFIG_FILE, updated)
    return jsonify({'success': True})


@app.route('/api/test/start', methods=['POST'])
@require_auth
def start_test():
    global test_state
    with test_lock:
        if test_state['running']:
            return jsonify({'error': 'Test already running'}), 400

    config = get_effective_config()
    session_id = secrets.token_hex(4)
    t = threading.Thread(target=run_test_session, args=(config, session_id), daemon=True)
    t.start()
    return jsonify({'success': True, 'session_id': session_id})


@app.route('/api/test/stop', methods=['POST'])
@require_auth
def stop_test():
    with test_lock:
        test_state['cancelled'] = True
    return jsonify({'success': True})


@app.route('/api/test/status', methods=['GET'])
@require_auth
def test_status():
    with test_lock:
        state = dict(test_state)
    return jsonify(state)


@app.route('/api/results', methods=['GET'])
@require_auth
def get_results():
    data = load_json(RESULTS_FILE, {'sessions': []})
    return jsonify(data)


@app.route('/api/results/clear', methods=['POST'])
@require_auth
def clear_results():
    save_json(RESULTS_FILE, {'sessions': []})
    return jsonify({'success': True})


@app.route('/api/schedule', methods=['GET', 'POST'])
@require_auth
def schedule_api():
    default_sched = {
        'enabled': False,
        'mode': 'quarterly',
        'interval_minutes': 60,
        'quarterly_days': 90,
        'monthly_days': 30,
        'pre_notify_enabled': True,
        'pre_notify_advance_minutes': 1440,
        'last_run': 0,
        'next_run': 0,
        'pre_notified': False,
    }
    if request.method == 'GET':
        data = load_json(SCHEDULE_FILE, default_sched)
        for k, v in default_sched.items():
            if k not in data:
                data[k] = v
        return jsonify(data)

    raw = request.get_json(silent=True) or {}
    if not isinstance(raw, dict):
        return jsonify({'error': 'Invalid JSON payload'}), 400

    mode = raw.get('mode', 'quarterly')
    if mode not in ALLOWED_SCHEDULE_MODES:
        return jsonify({'error': f"Invalid schedule mode. Allowed: {sorted(ALLOWED_SCHEDULE_MODES)}"}), 400

    existing = load_json(SCHEDULE_FILE, default_sched)
    now = time.time()
    data = {
        'enabled': bool(raw.get('enabled', False)),
        'mode': mode,
        'quarterly_days': clamp_int(raw.get('quarterly_days', 90), 90, 1, 365),
        'monthly_days': clamp_int(raw.get('monthly_days', 30), 30, 1, 90),
        'interval_minutes': clamp_int(raw.get('interval_minutes', 60), 60, 5, 10080),
        'pre_notify_enabled': bool(raw.get('pre_notify_enabled', True)),
        'pre_notify_advance_minutes': clamp_int(raw.get('pre_notify_advance_minutes', 1440), 1440, 5, 43200),
        'last_run': existing.get('last_run', 0),
        'next_run': 0,
        'pre_notified': False,
    }

    if data['enabled']:
        data['next_run'] = calculate_next_run(data, now)

    save_json(SCHEDULE_FILE, data)
    return jsonify({'success': True, 'schedule': data})


@app.route('/api/schedule/test-pre-notify', methods=['POST'])
@require_auth
def test_pre_notify_api():
    sched_config = load_json(SCHEDULE_FILE, {'mode': 'quarterly', 'pre_notify_advance_minutes': 1440})
    config = get_effective_config()
    next_run = sched_config.get('next_run') or (time.time() + 86400)
    send_pre_test_notification(config, sched_config, next_run)
    return jsonify({'success': True})


@app.route('/api/notify/test', methods=['POST'])
@require_auth
def test_notification():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'Invalid JSON payload'}), 400
    channel = data.get('channel', 'discord')
    config = get_effective_config()

    test_msg = (
        "🔔 **SIEM Tester - Test Notification**\n"
        "This is a test notification from SIEM Rule Tester Bot.\n"
        "If you see this, the notification is working correctly!"
    )

    if channel == 'discord':
        raw_webhook = str(data.get('webhook') or '').strip()
        webhook = config.get('discord_webhook', '') if (not raw_webhook or raw_webhook == SECRET_MASK) else raw_webhook
        valid, err = validate_discord_webhook(webhook)
        if not valid:
            return jsonify({'success': False, 'error': err}), 400
        success = send_discord(webhook, test_msg, 0x5865F2, "🔔 Test Notification")
        return jsonify({'success': success})
    elif channel == 'line':
        raw_token = str(data.get('token') or '').strip()
        token = config.get('line_token', '') if (not raw_token or raw_token == SECRET_MASK) else raw_token
        success = send_line(token, "\n🔔 SIEM Tester - Test Notification\nThis is a test notification from SIEM Rule Tester Bot.")
        return jsonify({'success': success})
    return jsonify({'error': 'Unknown channel'}), 400


@app.route('/api/rules/test-single', methods=['POST'])
@require_auth
def test_single_rule():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'Invalid JSON payload'}), 400
    rule_id = data.get('rule_id')
    ip = data.get('ip')
    valid, err = validate_target_host(ip)
    if not valid:
        return jsonify({'error': err}), 400

    config = get_effective_config()
    rules = load_rules()
    rule = next((r for r in rules if r['id'] == rule_id), None)
    if not rule:
        return jsonify({'error': 'Rule not found'}), 404
    result = test_rule(rule, ip.strip(), config)
    return jsonify(result)


# ============================================================
# Main
# ============================================================
if __name__ == '__main__':
    start_scheduler()

    host = os.environ.get('FLASK_HOST', '127.0.0.1')
    port = clamp_int(os.environ.get('PORT', 80), 80, 1, 65535)
    url = f"http://{host}" if port == 80 else f"http://{host}:{port}"

    print("=" * 60)
    print("  SIEM Rule Tester Bot - Backend API Server")
    print("=" * 60)
    print(f"  URL: {url}")
    print("  Press Ctrl+C to stop")
    print("=" * 60)

    app.run(host=host, port=port, debug=False, threaded=True)
