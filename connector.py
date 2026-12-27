#!/usr/bin/env python3
"""
GOLD SCALPER AI - CONNECTOR (Windows, single file)

Runs next to a MetaTrader 5 terminal (MetaTrader5 Python package is Windows-only).
Talks to the BOT (Render) over outbound HTTPS and uses the paired BOT engine for
read-only local-shadow parity and broker-state observation. In central mode it does
not run local entry or position-management decisions. It owns MT5 connectivity,
local persistence, heartbeat/lease transport, broker preflight, one-shot execution
and broker-result verification; the Render BOT owns strategy and management decisions.

WINDOWS USE (64-bit Windows, Python 3.9+ installed once):
  1. Install/run the paired release with connector.py and bot.py (or the bundled
     GoldScalperAI_BOT.py) together. The connector validates the BOT engine protocol
     and required API before any account worker can start. An optional remote engine
     source must be explicitly pinned to an immutable 40-character Git commit URL.
  2. Run: python connector.py
  3. The privacy-safe dashboard reports Render registration/heartbeat, MT5 installation,
     local worker-engine state and connector diagnostics. Customer account assignments and
     trading-account details remain in the protected owner web panel. Use Run in background
     to hide the dashboard while the bridge keeps running; reopen it
     from the Gold Scalper AI notification-area icon.
  The connector installs its missing Python dependencies, detects or securely provisions the official MT5 terminal,
  verifies each assigned broker login/server/mode and full XAUUSD broker specification, registers this PC
  directly with the BOT Render API using an owner-issued enrollment key, and registers itself to start at Windows logon.
  Broker account credentials are retrieved securely from the BOT when the WEB account is assigned.
Other commands: status | install-startup | uninstall-startup | selftest

One connector installation supervises isolated account workers. Render schedules accounts across all registered computers using reported RAM, disk and CPU headroom. Each account worker has its own MT5 terminal copy, engine instance and SQLite state database.

"""
import argparse, base64, collections, ctypes, datetime, hashlib, json, logging, math, os, platform, queue
import re, socket, sqlite3, subprocess, sys, threading, time, uuid, shutil, secrets, inspect, hmac
import urllib.parse as urlparse
import contextlib, logging.handlers, tempfile

VERSION = '5.40.60-STAGE18-LIVE-WAVE-REPAIR'
# Release labels are diagnostic only. Runtime compatibility is determined by the
# stable connector protocol, config schema, and required engine API.
BOT_ENGINE_PROTOCOL_REQUIRED = 1
BACKEND_CONFIG_SCHEMA_REQUIRED = 1

# Proportion 1 shared provider contract. The Windows connector is one execution
# provider; it must not read or receive the platform MetaApi master token.
EXECUTION_PROVIDER_CONTRACT_VERSION = 1
EXECUTION_PROVIDER_ID = "connector"
EXECUTION_PROVIDER_IDS = frozenset({"connector", "metaapi"})


# =============================================================================
# STEP 2 - CENTRAL BRIDGE PROTOCOL, DURABLE TRANSPORT, BROKER OBSERVATIONS,
# SIGNED ACTION STAGING, ONE-SHOT EXECUTION AND BROKER-RESULT RECONCILIATION.
# =============================================================================
CENTRAL_BRIDGE_PROTOCOL = 1
CENTRAL_BRIDGE_MAX_ENVELOPE_BYTES = 262144
CENTRAL_BRIDGE_KINDS = frozenset({
    "account_snapshot", "market_snapshot", "tick_batch", "action_result",
    "connector_health", "position_snapshot", "trade_history_snapshot", "pending_order_snapshot", "deal_history_snapshot", "history_order_snapshot", "recovery_snapshot", "reconciliation_result", "protocol_error",
})
CENTRAL_BRIDGE_REQUIRED_FIELDS = frozenset({
    "protocol", "message_id", "kind", "worker_id", "account_id",
    "lease_id", "sequence", "sent_at", "payload",
})

def central_bridge_envelope(kind, worker_id, account_id, lease_id, sequence, payload, message_id=None, sent_at=None):
    """Create a bounded, versioned bridge message; never embeds credentials."""
    if kind not in CENTRAL_BRIDGE_KINDS:
        raise ValueError("unsupported central bridge message kind")
    if not all(isinstance(v, str) and v.strip() for v in (worker_id, account_id, lease_id)):
        raise ValueError("worker_id, account_id and lease_id are required")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1 or sequence > 9223372036854775807:
        raise ValueError("sequence must be a positive signed 64-bit integer")
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    msg = {
        "protocol": CENTRAL_BRIDGE_PROTOCOL,
        "message_id": str(message_id or uuid.uuid4()),
        "kind": kind, "worker_id": worker_id.strip(),
        "account_id": account_id.strip(), "lease_id": lease_id.strip(),
        "sequence": sequence, "sent_at": float(time.time() if sent_at is None else sent_at),
        "payload": payload,
    }
    validate_central_bridge_envelope(msg)
    return msg

def validate_central_bridge_envelope(message):
    """Strict, bounded bridge envelope validation shared by BOT and connector."""
    if not isinstance(message, dict) or set(message) != CENTRAL_BRIDGE_REQUIRED_FIELDS:
        raise ValueError("bridge envelope must contain exactly the required fields")
    protocol = message.get("protocol")
    if isinstance(protocol, bool) or not isinstance(protocol, int) or protocol != CENTRAL_BRIDGE_PROTOCOL:
        raise ValueError("unsupported central bridge protocol")
    if not isinstance(message.get("kind"), str) or message["kind"] not in CENTRAL_BRIDGE_KINDS:
        raise ValueError("unsupported central bridge message kind")
    for key in ("message_id", "worker_id", "account_id", "lease_id"):
        value = message.get(key)
        if not isinstance(value, str) or not value.strip() or len(value) > 200:
            raise ValueError("invalid bridge field: " + key)
    try:
        uuid.UUID(message["message_id"])
    except (ValueError, TypeError, AttributeError):
        raise ValueError("message_id must be a UUID")
    seq = message.get("sequence")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1 or seq > 9223372036854775807:
        raise ValueError("invalid bridge sequence")
    stamp = message.get("sent_at")
    if isinstance(stamp, bool) or not isinstance(stamp, (int, float)) or not math.isfinite(float(stamp)) or stamp <= 0:
        raise ValueError("invalid bridge timestamp")
    payload = message.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("bridge payload must be an object")
    # Bound nested JSON complexity independently of the total wire-byte limit.
    # This prevents deeply nested or node-heavy payloads from exhausting parser,
    # serializer, or validator resources before normal size checks can run.
    nodes, stack = 0, [(payload, 0)]
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > 8192 or depth > 16:
            raise ValueError("bridge payload exceeds structural limits")
        if isinstance(value, dict):
            for key, child in value.items():
                if not isinstance(key, str) or not key or len(key) > 256:
                    raise ValueError("bridge payload contains an invalid object key")
                stack.append((child, depth + 1))
        elif isinstance(value, list):
            stack.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if len(value) > 65536:
                raise ValueError("bridge payload contains an oversized string")
        elif isinstance(value, bool) or value is None:
            continue
        elif isinstance(value, int):
            if value.bit_length() > 256:
                raise ValueError("bridge payload contains an oversized integer")
        elif isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError("bridge payload contains a non-finite number")
        else:
            raise ValueError("bridge payload contains a non-JSON value")
    try:
        raw = json.dumps(message, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ValueError("bridge envelope is not valid finite JSON")
    if len(raw) > CENTRAL_BRIDGE_MAX_ENVELOPE_BYTES:
        raise ValueError("bridge envelope exceeds maximum size")
    return True


REQUIRED_BACKEND_CAPABILITIES = frozenset({
    "worker_bearer_auth_v1", "worker_register_v1", "worker_heartbeat_v1",
    "engine_config_v1", "worker_command_ack_v1", "worker_command_result_v1",
    "worker_account_credentials_v1", "worker_log_ingest_v1",
    "account_assignment_v1", "account_telemetry_v1", "position_events_v1",
    "worker_lease_v1", "worker_heartbeat_ack_v2", "central_bridge_envelope_v1", "central_bridge_durable_transport_v1",
})
# Runtime fallback is deliberately opt-in. The installer bundles the paired BOT
# engine; silently falling back to a moving main-branch URL can load stale code.
# Set GS_BOT_ENGINE_URL only when operating an unbundled/source installation.
BOT_ENGINE_SOURCE_URL = os.environ.get("GS_BOT_ENGINE_URL", "").strip()

# Wave endpoints are part of the signed-off connector release. The connector
# discovers the active wave from the shared WEB authority and selects its paired
# BOT automatically; customers never enter wave IDs or BOT URLs.
_DEFAULT_WEB_API_URLS = (
    "https://gold-scalper-ymvb.onrender.com",  # WEB1
    "https://gold-scalper-3924.onrender.com",  # WEB2
    "https://gold-scalper-us9e.onrender.com",  # WEB3
)
_DEFAULT_BOT_URLS = (
    "https://gold-trading-bot-1-15n5.onrender.com",  # BOT1 / Wave 1
    "https://gold-trading-bot-1h2n.onrender.com",    # BOT2 / Wave 2
    "https://gold-trading-bot-lrqo.onrender.com",    # BOT3 / Wave 3
)
# Kept as a tuple for diagnostics and compatibility only. Runtime selection
# always goes through connector_backend_urls() and returns exactly one BOT.
BOT_URLS = _DEFAULT_BOT_URLS
BOT_URL = BOT_URLS[0]
_WAVE_AUTHORITY_CACHE_LOCK = threading.RLock()
_WAVE_AUTHORITY_CACHE = None
_WAVE_AUTHORITY_CACHE_UNTIL = 0.0
_WAVE_AUTHORITY_CACHE_SECONDS = 2.0
AUTO_INSTALL_MT5 = True  # Install the official MetaQuotes terminal when no supported terminal is present.
MT5_SETUP_URL = os.environ.get("GS_MT5_SETUP_URL", "https://download.mql5.com/cdn/web/metaquotes.software.corp/mt5/mt5setup.exe").strip()

# =============================================================================
# SECTION 2 - utilities, logging with redaction, DPAPI secret store, state store
# =============================================================================
def _windows_hidden_subprocess_options():
    """Keep Windows security utilities isolated from console Ctrl+C events."""
    options = {}
    if platform.system() == "Windows":
        # CREATE_NEW_PROCESS_GROUP prevents a console Ctrl+C intended for the
        # connector from being delivered to the ACL utility. CREATE_NO_WINDOW
        # also avoids attaching the utility to an interactive console.
        options["creationflags"] = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )
        startupinfo_type = getattr(subprocess, "STARTUPINFO", None)
        if startupinfo_type is not None:
            startupinfo = startupinfo_type()
            startupinfo.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 1)
            startupinfo.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
            options["startupinfo"] = startupinfo
    return options


def _run_windows_security_command(command, timeout=180, retries=3):
    """Run a Windows security utility without inheriting console control events.

    STATUS_CONTROL_C_EXIT (0xC000013A) means the child was interrupted. Retry
    that specific transient failure; do not retry genuine ACL/identity errors.
    """
    options = _windows_hidden_subprocess_options()
    last_result = None
    for attempt in range(max(1, int(retries))):
        try:
            result = subprocess.run(
                command, check=False, capture_output=True, text=True,
                timeout=timeout, stdin=subprocess.DEVNULL, **options
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                "Windows security command timed out after %ss: %s" % (timeout, command[0])
            ) from exc
        last_result = result
        if result.returncode == 0:
            return result
        exit_code = int(result.returncode) & 0xFFFFFFFF
        if exit_code != 0xC000013A or attempt + 1 >= max(1, int(retries)):
            details = (result.stderr or result.stdout or "").strip()
            if len(details) > 1200:
                details = details[-1200:]
            message = "Windows security command failed (exit 0x%08X): %s" % (
                exit_code, command[0]
            )
            if details:
                message += ": " + details
            raise RuntimeError(message)
        time.sleep(0.35 * (attempt + 1))
    # Defensive: the loop always returns or raises.
    raise RuntimeError("Windows security command did not complete: %s" % command[0])


def secure_local_path(path, is_dir=False):
    """Restrict connector data paths to the current user (and SYSTEM on Windows)."""
    path = os.path.abspath(path)
    if platform.system() == "Windows":
        try:
            identity_result = _run_windows_security_command(
                ["whoami", "/user", "/fo", "csv", "/nh"], timeout=15, retries=2
            )
            identity = (identity_result.stdout or "").strip()
            import csv as _csv
            rows = list(_csv.reader([identity]))
            sid = rows[0][-1].strip() if rows and rows[0] else ""
            if not re.fullmatch(r"S-1-(?:[0-9]+-){1,14}[0-9]+", sid):
                raise RuntimeError("current Windows user SID could not be determined")
            user_rule = "*%s:(OI)(CI)F" % sid if is_dir else "*%s:F" % sid
            system_rule = "*S-1-5-18:(OI)(CI)F" if is_dir else "*S-1-5-18:F"
            command = ["icacls", path, "/inheritance:r", "/grant:r", user_rule, system_rule]
            if is_dir:
                command.append("/T")
            _run_windows_security_command(command, timeout=180, retries=3)
        except Exception as exc:
            raise RuntimeError(
                "could not secure connector data permissions: %s" % str(exc)
            ) from exc
    else:
        try:
            os.chmod(path, 0o700 if is_dir else 0o600)
        except OSError as exc:
            raise RuntimeError("could not secure connector data permissions") from exc
    return path



def data_dir():
    base = os.environ.get("GS_DATA_DIR") or os.path.join(
        os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or os.environ.get("PROGRAMDATA") or os.path.expanduser("~"),
        "GoldScalperAI")
    os.makedirs(base, exist_ok=True)
    return secure_local_path(base, is_dir=True)

def fresh_reenrollment_config(current_config, url):
    """Create a new server registration identity after local credential loss."""
    return {"url": str(url), "installation_id": uuid.uuid4().hex}

def atomic_write(path, raw):
    """Durably replace a file without exposing a permissive POSIX temp file.

    The temporary file is created exclusively in the destination directory so
    os.replace remains atomic. On POSIX it is owner-only from its first byte;
    after replacement the parent directory is synced where supported so the
    rename itself survives a sudden power loss. Windows inherits the secured
    parent-directory ACL used by connector data files.
    """
    path = os.path.abspath(path)
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    tmp = path + ".tmp-" + uuid.uuid4().hex
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = None
    try:
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, "wb") as f:
            fd = None
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
            if os.name != "nt":
                os.fchmod(f.fileno(), 0o600)
        os.replace(tmp, path)
        if os.name != "nt" and hasattr(os, "O_DIRECTORY"):
            dir_fd = None
            try:
                dir_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
                os.fsync(dir_fd)
            except OSError:
                # Some filesystems do not support directory fsync; the file
                # itself is already synced and atomically installed.
                pass
            finally:
                if dir_fd is not None:
                    os.close(dir_fd)
    finally:
        if fd is not None:
            os.close(fd)
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass


_SENSITIVE_FIELD_PATTERN = re.compile(
    r"(?i)([\"']?(?:password|passwd|pwd|token|secret|credential|"
    r"access[_-]?token|refresh[_-]?token|api[_-]?key|access[_-]?key|"
    r"client[_-]?secret|enrollment[_-]?key|authorization)[\"']?\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|(?:Bearer\s+)?[^\s,;}}&#]+)"
)
_BEARER_PATTERN = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/-]+=*")
_URL_SECRET_QUERY_PATTERN = re.compile(
    r"(?i)([?&](?:access[_-]?token|refresh[_-]?token|token|api[_-]?key|"
    r"access[_-]?key|client[_-]?secret|secret|password|passwd|authorization)=)[^&#\s]*"
)


def _redact_sensitive_text(value, replacement="[REDACTED]"):
    """Redact credential fields, bearer headers and secret-bearing URL query values."""
    msg = str(value or "Unknown error")
    msg = _SENSITIVE_FIELD_PATTERN.sub(lambda m: m.group(1) + replacement, msg)
    msg = _BEARER_PATTERN.sub(lambda m: m.group(1) + replacement, msg)
    msg = _URL_SECRET_QUERY_PATTERN.sub(lambda m: m.group(1) + replacement, msg)
    with Redactor._secrets_lock:
        registered = tuple(Redactor.secrets)
    for secret in registered:
        if secret:
            msg = msg.replace(secret, replacement)
    return msg


class Redactor(logging.Filter):
    secrets = set()
    _secrets_lock = threading.RLock()

    @classmethod
    def add_secret(cls, value):
        value = str(value or "")
        if value:
            with cls._secrets_lock:
                cls.secrets.add(value)

    @classmethod
    def remove_secret(cls, value):
        value = str(value or "")
        if value:
            with cls._secrets_lock:
                cls.secrets.discard(value)

    def filter(self, record):
        msg = _redact_sensitive_text(record.getMessage(), "***")
        record.msg, record.args = msg, ()
        # Exception text is rendered by logging.Formatter after filters run.
        # Redact it here and suppress the original exc_info so tracebacks cannot
        # bypass the normal message redactor when handlers write diagnostic logs.
        if record.exc_info:
            try:
                rendered = logging.Formatter().formatException(record.exc_info)
                record.exc_text = _redact_sensitive_text(rendered, "***")
                record.exc_info = None
            except Exception:
                record.exc_text = "[REDACTED EXCEPTION DETAILS]"
                record.exc_info = None
        if record.exc_text:
            record.exc_text = _redact_sensitive_text(record.exc_text, "***")
        if record.stack_info:
            record.stack_info = _redact_sensitive_text(record.stack_info, "***")
        return True


def _safe_diagnostic(value, limit=700):
    """Return a bounded diagnostic with credentials and tokens redacted."""
    return _redact_sensitive_text(value, "[REDACTED]")[:limit]


def _startup_error_dialog(message):
    """Show a bounded startup error on Windows; remain useful in headless diagnostics."""
    rendered = _safe_diagnostic(message, 2400)
    if os.name == "nt":
        try:
            ctypes.windll.user32.MessageBoxW(None, rendered, "Gold Scalper AI", 0x10)
            return
        except Exception:
            pass
    try:
        sys.stderr.write("Gold Scalper AI startup error: %s\n" % rendered)
        sys.stderr.flush()
    except Exception:
        pass


@contextlib.contextmanager
def _coordinated_log_lock(base_path):
    """Cross-process lock shared by a log writer and the central spooler."""
    lock_path = os.path.abspath(base_path) + ".coord.lock"
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    with open(lock_path, "a+b") as lock_file:
        if os.path.getsize(lock_path) == 0:
            lock_file.write(b"\0"); lock_file.flush()
        lock_file.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock_file.seek(0); msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


class DurableRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """Rotate to unique archives; the supervisor deletes only fully spooled archives."""
    def __init__(self, filename, max_bytes=5 * 1024 * 1024):
        self.coordination_path = os.path.abspath(filename)
        super().__init__(filename, mode="a", maxBytes=max_bytes, backupCount=0, encoding="utf-8", delay=False)

    def emit(self, record):
        try:
            with _coordinated_log_lock(self.coordination_path):
                super().emit(record)
        except Exception:
            self.handleError(record)

    def doRollover(self):
        if self.stream:
            self.stream.flush(); self.stream.close(); self.stream = None
        if os.path.exists(self.baseFilename) and os.path.getsize(self.baseFilename) > 0:
            archive = self.baseFilename + ".archive-" + str(time.time_ns()) + "-" + uuid.uuid4().hex
            os.replace(self.baseFilename, archive)
        if not self.delay:
            self.stream = self._open()


def _join_thread_before_resource_close(thread, initial_timeout, label, repeat_timeout=5.0):
    """Do not close shared resources while a worker thread may still use them.

    The initial timeout keeps shutdown diagnostics responsive. If the thread is
    still alive, wait in bounded intervals rather than closing SQLite/MT5 state
    underneath it or allowing the process to exit with a daemon thread active.
    The coordinator's process-level shutdown timeout remains the external fence.
    """
    if thread is None:
        return True
    thread.join(timeout=max(0.0, float(initial_timeout)))
    while thread.is_alive():
        log.warning("%s is still active during shutdown; keeping shared resources open", label)
        thread.join(timeout=max(0.25, float(repeat_timeout)))
    return True


_CONNECTOR_LOG_PATH = None

def connector_log_path():
    """Return a per-user writable log path; never let a stale Windows ACL block startup."""
    global _CONNECTOR_LOG_PATH
    if _CONNECTOR_LOG_PATH:
        return _CONNECTOR_LOG_PATH
    candidates = []
    try:
        candidates.append(os.path.join(data_dir(), "connector.log"))
    except Exception:
        pass
    for base in (os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA"),
                 os.path.join(tempfile.gettempdir(), "GoldScalperAI-" + str(os.getpid()))):
        if base:
            candidates.append(os.path.join(base, "GoldScalperAI", "logs", "connector.log"))
    for candidate in candidates:
        try:
            folder = os.path.dirname(os.path.abspath(candidate))
            os.makedirs(folder, exist_ok=True)
            # Verify both the log and its coordination lock can be opened by this user.
            with open(candidate, "a", encoding="utf-8"):
                pass
            with open(candidate + ".coord.lock", "a+b"):
                pass
            _CONNECTOR_LOG_PATH = candidate
            return candidate
        except OSError:
            continue
    _CONNECTOR_LOG_PATH = None
    return None

def setup_logging():
    log = logging.getLogger("gs")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    handlers = []
    path = connector_log_path()
    if path:
        try:
            # Unique archives are retained until the supervisor has durably spooled them.
            handlers.append(DurableRotatingFileHandler(path))
        except (OSError, PermissionError) as exc:
            _startup_error_dialog("Connector log file is not writable. The connector will continue with session diagnostics only.\n" + _safe_diagnostic(exc, 500))
    if os.environ.get("GS_BACKGROUND", "0") != "1":
        handlers.append(logging.StreamHandler())
    if not handlers:
        handlers.append(logging.NullHandler())
    for h in handlers:
        h.setFormatter(fmt)
        h.addFilter(Redactor())
        log.addHandler(h)
    return log

log = logging.getLogger("gs")

class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

class SecretStore:
    """Windows DPAPI (bound to the Windows user). Non-Windows needs GS_ALLOW_INSECURE_STORE=1 (tests only).

    Bound the serialized store before writing or reading it. This prevents a
    corrupted or unexpectedly large local file from consuming unbounded memory
    during connector startup. The non-Windows test encoding is never accepted
    unless the explicit test-only opt-in is present.
    """
    MAX_STORE_BYTES = 1024 * 1024

    def __init__(self, path):
        self.path = os.path.abspath(path)
    def _protect(self, raw):
        if platform.system() != "Windows":
            if os.environ.get("GS_ALLOW_INSECURE_STORE") != "1":
                raise RuntimeError("DPAPI unavailable; refusing to store secrets unprotected")
            return base64.b64encode(raw)
        buf = ctypes.create_string_buffer(raw, len(raw))
        inb, outb = _Blob(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), _Blob()
        if not ctypes.windll.crypt32.CryptProtectData(ctypes.byref(inb), None, None, None, None, 0, ctypes.byref(outb)):
            raise OSError("CryptProtectData failed")
        try:
            return ctypes.string_at(outb.pbData, outb.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(outb.pbData)
    def _unprotect(self, raw):
        if platform.system() != "Windows":
            return base64.b64decode(raw)
        buf = ctypes.create_string_buffer(raw, len(raw))
        inb, outb = _Blob(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), _Blob()
        if not ctypes.windll.crypt32.CryptUnprotectData(ctypes.byref(inb), None, None, None, None, 0, ctypes.byref(outb)):
            raise OSError("CryptUnprotectData failed")
        try:
            return ctypes.string_at(outb.pbData, outb.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(outb.pbData)
    def save(self, obj):
        if not isinstance(obj, dict):
            raise ValueError("secret store root must be an object")
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(raw) > self.MAX_STORE_BYTES:
            raise ValueError("protected connector secret store exceeds the size limit")
        protected = self._protect(raw)
        if len(protected) > self.MAX_STORE_BYTES + 65536:
            raise ValueError("protected connector secret store exceeds the size limit")
        atomic_write(self.path, protected)
        secure_local_path(self.path, is_dir=False)
    def load(self):
        if not os.path.exists(self.path):
            return {}
        try:
            secure_local_path(self.path, is_dir=False)
            if os.path.getsize(self.path) > self.MAX_STORE_BYTES + 65536:
                raise ValueError("protected connector secret store exceeds the size limit")
            with open(self.path, "rb") as f:
                protected = f.read(self.MAX_STORE_BYTES + 65537)
            if len(protected) > self.MAX_STORE_BYTES + 65536:
                raise ValueError("protected connector secret store exceeds the size limit")
            raw = self._unprotect(protected)
            if len(raw) > self.MAX_STORE_BYTES:
                raise ValueError("connector secret store exceeds the size limit")
            value = json.loads(raw.decode("utf-8"))
            if not isinstance(value, dict):
                raise ValueError("secret store root must be an object")
            return value
        except Exception:
            # Do not expose OS/DPAPI/parser details: they may contain local paths
            # or implementation data. Never silently replace an unreadable store.
            raise RuntimeError("Protected connector credentials cannot be recovered; explicit administrator recovery is required") from None
    def quarantine_for_reenrollment(self, confirm=False):
        """Preserve an unreadable store before an explicitly authorized fresh enrollment."""
        if confirm is not True:
            raise RuntimeError("Explicit confirmation is required before local credential recovery")
        if not os.path.exists(self.path):
            return None
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        backup = self.path + ".unrecoverable-" + stamp
        suffix = 0
        while os.path.exists(backup):
            suffix += 1
            backup = self.path + ".unrecoverable-" + stamp + "-" + str(suffix)
        # Preserve the original bytes for investigation; do not delete or overwrite.
        os.replace(self.path, backup)
        secure_local_path(backup, is_dir=False)
        return backup

class StateStore:
    """Durable engine state (survives restarts). SQLite, one file per connector."""
    def __init__(self, path):
        self.lock = threading.RLock()
        self.path = os.path.abspath(path)
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        self.c = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        # Refuse to initialize or migrate a damaged state database.  SQLite may
        # otherwise allow some reads/writes from a partially corrupt file;
        # silently continuing could lose execution history and weaken replay
        # protection.  quick_check also sees committed WAL content after SQLite
        # has performed its normal WAL recovery on connection.
        try:
            _integrity_rows = self.c.execute("PRAGMA quick_check").fetchall()
            if not _integrity_rows or any(str(row[0]).lower() != "ok" for row in _integrity_rows):
                raise RuntimeError("connector state database integrity check failed; database preserved for recovery")
        except Exception:
            self.c.close()
            self.c = None
            raise RuntimeError("connector state database cannot be verified; refusing startup and preserving its files") from None
        self.c.execute("PRAGMA journal_mode=WAL")
        self.c.execute("PRAGMA synchronous=FULL")
        self.c.execute("PRAGMA busy_timeout=30000")
        self.c.executescript("""
          CREATE TABLE IF NOT EXISTS pos(key TEXT PRIMARY KEY, data TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS outbox(event_id TEXT PRIMARY KEY, data TEXT NOT NULL, sent INTEGER DEFAULT 0, ts REAL);
          CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
          CREATE TABLE IF NOT EXISTS account_control_commands(
            command_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, command_type TEXT NOT NULL,
            expires_at REAL NOT NULL, state TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL);
          CREATE INDEX IF NOT EXISTS ix_account_control_commands_state
            ON account_control_commands(state,created_at);
          CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY, data TEXT NOT NULL, ts REAL, status TEXT);
          CREATE TABLE IF NOT EXISTS central_action_journal(
            action_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL, fingerprint TEXT NOT NULL,
            account_id TEXT NOT NULL, lease_id TEXT NOT NULL, state TEXT NOT NULL,
            result_json TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS central_tick_outbox(
            account_id TEXT NOT NULL, lease_id TEXT NOT NULL, stream_id TEXT NOT NULL,
            tick_sequence INTEGER NOT NULL, symbol TEXT NOT NULL, tick_json TEXT NOT NULL,
            created_at REAL NOT NULL, PRIMARY KEY(account_id,lease_id,stream_id,tick_sequence));
          CREATE TABLE IF NOT EXISTS central_tick_batches(
            message_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, lease_id TEXT NOT NULL,
            stream_id TEXT NOT NULL, first_sequence INTEGER NOT NULL, last_sequence INTEGER NOT NULL,
            payload_json TEXT NOT NULL, created_at REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
          CREATE INDEX IF NOT EXISTS ix_central_tick_outbox_order
            ON central_tick_outbox(account_id,lease_id,stream_id,tick_sequence);
          CREATE TABLE IF NOT EXISTS central_action_recovery_acks(
            action_id TEXT NOT NULL, current_lease_id TEXT NOT NULL,
            ack_json TEXT NOT NULL, acknowledged_at REAL NOT NULL,
            PRIMARY KEY(action_id,current_lease_id));
          CREATE TABLE IF NOT EXISTS central_action_handoff(
            action_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
            account_id TEXT NOT NULL, lease_id TEXT NOT NULL, worker_id TEXT NOT NULL,
            envelope_json TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'queued',
            created_at REAL NOT NULL, updated_at REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS central_action_reconciliation(
            action_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, account_id TEXT NOT NULL,
            lease_id TEXT NOT NULL, evidence_hash TEXT NOT NULL, state TEXT NOT NULL,
            evidence_json TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS central_reconciliation_outbox(
            action_id TEXT NOT NULL, evidence_hash TEXT NOT NULL, fingerprint TEXT NOT NULL,
            account_id TEXT NOT NULL, lease_id TEXT NOT NULL, state TEXT NOT NULL,
            payload_json TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0, acknowledged_at REAL, ack_json TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(action_id,evidence_hash));
          CREATE INDEX IF NOT EXISTS ix_central_reconciliation_outbox_pending
            ON central_reconciliation_outbox(acknowledged_at,created_at);
          CREATE TABLE IF NOT EXISTS log_offsets(path TEXT PRIMARY KEY, inode TEXT NOT NULL, offset INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS log_outbox(event_id TEXT PRIMARY KEY, source TEXT NOT NULL, seq TEXT NOT NULL,
            content TEXT NOT NULL, ts REAL NOT NULL, sent INTEGER NOT NULL DEFAULT 0);
        """)
        self.c.commit()
        # E2: a reconciliation delivery keeps one message identity and sequence
        # across network retries and process restarts. This is essential because
        # the BOT's bridge inbox and reconciliation evidence ledger are idempotent
        # by message_id; generating a fresh envelope after a lost acknowledgement
        # would otherwise create a second evidence event.
        _recon_outbox_columns = {str(r[1]) for r in self.c.execute(
            "PRAGMA table_info(central_reconciliation_outbox)").fetchall()}
        if "message_id" not in _recon_outbox_columns:
            self.c.execute("ALTER TABLE central_reconciliation_outbox ADD COLUMN message_id TEXT NOT NULL DEFAULT ''")
        if "message_sequence" not in _recon_outbox_columns:
            self.c.execute("ALTER TABLE central_reconciliation_outbox ADD COLUMN message_sequence INTEGER NOT NULL DEFAULT 0")
        if "delivery_hold_reason" not in _recon_outbox_columns:
            self.c.execute("ALTER TABLE central_reconciliation_outbox ADD COLUMN delivery_hold_reason TEXT NOT NULL DEFAULT ''")
        if "delivery_hold_at" not in _recon_outbox_columns:
            self.c.execute("ALTER TABLE central_reconciliation_outbox ADD COLUMN delivery_hold_at REAL")
        self.c.commit()
        # Additive migration: older journals did not persist the originating worker.
        # Never infer that identity from the currently running worker after reassignment.
        columns = {str(r[1]) for r in self.c.execute("PRAGMA table_info(central_action_journal)").fetchall()}
        if "origin_worker_id" not in columns:
            self.c.execute("ALTER TABLE central_action_journal ADD COLUMN origin_worker_id TEXT NOT NULL DEFAULT ''")
            self.c.commit()
        # Persist the exact server acknowledgement separately from the local
        # staged payload. A timeout or malformed response must never advance the
        # journal to reported.
        if "server_ack_json" not in columns:
            self.c.execute("ALTER TABLE central_action_journal ADD COLUMN server_ack_json TEXT NOT NULL DEFAULT ''")
            self.c.commit()
        # A staged acknowledgement is separate from the later broker-submission
        # acknowledgement. Staging must NOT move the execution journal out of
        # prepared, because the one-shot claim requires that exact state.
        columns = {str(r[1]) for r in self.c.execute("PRAGMA table_info(central_action_journal)").fetchall()}
        if "staged_ack_json" not in columns:
            self.c.execute("ALTER TABLE central_action_journal ADD COLUMN staged_ack_json TEXT NOT NULL DEFAULT ''")
            self.c.commit()
        # Persist broker submission outcome separately from server acknowledgement.
        # recovery_required remains unresolved until independent broker reconciliation.
        columns = {str(r[1]) for r in self.c.execute("PRAGMA table_info(central_action_journal)").fetchall()}
        if "execution_result_json" not in columns:
            self.c.execute("ALTER TABLE central_action_journal ADD COLUMN execution_result_json TEXT NOT NULL DEFAULT ''")
            self.c.commit()
        # BEGIN IMMEDIATE in prepare_central_action serializes account-scoped
        # idempotency checks across SQLite processes without requiring a risky
        # unique-index migration on legacy journals that may already contain duplicates.
        self.c.commit()
        # Create a transactionally consistent SQLite online backup after schema
        # recovery/migrations. SQLite's backup API includes committed WAL content;
        # copying state.db directly would not.
        self.create_verified_backup()

    def create_verified_backup(self, retention=5):
        """Create an atomic, integrity-checked online backup; never copy live WAL files."""
        with self.lock:
            if getattr(self, "c", None) is None:
                raise RuntimeError("cannot back up a closed connector state database")
            backup_dir = self.path + ".backups"
            os.makedirs(backup_dir, exist_ok=True)
            secure_local_path(backup_dir, is_dir=True)
            stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + ("-%06d" % (time.time_ns() % 1000000))
            final_path = os.path.join(backup_dir, "state-" + stamp + ".sqlite3")
            temp_path = final_path + ".tmp"
            target = None
            try:
                target = sqlite3.connect(temp_path, timeout=30)
                self.c.backup(target, pages=256, sleep=0.05)
                rows = target.execute("PRAGMA integrity_check").fetchall()
                if not rows or any(str(row[0]).lower() != "ok" for row in rows):
                    raise RuntimeError("database backup failed its integrity check")
                target.commit()
                target.close(); target = None
                # Windows requires a writable file handle for FlushFileBuffers,
                # which Python's os.fsync uses. Opening this completed SQLite
                # backup read-only can raise OSError(9, "Bad file descriptor")
                # on Windows even though the SQLite backup itself succeeded.
                # Reopen read/write (without truncation) solely for the durability
                # flush, then close before ACL changes and atomic replacement.
                with open(temp_path, "r+b") as stream:
                    stream.flush()
                    os.fsync(stream.fileno())
                secure_local_path(temp_path, is_dir=False)
                os.replace(temp_path, final_path)
                secure_local_path(final_path, is_dir=False)
                try:
                    dir_fd = os.open(backup_dir, getattr(os, "O_DIRECTORY", 0) | os.O_RDONLY)
                    try: os.fsync(dir_fd)
                    finally: os.close(dir_fd)
                except (AttributeError, OSError):
                    pass
                backups = sorted((os.path.join(backup_dir, name) for name in os.listdir(backup_dir)
                                  if name.startswith("state-") and name.endswith(".sqlite3") and
                                  os.path.isfile(os.path.join(backup_dir, name)) and
                                  not os.path.islink(os.path.join(backup_dir, name))), key=os.path.getmtime)
                keep = max(1, min(20, int(retention)))
                for stale in backups[:-keep]:
                    try: os.remove(stale)
                    except OSError: pass
                return final_path
            except Exception as exc:
                # Release every SQLite handle before the caller (including the
                # Windows self-test TemporaryDirectory) attempts filesystem cleanup.
                if target is not None:
                    try: target.close()
                    except Exception: pass
                try:
                    if os.path.exists(temp_path): os.remove(temp_path)
                except OSError: pass
                # StateStore construction must not leak its primary connection
                # when the mandatory backup fails. Closing it preserves the DB
                # contents while allowing Windows to remove temporary test dirs.
                source = getattr(self, "c", None)
                if source is not None:
                    try: source.close()
                    except Exception: pass
                    self.c = None
                # Include a bounded, path-redacted cause so Windows CI failures
                # identify the actual OS/SQLite error instead of only this wrapper.
                detail = str(exc)[:240]
                for sensitive_path in (self.path, backup_dir, temp_path, final_path):
                    if sensitive_path:
                        detail = detail.replace(str(sensitive_path), "<local-path>")
                detail = re.sub(r"[A-Za-z]:\\[^\s'\"]+", "<local-path>", detail)
                cause = type(exc).__name__
                if getattr(exc, "winerror", None) is not None:
                    cause += " winerror=%s" % getattr(exc, "winerror")
                if getattr(exc, "errno", None) is not None:
                    cause += " errno=%s" % getattr(exc, "errno")
                raise RuntimeError(
                    "verified connector state backup could not be created; existing database preserved (%s: %s)"
                    % (cause, detail)
                ) from None

    @staticmethod
    def verify_backup(path):
        """Verify a standalone backup read-only without modifying it."""
        if not os.path.isfile(path) or os.path.islink(path):
            return False
        try:
            check = sqlite3.connect("file:%s?mode=ro" % os.path.abspath(path).replace("\\", "/"), uri=True, timeout=10)
            try:
                rows = check.execute("PRAGMA integrity_check").fetchall()
                return bool(rows) and all(str(row[0]).lower() == "ok" for row in rows)
            finally:
                check.close()
        except Exception:
            return False

    @classmethod
    def restore_verified_backup(cls, backup_path, target_path):
        """Restore a verified backup to a NEW path; never overwrite existing live state."""
        backup = os.path.abspath(str(backup_path))
        target = os.path.abspath(str(target_path))
        if os.path.exists(target) or os.path.islink(target):
            raise RuntimeError("database restore refused because the destination already exists")
        if not cls.verify_backup(backup):
            raise RuntimeError("database restore refused because the backup failed integrity verification")
        parent = os.path.dirname(target) or "."
        os.makedirs(parent, exist_ok=True)
        temp = target + ".restore-" + uuid.uuid4().hex + ".tmp"
        source = destination = None
        try:
            source = sqlite3.connect("file:%s?mode=ro" % backup.replace("\\", "/"), uri=True, timeout=10)
            destination = sqlite3.connect(temp, timeout=30)
            source.backup(destination, pages=256, sleep=0.05)
            rows = destination.execute("PRAGMA integrity_check").fetchall()
            if not rows or any(str(row[0]).lower() != "ok" for row in rows):
                raise RuntimeError("restored database failed integrity verification")
            destination.commit(); destination.close(); destination = None
            source.close(); source = None
            with open(temp, "rb") as stream: os.fsync(stream.fileno())
            secure_local_path(temp, is_dir=False)
            # Recheck immediately before atomic publication to avoid clobbering a
            # database created by another process during restoration.
            if os.path.exists(target) or os.path.islink(target):
                raise RuntimeError("database restore destination appeared during recovery")
            os.replace(temp, target)
            secure_local_path(target, is_dir=False)
            return target
        except Exception:
            if source is not None:
                try: source.close()
                except Exception: pass
            if destination is not None:
                try: destination.close()
                except Exception: pass
            try:
                if os.path.exists(temp): os.remove(temp)
            except OSError: pass
            raise

    def close(self):
        """Close the SQLite handle deterministically before its backing directory is removed."""
        with self.lock:
            connection = getattr(self, "c", None)
            if connection is None:
                return
            self.c = None
            connection.close()

    def _x(self, sql, p=()):
        with self.lock:
            cur = self.c.execute(sql, p)
            self.c.commit()
            return cur
    def put_pos(self, key, d):
        self._x("INSERT OR REPLACE INTO pos(key,data) VALUES(?,?)", (key, json.dumps(d)))
    def del_pos(self, key):
        self._x("DELETE FROM pos WHERE key=?", (key,))
    def all_pos(self):
        with self.lock:
            return {k: json.loads(v) for k, v in self.c.execute("SELECT key,data FROM pos")}
    def event(self, account_id, kind, data):
        eid = uuid.uuid4().hex
        ev = {"event_id": eid, "account_id": account_id, "kind": kind, "ts": time.time(), "data": data}
        self._x("INSERT INTO outbox(event_id,data,sent,ts) VALUES(?,?,0,?)", (eid, json.dumps(ev), ev["ts"]))
        return ev
    def pending_events(self, n=100):
        with self.lock:
            return [json.loads(r[0]) for r in self.c.execute("SELECT data FROM outbox WHERE sent=0 ORDER BY ts LIMIT ?", (n,))]
    def mark_sent(self, ids):
        for i in ids:
            self._x("UPDATE outbox SET sent=1 WHERE event_id=?", (i,))
    def prune(self):
        self._x("DELETE FROM outbox WHERE sent=1 AND ts<?", (time.time() - 7 * 86400,))
    def kv_get(self, k, d=None):
        with self.lock:
            r = self.c.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
            return json.loads(r[0]) if r else d
    def kv_set(self, k, v):
        self._x("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", (k, json.dumps(v)))
    def enqueue_account_control_command(self, command):
        """Durably accept an immutable command before its file-queue copy is removed."""
        cid=str(command["command_id"]); aid=str(command["account_id"])
        ctype=str(command["type"]); expiry=float(command["expires_at"]); ts=time.time()
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row=self.c.execute("SELECT account_id,command_type,expires_at,state FROM account_control_commands WHERE command_id=?",(cid,)).fetchone()
                if row:
                    if row[0] != aid or row[1] != ctype or float(row[2]) != expiry:
                        raise ValueError("command ID conflicts with its durable account-control record")
                    self.c.commit()
                    return str(row[3])
                self.c.execute("INSERT INTO account_control_commands(command_id,account_id,command_type,expires_at,state,created_at,updated_at) VALUES(?,?,?,?, 'queued',?,?)",(cid,aid,ctype,expiry,ts,ts))
                self.c.commit()
                return "queued"
            except Exception:
                self.c.rollback()
                raise
    def pending_account_control_commands(self, account_id):
        with self.lock:
            rows=self.c.execute("SELECT command_id,account_id,command_type,expires_at FROM account_control_commands WHERE account_id=? AND state='queued' ORDER BY created_at,command_id",(str(account_id),)).fetchall()
        return [{"command_id":r[0],"account_id":r[1],"type":r[2],"expires_at":float(r[3])} for r in rows]
    def finish_account_control_command(self, command_id, result):
        """Atomically persist the terminal result and close its durable queue record."""
        cid=str(command_id); ts=time.time(); key="command_result:"+cid
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                self.c.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)",(key,json.dumps(result)))
                self.c.execute("UPDATE account_control_commands SET state='result_pending',updated_at=? WHERE command_id=?",(ts,cid))
                self.c.commit()
            except Exception:
                self.c.rollback()
                raise
    def mark_account_control_command(self, command_id, state):
        if state not in ("expired","completed"):
            raise ValueError("invalid terminal account-control command state")
        self._x("UPDATE account_control_commands SET state=?,updated_at=? WHERE command_id=?",(state,time.time(),str(command_id)))
    def add_intent(self, d):
        iid = uuid.uuid4().hex
        self._x("INSERT INTO intents(id,data,ts,status) VALUES(?,?,?,'pending')", (iid, json.dumps(d), time.time()))
        return iid
    def set_intent(self, iid, status):
        self._x("UPDATE intents SET status=? WHERE id=?", (status, iid))
    def prepare_central_action(self, action_id, idempotency_key, fingerprint, account_id, lease_id, result, origin_worker_id=""):
        """Durably journal immutable action identity before acknowledging it.

        Origin worker is captured at receipt, not guessed during later recovery.
        The journal stores no broker credentials and this method never executes MT5.
        """
        raw = json.dumps(result, separators=(",",":"), sort_keys=True, allow_nan=False)
        aid, idem, acc, lease = str(action_id), str(idempotency_key), str(account_id), str(lease_id)
        worker = str(origin_worker_id or "")
        if not aid or not idem or not acc or not lease or len(worker) > 128:
            raise ValueError("central action journal identity is incomplete")
        if not re.fullmatch(r"[0-9a-f]{64}", str(fingerprint)):
            raise ValueError("central action journal fingerprint is invalid")
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row = self.c.execute("SELECT action_id,idempotency_key,fingerprint,account_id,lease_id,state,result_json,origin_worker_id FROM central_action_journal WHERE action_id=?", (aid,)).fetchone()
                if row:
                    if (row[1] != idem or row[2] != fingerprint or row[3] != acc or row[4] != lease
                            or (row[7] and worker and row[7] != worker)):
                        raise ValueError("central action ID was reused with different immutable identity")
                    self.c.commit()
                    return row[5], json.loads(row[6])
                idem_row = self.c.execute("SELECT action_id FROM central_action_journal WHERE account_id=? AND idempotency_key=?", (acc, idem)).fetchone()
                if idem_row:
                    raise ValueError("central action idempotency key is already bound to another journal action")
                self.c.execute("INSERT INTO central_action_journal(action_id,idempotency_key,fingerprint,account_id,lease_id,state,result_json,created_at,updated_at,origin_worker_id) VALUES(?,?,?,?,?,'prepared',?,?,?,?)",
                               (aid,idem,str(fingerprint),acc,lease,raw,time.time(),time.time(),worker))
                self.c.commit()
                return "prepared", result
            except Exception:
                self.c.rollback()
                raise
    def save_central_action_handoff(self, action, authorization, fingerprint,
                                    account_id, lease_id, worker_id):
        """Persist the exact validated action and BOT authorization before acknowledgement.

        This is a storage-only handoff primitive. It never contacts MT5 and does not
        authorize execution. A later proportion will consume queued rows through the
        existing one-shot execution journal.
        """
        if not isinstance(action, dict) or not isinstance(authorization, dict):
            raise ValueError("handoff requires action and authorization objects")
        aid = str(action.get("id") or "")
        acc, lease, worker = str(account_id or ""), str(lease_id or ""), str(worker_id or "")
        if (not aid or str(action.get("account_id") or "") != acc
                or str(action.get("lease_id") or "") != lease
                or str(action.get("worker_id") or "") != worker):
            raise ValueError("handoff action identity does not match assigned account, lease and worker")
        if not re.fullmatch(r"[0-9a-f]{64}", str(fingerprint or "")):
            raise ValueError("handoff fingerprint is invalid")
        # Canonical finite JSON; reject non-serializable values and NaN/Infinity.
        envelope = {"action": action, "authorization": authorization}
        raw = json.dumps(envelope, separators=(",", ":"), sort_keys=True,
                          ensure_ascii=False, allow_nan=False)
        if len(raw.encode("utf-8")) > 32768:
            raise ValueError("handoff envelope exceeds 32 KiB")
        now = time.time()
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row = self.c.execute(
                    "SELECT fingerprint,account_id,lease_id,worker_id,envelope_json,state "
                    "FROM central_action_handoff WHERE action_id=?", (aid,)).fetchone()
                if row:
                    if row[:5] != (str(fingerprint), acc, lease, worker, raw):
                        raise ValueError("handoff action ID was reused with different immutable content")
                    self.c.commit()
                    return row[5], False
                self.c.execute(
                    "INSERT INTO central_action_handoff(action_id,fingerprint,account_id,lease_id,worker_id,envelope_json,state,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,'queued',?,?)",
                    (aid, str(fingerprint), acc, lease, worker, raw, now, now))
                self.c.commit()
                return "queued", True
            except Exception:
                self.c.rollback()
                raise

    def pending_central_action_handoffs(self, account_id, lease_id, worker_id, limit=50):
        """Read queued or journal-linked handoffs for the exact current assignment."""
        limit = max(1, min(100, int(limit)))
        with self.lock:
            rows = self.c.execute(
                "SELECT action_id,fingerprint,envelope_json,created_at,state FROM central_action_handoff "
                "WHERE account_id=? AND lease_id=? AND worker_id=? AND state IN ('queued','journaled') "
                "ORDER BY created_at,action_id LIMIT ?",
                (str(account_id), str(lease_id), str(worker_id), limit)).fetchall()
        result = []
        for aid, fingerprint, raw, created_at, state in rows:
            envelope = json.loads(raw)
            if not isinstance(envelope, dict) or not isinstance(envelope.get("action"), dict) or not isinstance(envelope.get("authorization"), dict):
                raise ValueError("durable handoff envelope is malformed; execution must remain blocked")
            result.append({"action_id": aid, "fingerprint": fingerprint,
                           "action": envelope["action"], "authorization": envelope["authorization"],
                           "created_at": created_at, "handoff_state": state})
        return result

    def get_journaled_central_action_handoff(self, action_id, account_id, lease_id, worker_id):
        """Read one journal-linked handoff for the exact assignment; never claims it."""
        aid, acc, lease, worker = (str(action_id or ""), str(account_id or ""),
                                  str(lease_id or ""), str(worker_id or ""))
        if not aid or not acc or not lease or not worker:
            raise ValueError("journaled handoff lookup identity is incomplete")
        with self.lock:
            row = self.c.execute(
                "SELECT fingerprint,envelope_json,created_at,state FROM central_action_handoff "
                "WHERE action_id=? AND account_id=? AND lease_id=? AND worker_id=?",
                (aid, acc, lease, worker)).fetchone()
        if not row:
            return None
        fingerprint, raw, created_at, state = row
        if state != "journaled":
            raise ValueError("handoff is not in the journaled state")
        envelope = json.loads(raw)
        if (not isinstance(envelope, dict) or not isinstance(envelope.get("action"), dict)
                or not isinstance(envelope.get("authorization"), dict)):
            raise ValueError("journaled handoff envelope is malformed")
        action = envelope["action"]
        authorization = envelope["authorization"]
        if str(action.get("id") or "") != aid:
            raise ValueError("journaled handoff action ID does not match its storage key")
        if (str(action.get("account_id") or "") != acc
                or str(action.get("lease_id") or "") != lease
                or str(action.get("worker_id") or "") != worker):
            raise ValueError("journaled handoff action assignment does not match its storage key")
        return {"action_id": aid, "fingerprint": fingerprint, "action": action,
                "authorization": authorization, "created_at": created_at,
                "handoff_state": state}

    def mark_central_action_handoff_journaled(self, action_id, fingerprint,
                                               account_id, lease_id, worker_id):
        """Atomically link a durable handoff to its prepared one-shot action journal.

        This is only a local state transition. It never claims execution or contacts MT5.
        The transition is idempotent for an already journaled matching handoff.
        """
        aid = str(action_id or "")
        fp = str(fingerprint or "")
        acc, lease, worker = str(account_id or ""), str(lease_id or ""), str(worker_id or "")
        if not aid or not re.fullmatch(r"[0-9a-f]{64}", fp) or not acc or not lease or not worker:
            raise ValueError("handoff-to-journal identity is incomplete")
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                handoff = self.c.execute(
                    "SELECT fingerprint,account_id,lease_id,worker_id,state FROM central_action_handoff WHERE action_id=?",
                    (aid,)).fetchone()
                journal = self.c.execute(
                    "SELECT fingerprint,account_id,lease_id,state,origin_worker_id,staged_ack_json FROM central_action_journal WHERE action_id=?",
                    (aid,)).fetchone()
                if not handoff or handoff[:4] != (fp, acc, lease, worker):
                    raise ValueError("durable handoff does not match the current immutable assignment")
                if not journal or journal[0] != fp or journal[1] != acc or journal[2] != lease:
                    raise ValueError("prepared execution journal does not match the durable handoff")
                if journal[3] not in ("prepared", "reported", "recovery_required"):
                    raise ValueError("execution journal is not in a linkable state")
                if journal[4] and journal[4] != worker:
                    raise ValueError("execution journal belongs to a different originating worker")
                if handoff[4] == "journaled":
                    self.c.commit()
                    return False
                if handoff[4] != "queued":
                    raise ValueError("durable handoff is not eligible for journal linking")
                cur = self.c.execute(
                    "UPDATE central_action_handoff SET state='journaled',updated_at=? WHERE action_id=? AND state='queued'",
                    (time.time(), aid))
                if cur.rowcount != 1:
                    raise ValueError("handoff journal-link transition lost its atomic update")
                self.c.commit()
                return True
            except Exception:
                self.c.rollback()
                raise

    def claim_central_action_handoff_execution(self, action_id, fingerprint,
                                               account_id, lease_id, worker_id):
        """Atomically consume a journal-linked handoff before any broker call.

        This stricter execution gate requires both the durable handoff and its
        prepared execution journal to agree on immutable identity. The handoff
        moves to claimed and the journal to recovery_required in one SQLite
        transaction. A second call is permanently denied, including after restart.
        """
        aid, fp = str(action_id or ""), str(fingerprint or "")
        acc, lease, worker = str(account_id or ""), str(lease_id or ""), str(worker_id or "")
        if (not aid or not re.fullmatch(r"[0-9a-f]{64}", fp)
                or not acc or not lease or not worker):
            raise ValueError("handoff execution claim identity is incomplete")
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                handoff = self.c.execute(
                    "SELECT fingerprint,account_id,lease_id,worker_id,state FROM central_action_handoff WHERE action_id=?",
                    (aid,)).fetchone()
                journal = self.c.execute(
                    "SELECT fingerprint,account_id,lease_id,state,origin_worker_id,staged_ack_json FROM central_action_journal WHERE action_id=?",
                    (aid,)).fetchone()
                if not handoff or handoff[:4] != (fp, acc, lease, worker):
                    raise ValueError("execution claim requires the exact durable handoff assignment")
                if not journal or journal[0] != fp or journal[1] != acc or journal[2] != lease:
                    raise ValueError("execution claim does not match the prepared action journal")
                if journal[4] and journal[4] != worker:
                    raise ValueError("execution journal belongs to a different originating worker")
                if not journal[5]:
                    raise ValueError("execution claim requires a persisted BOT staged acknowledgement")
                if handoff[4] == "claimed" or journal[3] == "recovery_required":
                    self.c.commit()
                    return False
                if handoff[4] != "journaled" or journal[3] != "prepared":
                    raise ValueError("only a journaled handoff with a prepared journal can be claimed")
                now = time.time()
                hcur = self.c.execute(
                    "UPDATE central_action_handoff SET state='claimed',updated_at=? WHERE action_id=? AND state='journaled'",
                    (now, aid))
                jcur = self.c.execute(
                    "UPDATE central_action_journal SET state='recovery_required',updated_at=? WHERE action_id=? AND state='prepared'",
                    (now, aid))
                if hcur.rowcount != 1 or jcur.rowcount != 1:
                    raise ValueError("atomic one-shot execution claim lost its state transition")
                self.c.commit()
                return True
            except Exception:
                self.c.rollback()
                raise

    def mark_central_action_execution_started(self, action_id, fingerprint, account_id, lease_id):
        """Atomically move a prepared action to recovery_required before any broker call.

        This is a one-way safety latch: once claimed, a restart must reconcile and
        must never send the same broker request again automatically.
        """
        aid = str(action_id or "")
        if not aid or not re.fullmatch(r"[0-9a-f]{64}", str(fingerprint)):
            raise ValueError("execution claim identity is invalid")
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row = self.c.execute("SELECT fingerprint,account_id,lease_id,state FROM central_action_journal WHERE action_id=?", (aid,)).fetchone()
                if not row or row[0] != fingerprint or row[1] != str(account_id) or row[2] != str(lease_id):
                    raise ValueError("execution claim does not match the prepared journal identity")
                if row[3] == "recovery_required":
                    self.c.commit()
                    return False
                if row[3] != "prepared":
                    raise ValueError("journal action is not in the prepared state")
                cur = self.c.execute("UPDATE central_action_journal SET state='recovery_required',updated_at=? WHERE action_id=? AND state='prepared'", (time.time(), aid))
                self.c.commit()
                if cur.rowcount != 1:
                    raise ValueError("execution claim lost its atomic state transition")
                return True
            except Exception:
                self.c.rollback()
                raise
    def record_central_action_execution_result(self, action_id, fingerprint, account_id, lease_id, result):
        """Durably save a broker-call outcome without treating it as confirmation.

        The journal must already be recovery_required, proving the one-way execution
        claim was committed before the broker request. Repeated identical writes are
        idempotent; conflicting outcomes are rejected for manual reconciliation.
        """
        aid = str(action_id or "")
        if not aid or not re.fullmatch(r"[0-9a-f]{64}", str(fingerprint)) or not isinstance(result, dict):
            raise ValueError("execution result identity or payload is invalid")
        raw = json.dumps(result, separators=(",", ":"), sort_keys=True, allow_nan=False)
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row = self.c.execute("SELECT fingerprint,account_id,lease_id,state,execution_result_json FROM central_action_journal WHERE action_id=?", (aid,)).fetchone()
                if not row or row[0] != fingerprint or row[1] != str(account_id) or row[2] != str(lease_id):
                    raise ValueError("execution result does not match the durable action identity")
                if row[3] != "recovery_required":
                    raise ValueError("execution result requires a previously claimed action")
                if row[4]:
                    if row[4] != raw:
                        raise ValueError("conflicting execution result already exists; reconciliation is required")
                    self.c.commit()
                    return False
                cur = self.c.execute("UPDATE central_action_journal SET execution_result_json=?,updated_at=? WHERE action_id=? AND state='recovery_required' AND execution_result_json=''", (raw,time.time(),aid))
                self.c.commit()
                if cur.rowcount != 1:
                    raise ValueError("execution result lost its atomic journal update")
                return True
            except Exception:
                self.c.rollback()
                raise

    def get_central_action_execution_result(self, action_id):
        """Read the saved local outcome; it is evidence for reconciliation, not confirmation."""
        with self.lock:
            row = self.c.execute("SELECT state,execution_result_json FROM central_action_journal WHERE action_id=?", (str(action_id or ""),)).fetchone()
        if not row:
            return None
        return {"journal_state": str(row[0]), "execution_result": json.loads(row[1]) if row[1] else None}

    def record_central_action_submission_ack(self, action_id, server_ack):
        """Persist BOT receipt of an execution report without resolving recovery.

        A connector-side broker request remains recovery_required until a later
        independent broker snapshot/deal reconciliation. This method records
        only the BOT's receipt of submitted/ambiguous/rejected evidence; it must
        never mark the action reported or confirmed.
        """
        # TASK 68: validate the complete typed acknowledgement before touching
        # SQLite. Do not coerce IDs/statuses, and bind the server echo to the
        # exact durable local outcome. A receipt is never broker confirmation.
        if not isinstance(action_id, str) or not action_id.strip() or len(action_id) > 200:
            raise ValueError("journal action identity is invalid")
        aid = action_id
        if not isinstance(server_ack, dict):
            raise ValueError("BOT execution acknowledgement must be an object")
        if not isinstance(server_ack.get("action_id"), str) or server_ack.get("action_id") != aid:
            raise ValueError("BOT execution acknowledgement does not identify the journal action")
        if not isinstance(server_ack.get("status"), str):
            raise ValueError("BOT execution acknowledgement status must be a string")
        ack_status = server_ack["status"]
        if ack_status not in ("submitted", "ambiguous", "rejected"):
            raise ValueError("BOT execution acknowledgement status is not an allowed non-confirming status")
        if not isinstance(server_ack.get("idempotent"), bool):
            raise ValueError("BOT execution acknowledgement is missing typed idempotency metadata")
        raw = json.dumps(server_ack, separators=(",", ":"), sort_keys=True, allow_nan=False)
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row = self.c.execute(
                    "SELECT state,execution_result_json,server_ack_json FROM central_action_journal WHERE action_id=?",
                    (aid,)).fetchone()
                if not row:
                    raise ValueError("journal action is missing")
                if row[0] != "recovery_required" or not row[1]:
                    raise ValueError("execution acknowledgement requires a saved result on a recovery_required action")
                saved_result = json.loads(row[1])
                expected_status, _ = CentralBridgeActionExecutor.bridge_report_status(saved_result)
                if ack_status != expected_status:
                    raise ValueError("BOT acknowledgement status does not match the exact saved execution outcome")
                if row[2]:
                    if row[2] != raw:
                        raise ValueError("conflicting BOT execution acknowledgement; reconciliation is required")
                    self.c.commit()
                    return False
                cur = self.c.execute(
                    "UPDATE central_action_journal SET server_ack_json=?,updated_at=? "
                    "WHERE action_id=? AND state='recovery_required' AND execution_result_json<>'' AND server_ack_json=''",
                    (raw, time.time(), aid))
                self.c.commit()
                if cur.rowcount != 1:
                    raise ValueError("execution acknowledgement lost its atomic journal update")
                return True
            except Exception:
                self.c.rollback()
                raise

    def record_central_action_reconciliation(self, action_id, fingerprint, account_id, lease_id, evidence):
        """Persist independently validated broker evidence; never re-submit an order."""
        aid, fp = str(action_id or ""), str(fingerprint or "")
        if not aid or not re.fullmatch(r"[0-9a-f]{64}", fp) or not isinstance(evidence, dict):
            raise ValueError("broker reconciliation identity or evidence is invalid")
        state = str(evidence.get("state") or "")
        if state not in ("CONFIRMED_FULL", "CONFIRMED_PARTIAL", "NO_MATCH_UNKNOWN", "EVIDENCE_INVALID"):
            raise ValueError("broker reconciliation state is not allowed")
        raw = json.dumps(evidence, separators=(",", ":"), sort_keys=True, allow_nan=False)
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row = self.c.execute(
                    "SELECT fingerprint,account_id,lease_id,evidence_hash,state,evidence_json "
                    "FROM central_action_reconciliation WHERE action_id=?", (aid,)).fetchone()
                if row:
                    if row[:3] != (fp, str(account_id), str(lease_id)):
                        raise ValueError("reconciliation action identity conflicts with durable record")
                    if row[3] == digest:
                        self.c.commit(); return False
                    # A new complete broker observation may supersede an earlier UNKNOWN only.
                    if row[4] != "NO_MATCH_UNKNOWN" or state == "NO_MATCH_UNKNOWN":
                        raise ValueError("conflicting reconciliation evidence requires manual review")
                journal = self.c.execute(
                    "SELECT fingerprint,account_id,lease_id,state,execution_result_json "
                    "FROM central_action_journal WHERE action_id=?", (aid,)).fetchone()
                if not journal or journal[0] != fp or journal[1] != str(account_id) or journal[2] != str(lease_id):
                    raise ValueError("reconciliation does not match the durable execution journal")
                if journal[3] != "recovery_required" or not journal[4]:
                    raise ValueError("reconciliation requires a saved one-shot execution result")
                now=time.time()
                self.c.execute(
                    "INSERT INTO central_action_reconciliation(action_id,fingerprint,account_id,lease_id,evidence_hash,state,evidence_json,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(action_id) DO UPDATE SET "
                    "evidence_hash=excluded.evidence_hash,state=excluded.state,evidence_json=excluded.evidence_json,updated_at=excluded.updated_at",
                    (aid,fp,str(account_id),str(lease_id),digest,state,raw,now,now))
                # Durable report intent is committed atomically with the evidence.
                # This proportion only queues it locally; no network request is made.
                report = {"action_id":aid,"fingerprint":fp,"account_id":str(account_id),
                          "lease_id":str(lease_id),"evidence_hash":digest,
                          "state":state,"evidence":evidence}
                report_raw = json.dumps(report,separators=(",",":"),sort_keys=True,allow_nan=False)
                self.c.execute(
                    "INSERT INTO central_reconciliation_outbox(action_id,evidence_hash,fingerprint,account_id,lease_id,state,payload_json,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(action_id,evidence_hash) DO NOTHING",
                    (aid,digest,fp,str(account_id),str(lease_id),state,report_raw,now,now))
                self.c.commit(); return True
            except Exception:
                self.c.rollback(); raise

    def get_central_action_reconciliation(self, action_id):
        with self.lock:
            row=self.c.execute(
                "SELECT fingerprint,account_id,lease_id,evidence_hash,state,evidence_json,updated_at "
                "FROM central_action_reconciliation WHERE action_id=?", (str(action_id or ""),)).fetchone()
        if not row: return None
        return {"fingerprint":row[0],"account_id":row[1],"lease_id":row[2],
                "evidence_hash":row[3],"state":row[4],"evidence":json.loads(row[5]),"updated_at":row[6]}

    def hold_superseded_central_reconciliation_reports(self, account_id, current_lease_id):
        """Permanently quarantine unacknowledged reports from superseded leases.

        A report is bound to the lease under which its broker evidence was gathered.
        It must never be relabelled or transmitted under a replacement lease. The
        evidence remains durable for operator/central recovery; no broker action is
        retried and no acknowledgement is fabricated.
        """
        account = str(account_id or "").strip()
        lease = str(current_lease_id or "").strip()
        if not account or not lease:
            raise ValueError("account and current lease are required to fence stale reconciliation reports")
        now = time.time()
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                cur = self.c.execute(
                    "UPDATE central_reconciliation_outbox SET delivery_hold_reason='superseded_lease',delivery_hold_at=?,updated_at=? "
                    "WHERE account_id=? AND lease_id<>? AND acknowledged_at IS NULL AND delivery_hold_reason=''",
                    (now, now, account, lease))
                held = cur.rowcount
                self.c.commit()
                return held
            except Exception:
                self.c.rollback()
                raise

    def get_held_central_reconciliation_reports(self, account_id=None, limit=100):
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 500:
            raise ValueError("held reconciliation report limit must be between 1 and 500")
        with self.lock:
            if account_id is None:
                rows = self.c.execute(
                    "SELECT action_id,evidence_hash,account_id,lease_id,delivery_hold_reason,created_at "
                    "FROM central_reconciliation_outbox WHERE acknowledged_at IS NULL AND delivery_hold_reason<>'' "
                    "ORDER BY delivery_hold_at,action_id LIMIT ?", (limit,)).fetchall()
            else:
                rows = self.c.execute(
                    "SELECT action_id,evidence_hash,account_id,lease_id,delivery_hold_reason,created_at "
                    "FROM central_reconciliation_outbox WHERE account_id=? AND acknowledged_at IS NULL AND delivery_hold_reason<>'' "
                    "ORDER BY delivery_hold_at,action_id LIMIT ?", (str(account_id),limit)).fetchall()
        return [{"action_id":r[0],"evidence_hash":r[1],"account_id":r[2],"lease_id":r[3],
                 "hold_reason":r[4],"created_at":r[5]} for r in rows]

    def export_held_central_reconciliation_bundle(self, account_id=None, limit=500):
        """Create a read-only, integrity-checked export of quarantined old-lease evidence.

        This is an operator review artifact only: it does not re-sign, upload,
        acknowledge, release, or execute any held report.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("held reconciliation export limit must be between 1 and 500")
        with self.lock:
            if account_id is None:
                rows = self.c.execute(
                    "SELECT action_id,evidence_hash,fingerprint,account_id,lease_id,state,payload_json,"
                    "created_at,updated_at,attempts,message_id,message_sequence,delivery_hold_reason,delivery_hold_at "
                    "FROM central_reconciliation_outbox WHERE acknowledged_at IS NULL AND delivery_hold_reason<>'' "
                    "ORDER BY delivery_hold_at,action_id LIMIT ?", (limit,)).fetchall()
            else:
                account = str(account_id).strip()
                if not account:
                    raise ValueError("account filter cannot be empty")
                rows = self.c.execute(
                    "SELECT action_id,evidence_hash,fingerprint,account_id,lease_id,state,payload_json,"
                    "created_at,updated_at,attempts,message_id,message_sequence,delivery_hold_reason,delivery_hold_at "
                    "FROM central_reconciliation_outbox WHERE account_id=? AND acknowledged_at IS NULL "
                    "AND delivery_hold_reason<>'' ORDER BY delivery_hold_at,action_id LIMIT ?", (account,limit)).fetchall()
        items = []
        sensitive_names = {"password","passwd","pwd","token","secret","credential","api_key","access_token","refresh_token","authorization","client_secret","enrollment_key"}
        def inspect(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    normalized = re.sub(r"[-_]", "", str(key)).lower()
                    if normalized in {re.sub(r"[-_]", "", x).lower() for x in sensitive_names}:
                        raise ValueError("held reconciliation evidence contains a credential-like field")
                    inspect(child)
            elif isinstance(value, list):
                for child in value: inspect(child)
        for row in rows:
            (aid,digest,fingerprint,account,lease,state,payload_raw,created,updated,attempts,
             message_id,sequence,hold_reason,hold_at) = row
            payload = json.loads(payload_raw)
            if (not isinstance(payload,dict) or payload.get("action_id") != aid
                    or payload.get("account_id") != account or payload.get("lease_id") != lease
                    or payload.get("evidence_hash") != digest or payload.get("state") != state
                    or not re.fullmatch(r"[0-9a-f]{64}", str(fingerprint or ""))
                    or not re.fullmatch(r"[0-9a-f]{64}", str(digest or ""))):
                raise ValueError("held reconciliation row identity or digest metadata is inconsistent")
            evidence = payload.get("evidence")
            if not isinstance(evidence,dict):
                raise ValueError("held reconciliation evidence is malformed")
            evidence_raw = json.dumps(evidence,separators=(",",":"),sort_keys=True,allow_nan=False).encode("utf-8")
            if not __import__("hmac").compare_digest(hashlib.sha256(evidence_raw).hexdigest(), digest):
                raise ValueError("held reconciliation evidence hash verification failed")
            inspect(payload)
            if message_id and (not isinstance(message_id,str) or not message_id.strip()):
                raise ValueError("held reconciliation message identity is malformed")
            if bool(message_id) != (int(sequence or 0) > 0):
                raise ValueError("held reconciliation delivery identity is incomplete")
            items.append({"action_id":aid,"evidence_hash":digest,"fingerprint":fingerprint,
                "account_id":account,"origin_lease_id":lease,"state":state,"payload":payload,
                "created_at":created,"updated_at":updated,"attempts":attempts,
                "original_message_id":message_id or None,"original_sequence":int(sequence or 0) or None,
                "hold_reason":hold_reason,"held_at":hold_at})
        body = {"schema":"gold_scalper_held_reconciliation_export_v1",
                "exported_at":time.time(),"record_count":len(items),
                "purpose":"read_only_operator_review_only_no_replay_or_execution",
                "records":items}
        canonical = json.dumps(body,separators=(",",":"),sort_keys=True,allow_nan=False).encode("utf-8")
        return {"bundle":body,"bundle_sha256":hashlib.sha256(canonical).hexdigest()}

    def get_pending_central_reconciliation_reports(self, limit=50, account_id=None, lease_id=None):
        """Return durable reports for this exact assigned account/lease only."""
        if isinstance(limit,bool) or not isinstance(limit,int) or limit < 1 or limit > 500:
            raise ValueError("reconciliation outbox limit must be between 1 and 500")
        with self.lock:
            if account_id is None and lease_id is None:
                rows=self.c.execute(
                    "SELECT action_id,evidence_hash,payload_json,attempts FROM central_reconciliation_outbox "
                    "WHERE acknowledged_at IS NULL AND delivery_hold_reason='' ORDER BY created_at,action_id LIMIT ?",(limit,)).fetchall()
            elif isinstance(account_id,str) and account_id.strip() and isinstance(lease_id,str) and lease_id.strip():
                rows=self.c.execute(
                    "SELECT action_id,evidence_hash,payload_json,attempts FROM central_reconciliation_outbox "
                    "WHERE acknowledged_at IS NULL AND delivery_hold_reason='' AND account_id=? AND lease_id=? ORDER BY created_at,action_id LIMIT ?",
                    (account_id,lease_id,limit)).fetchall()
            else:
                raise ValueError("reconciliation report query requires both account and lease identity")
            return [{"action_id":r[0],"evidence_hash":r[1],"payload":json.loads(r[2]),"attempts":r[3]} for r in rows]

    def get_or_create_central_reconciliation_delivery_identity(self, action_id, evidence_hash, account_id):
        """Persist one message_id/sequence pair for every reconciliation report.

        Repeated delivery after a timeout or restart must replay the exact same
        bridge identity so the BOT can return its idempotent acknowledgement.
        The sequence is allocated from the same per-account counter used by all
        other bridge message kinds.
        """
        aid, digest, account = str(action_id or ""), str(evidence_hash or ""), str(account_id or "")
        if not aid or not re.fullmatch(r"[0-9a-f]{64}", digest) or not account:
            raise ValueError("reconciliation delivery identity is incomplete")
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row = self.c.execute(
                    "SELECT account_id,message_id,message_sequence FROM central_reconciliation_outbox WHERE action_id=? AND evidence_hash=?",
                    (aid,digest)).fetchone()
                if not row or row[0] != account:
                    raise ValueError("reconciliation outbox identity does not match its account")
                message_id, sequence = str(row[1] or ""), int(row[2] or 0)
                if message_id and sequence > 0:
                    self.c.commit()
                    return {"message_id":message_id,"sequence":sequence}
                if message_id or sequence:
                    raise ValueError("reconciliation delivery identity is partially persisted")
                key = "central_bridge_seq:%s" % account
                kv_row = self.c.execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
                current = int(json.loads(kv_row[0])) if kv_row else 0
                if current < 0 or current >= 9223372036854775807:
                    raise ValueError("central bridge sequence is exhausted or invalid")
                sequence = current + 1
                message_id = str(uuid.uuid4())
                self.c.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                               (key,json.dumps(sequence,separators=(",",":"))))
                cur = self.c.execute(
                    "UPDATE central_reconciliation_outbox SET message_id=?,message_sequence=?,updated_at=? "
                    "WHERE action_id=? AND evidence_hash=? AND message_id='' AND message_sequence=0",
                    (message_id,sequence,time.time(),aid,digest))
                if cur.rowcount != 1:
                    raise ValueError("reconciliation delivery identity lost its atomic update")
                self.c.commit()
                return {"message_id":message_id,"sequence":sequence}
            except Exception:
                self.c.rollback()
                raise

    def mark_central_reconciliation_report_attempt(self, action_id, evidence_hash):
        """Count a report attempt; does not acknowledge or change broker execution state."""
        with self.lock:
            cur=self.c.execute(
                "UPDATE central_reconciliation_outbox SET attempts=attempts+1,updated_at=? "
                "WHERE action_id=? AND evidence_hash=? AND acknowledged_at IS NULL",
                (time.time(),str(action_id),str(evidence_hash)))
            self.c.commit()
            return cur.rowcount == 1

    def acknowledge_central_reconciliation_report(self, action_id, evidence_hash, server_ack):
        """Persist an exact server receipt; it is not permission to place/retry an order."""
        if not isinstance(server_ack,dict) or str(server_ack.get("action_id") or "") != str(action_id):
            raise ValueError("reconciliation acknowledgement action identity mismatch")
        if str(server_ack.get("evidence_hash") or "") != str(evidence_hash):
            raise ValueError("reconciliation acknowledgement evidence hash mismatch")
        if server_ack.get("accepted") is not True:
            raise ValueError("BOT did not explicitly acknowledge reconciliation evidence")
        if server_ack.get("server_verified") is not False or server_ack.get("trade_confirmation") is not False:
            raise ValueError("BOT reconciliation acknowledgement must remain explicitly non-confirming")
        if not isinstance(server_ack.get("idempotent"), bool):
            raise ValueError("BOT reconciliation acknowledgement idempotency flag is invalid")
        if not isinstance(server_ack.get("message_id"), str) or not server_ack.get("message_id"):
            raise ValueError("BOT reconciliation acknowledgement message identity is missing")
        if isinstance(server_ack.get("sequence"), bool) or not isinstance(server_ack.get("sequence"), int) or server_ack["sequence"] <= 0:
            raise ValueError("BOT reconciliation acknowledgement sequence is invalid")
        raw=json.dumps(server_ack,separators=(",",":"),sort_keys=True,allow_nan=False)
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row=self.c.execute(
                    "SELECT ack_json,message_id,message_sequence FROM central_reconciliation_outbox WHERE action_id=? AND evidence_hash=?",
                    (str(action_id),str(evidence_hash))).fetchone()
                if not row: raise ValueError("reconciliation outbox item not found")
                if not row[1] or int(row[2] or 0) <= 0:
                    raise ValueError("reconciliation delivery identity was not durably allocated")
                if server_ack.get("message_id") != row[1] or server_ack.get("sequence") != int(row[2]):
                    raise ValueError("reconciliation acknowledgement delivery identity mismatch")
                if row[0]:
                    if row[0] != raw: raise ValueError("conflicting reconciliation acknowledgement")
                    self.c.commit(); return False
                cur=self.c.execute(
                    "UPDATE central_reconciliation_outbox SET ack_json=?,acknowledged_at=?,updated_at=? "
                    "WHERE action_id=? AND evidence_hash=? AND acknowledged_at IS NULL",
                    (raw,time.time(),time.time(),str(action_id),str(evidence_hash)))
                if cur.rowcount != 1: raise ValueError("reconciliation acknowledgement lost atomic update")
                self.c.commit(); return True
            except Exception:
                self.c.rollback(); raise

    def record_central_action_staged_ack(self, action_id, server_ack):
        """Persist BOT's staged receipt while keeping the execution journal prepared."""
        aid = str(action_id or "")
        if not isinstance(server_ack, dict) or str(server_ack.get("action_id") or "") != aid:
            raise ValueError("BOT staged acknowledgement does not identify the journal action")
        if str(server_ack.get("status") or "").lower() != "staged":
            raise ValueError("BOT staged acknowledgement must have status staged")
        raw = json.dumps(server_ack, separators=(",", ":"), sort_keys=True, allow_nan=False)
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row = self.c.execute(
                    "SELECT state,staged_ack_json FROM central_action_journal WHERE action_id=?", (aid,)).fetchone()
                if not row or row[0] != "prepared":
                    raise ValueError("staged acknowledgement requires a prepared execution journal")
                if row[1]:
                    if row[1] != raw:
                        raise ValueError("conflicting staged acknowledgement already exists")
                    self.c.commit(); return False
                cur = self.c.execute(
                    "UPDATE central_action_journal SET staged_ack_json=?,updated_at=? "
                    "WHERE action_id=? AND state='prepared' AND staged_ack_json=''",
                    (raw, time.time(), aid))
                self.c.commit()
                if cur.rowcount != 1:
                    raise ValueError("staged acknowledgement lost its atomic journal update")
                return True
            except Exception:
                self.c.rollback(); raise

    def block_central_action_handoff(self, action_id, fingerprint, account_id, lease_id, worker_id):
        """Terminally block a journaled handoff after a definitive pre-claim rejection."""
        aid, fp = str(action_id or ""), str(fingerprint or "")
        with self.lock:
            cur = self.c.execute(
                "UPDATE central_action_handoff SET state='blocked',updated_at=? "
                "WHERE action_id=? AND fingerprint=? AND account_id=? AND lease_id=? AND worker_id=? AND state='journaled'",
                (time.time(), aid, fp, str(account_id), str(lease_id), str(worker_id)))
            self.c.commit()
            return cur.rowcount == 1

    def pending_central_action_execution_reports(self, account_id, lease_id, limit=20):
        """Return saved one-shot outcomes whose BOT receipt still needs delivery."""
        limit = max(1, min(100, int(limit)))
        with self.lock:
            rows = self.c.execute(
                "SELECT action_id,execution_result_json FROM central_action_journal "
                "WHERE account_id=? AND lease_id=? AND state='recovery_required' "
                "AND execution_result_json<>'' AND server_ack_json='' ORDER BY updated_at,action_id LIMIT ?",
                (str(account_id), str(lease_id), limit)).fetchall()
        result=[]
        for aid, raw in rows:
            parsed=json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("saved execution result is malformed")
            result.append({"action_id":aid,"execution_result":parsed})
        return result

    def mark_central_action_reported(self, action_id, server_ack):
        """Advance the journal only after a matching, explicit BOT acknowledgement."""
        aid = str(action_id or "")
        if not isinstance(server_ack, dict) or str(server_ack.get("action_id") or "") != aid:
            raise ValueError("BOT acknowledgement does not identify the journal action")
        ack_status = str(server_ack.get("status") or "")
        if ack_status not in ("staged", "rejected", "ambiguous", "failed"):
            raise ValueError("BOT acknowledgement status is missing or not accepted")
        raw = json.dumps(server_ack, separators=(",",":"), sort_keys=True, allow_nan=False)
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                row = self.c.execute("SELECT state,server_ack_json FROM central_action_journal WHERE action_id=?", (aid,)).fetchone()
                if not row:
                    raise ValueError("journal action is missing")
                if row[0] == "reported":
                    if row[1] and row[1] != raw:
                        raise ValueError("conflicting BOT acknowledgement for reported action")
                    self.c.commit()
                    return False
                cur = self.c.execute("UPDATE central_action_journal SET state='reported',server_ack_json=?,updated_at=? WHERE action_id=? AND state='prepared'",
                                     (raw,time.time(),aid))
                changed = cur.rowcount
                self.c.commit()
                if changed != 1:
                    raise ValueError("journal state changed before acknowledgement commit")
                return True
            except Exception:
                self.c.rollback()
                raise
    def central_action_recovery_records(self, account_id, current_lease_id=None, limit=100):
        """Return oldest unresolved journal identities not yet acknowledged for this lease.

        Per-lease acknowledgements prevent a permanent first-page loop when more
        than 100 actions need recovery. Only prepared actions need reconciliation;
        reported actions already have a matching server result acknowledgement.
        """
        limit = max(1, min(100, int(limit)))
        lease = str(current_lease_id or "")
        with self.lock:
            if lease:
                rows = self.c.execute("""SELECT j.action_id,j.account_id,j.lease_id,j.state,j.fingerprint,
                    j.updated_at,j.origin_worker_id FROM central_action_journal j
                    LEFT JOIN central_action_recovery_acks a
                      ON a.action_id=j.action_id AND a.current_lease_id=?
                    WHERE j.account_id=? AND j.state IN ('prepared','recovery_required') AND a.action_id IS NULL
                    ORDER BY j.created_at ASC,j.action_id ASC LIMIT ?""", (lease,str(account_id),limit)).fetchall()
            else:
                # Legacy diagnostic callers without a lease retain the complete
                # journal view; production recovery always supplies its current lease.
                rows = self.c.execute("SELECT action_id,account_id,lease_id,state,fingerprint,updated_at,origin_worker_id FROM central_action_journal WHERE account_id=? ORDER BY updated_at DESC LIMIT ?", (str(account_id),limit)).fetchall()
        return [{"action_id":str(r[0]),"account_id":str(r[1]),"origin_lease_id":str(r[2]),
                 "journal_state":str(r[3]),"fingerprint":str(r[4]),"updated_at":float(r[5]),
                 "origin_worker_id":str(r[6] or "")} for r in rows]
    def mark_central_recovery_acknowledged(self, current_lease_id, records, response):
        """Persist only a complete, exact server acknowledgement for this recovery page."""
        lease = str(current_lease_id or "")
        if not lease or not isinstance(records, list) or not records or not isinstance(response, dict):
            raise ValueError("recovery acknowledgement inputs are incomplete")
        expected_ids = [str(row.get("action_id") or "") for row in records if isinstance(row,dict)]
        if len(expected_ids) != len(records) or any(not x for x in expected_ids) or len(set(expected_ids)) != len(expected_ids):
            raise ValueError("recovery page contains invalid or duplicate action identities")
        expected_accounts = {str(row.get("account_id") or "") for row in records}
        response_sequence = response.get("sequence")
        # TASK 5.14.3.53: revalidate the exact same normalized page at the
        # durable journal commit boundary, not merely at the HTTP response edge.
        _transport_page = validate_recovery_records_for_transport(records)
        _expected_page_fingerprint = recovery_page_fingerprint(_transport_page)
        _ack_page_fingerprint = response.get("records_fingerprint")
        if (not isinstance(_ack_page_fingerprint, str)
                or not re.fullmatch(r"[0-9a-f]{64}", _ack_page_fingerprint)
                or not hmac.compare_digest(_ack_page_fingerprint, _expected_page_fingerprint)):
            raise ValueError("recovery acknowledgement is not bound to the exact journal page")
        submitted_identity = response.get("_submitted_message_identity")
        if not isinstance(submitted_identity, dict):
            raise ValueError("recovery acknowledgement is not bound to a submitted message")
        for identity_field in ("message_id", "worker_id", "account_id", "lease_id", "kind", "sequence"):
            if response.get(identity_field) != submitted_identity.get(identity_field):
                raise ValueError("recovery acknowledgement does not match submitted %s" % identity_field)
        if (len(expected_accounts) != 1 or "" in expected_accounts
                or response.get("message_id") is None or not isinstance(response.get("message_id"), str)
                or not response.get("message_id")
                or not isinstance(response.get("worker_id"), str) or not response.get("worker_id")
                or response.get("account_id") != next(iter(expected_accounts))
                or response.get("lease_id") != lease
                or response.get("kind") != "recovery_snapshot"
                or isinstance(response_sequence, bool) or not isinstance(response_sequence, int)
                or response_sequence <= 0 or response_sequence > 9223372036854775807
                or isinstance(response.get("accepted_count"), bool)
                or response.get("accepted_count") != len(expected_ids)
                or isinstance(response.get("rejected_count"), bool)
                or response.get("rejected_count") != 0
                or response.get("execution_enabled") is not False
                or response.get("automatic_retry") is not False):
            raise ValueError("BOT recovery acknowledgement identity, counts or safety flags are incomplete or mismatched")
        persisted_response = {key: value for key, value in response.items()
                              if key != "_submitted_message_identity"}
        raw = json.dumps(persisted_response, separators=(",",":"), sort_keys=True, allow_nan=False)
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                for index, aid in enumerate(expected_ids):
                    row = self.c.execute("SELECT account_id,state FROM central_action_journal WHERE action_id=?", (aid,)).fetchone()
                    if not row or row[0] != str(records[index].get("account_id") or "") or row[1] not in ("prepared", "recovery_required"): 
                        raise ValueError("recovery journal changed before acknowledgement commit")
                    existing = self.c.execute(
                        "SELECT ack_json FROM central_action_recovery_acks WHERE action_id=? AND current_lease_id=?",
                        (aid, lease)).fetchone()
                    if existing:
                        if existing[0] != raw:
                            raise ValueError("conflicting recovery acknowledgement already committed for this lease")
                        continue
                    cur = self.c.execute("INSERT OR IGNORE INTO central_action_recovery_acks(action_id,current_lease_id,ack_json,acknowledged_at) VALUES(?,?,?,?)",
                                         (aid,lease,raw,time.time()))
                    if cur.rowcount != 1:
                        confirmed = self.c.execute(
                            "SELECT ack_json FROM central_action_recovery_acks WHERE action_id=? AND current_lease_id=?",
                            (aid, lease)).fetchone()
                        if not confirmed or confirmed[0] != raw:
                            raise ValueError("recovery acknowledgement changed during commit")
                self.c.commit()
            except Exception:
                self.c.rollback()
                raise
        return len(expected_ids)

def ensure_package(module, pip_name):
    """Load a runtime dependency safely in source and frozen builds.

    In a PyInstaller executable, sys.executable points to this EXE, not to
    python.exe. Running ``sys.executable -m pip`` therefore re-launches this
    application with pip arguments and causes the Windows first-run failure.
    Frozen builds must contain their dependencies at build time; never try to
    mutate/install packages into a one-file executable at runtime.
    """
    import importlib
    try:
        return importlib.import_module(module)
    except (ImportError, ModuleNotFoundError) as exc:
        if getattr(sys, "frozen", False) or hasattr(sys, "_MEIPASS"):
            raise RuntimeError(
                "Required component '%s' is missing from this Gold Scalper AI "
                "Connector build. Rebuild the installer with the required "
                "packages bundled (requests, MetaTrader5, psutil, pystray, Pillow). "
                "The packaged application will not run pip or modify itself. "
                "Original import error: %s" % (pip_name, exc)
            ) from exc
        print("Installing %s for the current Python user ..." % pip_name)
        subprocess.check_call([
            sys.executable, "-m", "pip", "install", "--user", "--quiet", pip_name
        ])
        importlib.invalidate_caches()
        try:
            return importlib.import_module(module)
        except ImportError as retry_exc:
            raise RuntimeError(
                "Package '%s' was installed but module '%s' still cannot be imported: %s"
                % (pip_name, module, retry_exc)
            ) from retry_exc

class UnknownOutcome(Exception):
    pass

# =============================================================================
# SECTION 3 - broker adapters (MT5 for real, Sim for self-test)
# =============================================================================
def _hide_windows_for_process(pid):
    """Hide the connector-owned portable MT5 window without stopping its terminal process."""
    if platform.system() != "Windows" or not pid:
        return False
    try:
        user32 = ctypes.windll.user32
        callback_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        hidden = []
        def visit(hwnd, _):
            try:
                process_id = ctypes.c_ulong()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(process_id))
                if int(process_id.value) == int(pid) and user32.IsWindowVisible(hwnd):
                    user32.ShowWindow(hwnd, 0)  # SW_HIDE; terminal remains running for Python API calls.
                    hidden.append(int(hwnd))
            except Exception:
                pass
            return True
        callback = callback_type(visit)
        user32.EnumWindows(callback, 0)
        return bool(hidden)
    except Exception:
        return False


def _hide_terminal_windows_for_path(path, psutil_module=None):
    """Hide only MT5 processes whose executable path belongs to this account worker."""
    if platform.system() != "Windows" or not path:
        return 0
    try:
        psutil_module = psutil_module or ensure_package("psutil", "psutil")
        wanted = os.path.normcase(os.path.abspath(path))
        hidden = 0
        for proc in psutil_module.process_iter(["pid", "exe"]):
            try:
                exe = proc.info.get("exe")
                if exe and os.path.normcase(os.path.abspath(exe)) == wanted:
                    hidden += int(bool(_hide_windows_for_process(int(proc.info["pid"]))))
            except Exception:
                continue
        return hidden
    except Exception as exc:
        log.debug("MT5 startup-window suppression unavailable: %s", _safe_diagnostic(exc))
        return 0


def _same_broker_position_identity(expected, actual):
    """Require ticket, broker identifier and opening time to match exactly."""
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        return False
    try:
        if int(expected.get("ticket")) != int(actual.get("ticket")):
            return False
        if int(expected.get("identifier")) != int(actual.get("identifier")):
            return False
    except (TypeError, ValueError, OverflowError):
        return False
    expected_time, actual_time = expected.get("time"), actual.get("time")
    if expected_time is None or actual_time is None:
        return False
    return str(expected_time) == str(actual_time)


def validate_modify_execution_plan(current, sl, tp, spec, quote, *, now_ts=None, max_quote_age=3.0):
    """Fail-closed preflight for protective-only position modification.

    This never authorizes a trade entry. It requires a fresh quote, complete
    broker price rules, stable position identity and protection that does not
    remove or weaken an already attached SL/TP.
    """
    result = {"valid": False, "reason": "invalid_modify_plan", "execution_authorization": False,
              "order_submission_attempted": False}
    try:
        if not isinstance(current, dict) or not isinstance(spec, dict) or not isinstance(quote, dict):
            return dict(result, reason="missing_position_spec_or_quote")
        ticket = current.get("ticket")
        identifier = current.get("identifier")
        opened = current.get("time")
        if (isinstance(ticket, bool) or not str(ticket or "").isdigit() or int(ticket) <= 0 or
                isinstance(identifier, bool) or not str(identifier or "").isdigit() or int(identifier) <= 0 or
                isinstance(opened, bool) or opened is None or not str(opened).isdigit()):
            return dict(result, reason="stable_broker_position_identity_missing")
        side = str(current.get("side") or "").upper()
        if side not in ("BUY", "SELL"):
            return dict(result, reason="position_direction_invalid")
        sl_value, tp_value = float(sl), float(tp)
        bid, ask = float(quote.get("bid")), float(quote.get("ask"))
        qts, now_value = float(quote.get("ts")), float(time.time() if now_ts is None else now_ts)
        point, tick_size = float(spec.get("point")), float(spec.get("tick_size"))
        digits = int(spec.get("digits"))
        stops, freeze = float(spec.get("stops_level", 0)), float(spec.get("freeze_level", 0))
        vals = (sl_value, tp_value, bid, ask, qts, now_value, point, tick_size, stops, freeze)
        if not all(math.isfinite(x) for x in vals) or sl_value <= 0 or tp_value <= 0:
            return dict(result, reason="modify_prices_or_broker_rules_invalid")
        if bid <= 0 or ask < bid or point <= 0 or tick_size <= 0 or digits < 0 or stops < 0 or freeze < 0:
            return dict(result, reason="modify_quote_or_symbol_spec_invalid")
        age = now_value - qts
        if age < -1.0 or age > float(max_quote_age):
            return dict(result, reason="modify_quote_stale_or_from_future", quote_age_seconds=age)
        tol = max(tick_size * 1e-7, 1e-10)
        for price in (sl_value, tp_value):
            if abs(price / tick_size - round(price / tick_size)) * tick_size > tol:
                return dict(result, reason="modify_price_not_aligned_to_broker_tick_size")
        weakening = _protective_change_error(current, sl_value, tp_value)
        if weakening:
            return dict(result, reason=weakening)
        ref = bid if side == "BUY" else ask
        min_distance = (max(stops, freeze) + 2.0) * point
        if side == "BUY":
            if not sl_value < ref < tp_value:
                return dict(result, reason="BUY_modify_protection_is_on_wrong_side_of_market")
            sl_distance, tp_distance = ref - sl_value, tp_value - ref
        else:
            if not tp_value < ref < sl_value:
                return dict(result, reason="SELL_modify_protection_is_on_wrong_side_of_market")
            sl_distance, tp_distance = sl_value - ref, ref - tp_value
        if sl_distance + tol < min_distance or tp_distance + tol < min_distance:
            return dict(result, reason="modify_protection_violates_broker_stop_or_freeze_distance")
        old_sl, old_tp = float(current.get("sl") or 0.0), float(current.get("tp") or 0.0)
        if abs(old_sl - sl_value) <= tol and abs(old_tp - tp_value) <= tol:
            return dict(result, reason="modify_request_does_not_change_protection")
        return {"valid": True, "reason": "protective_modify_preflight_valid",
                "execution_authorization": False, "order_submission_attempted": False,
                "quote_age_seconds": max(0.0, age), "minimum_stop_distance": min_distance,
                "position_ticket": int(ticket), "position_identifier": int(identifier)}
    except (TypeError, ValueError, OverflowError, KeyError, AttributeError):
        return dict(result, reason="modify_preflight_could_not_verify_all_fields")


def _protective_change_error(current, sl, tp):
    """Reject connector-level removal or weakening of already attached protection."""
    if not isinstance(current, dict):
        return "current broker position is unavailable"
    try:
        side = str(current.get("side", "")).upper()
        old_sl, old_tp = float(current.get("sl") or 0.0), float(current.get("tp") or 0.0)
        new_sl, new_tp = float(sl or 0.0), float(tp or 0.0)
        if side not in ("BUY", "SELL") or not all(math.isfinite(x) and x >= 0 for x in (old_sl, old_tp, new_sl, new_tp)):
            return "protective levels or position side are invalid"
        tol = 1e-9
        if old_sl > 0 and new_sl <= 0:
            return "refusing to remove existing stop loss"
        if old_tp > 0 and new_tp <= 0:
            return "refusing to remove existing take profit"
        if old_sl > 0 and ((side == "BUY" and new_sl < old_sl - tol) or (side == "SELL" and new_sl > old_sl + tol)):
            return "refusing to loosen existing stop loss"
        if old_tp > 0 and ((side == "BUY" and new_tp < old_tp - tol) or (side == "SELL" and new_tp > old_tp + tol)):
            return "refusing to shorten existing take profit"
        return None
    except (TypeError, ValueError, OverflowError):
        return "protective levels could not be validated"


def _close_volume_error(current_volume, volume, spec):
    """Validate close size and any remaining position against broker volume rules."""
    try:
        current_volume, volume = float(current_volume), float(volume)
        step, minimum = float(spec.get("volume_step")), float(spec.get("volume_min"))
        if not all(math.isfinite(x) for x in (current_volume, volume, step, minimum)):
            return "close volume or broker volume specification is non-finite"
        if current_volume <= 0 or volume <= 0 or step <= 0 or minimum <= 0 or volume > current_volume + 1e-9:
            return "close volume is outside broker limits"
        if abs(volume / step - round(volume / step)) > 1e-6:
            return "close volume is not aligned to broker volume step"
        remainder = max(0.0, current_volume - volume)
        if remainder > 1e-9 and remainder < minimum - 1e-9:
            return "remaining position would be below broker minimum volume"
        return None
    except (AttributeError, TypeError, ValueError, OverflowError):
        return "broker volume specification could not be validated"


MT5_REQUIRED_API_METHODS = (
    "initialize", "shutdown", "last_error", "account_info", "terminal_info",
    "symbols_get", "symbol_info", "symbol_info_tick", "symbol_select",
    "positions_get", "order_check", "order_send", "order_calc_margin",
    "copy_rates_from_pos", "history_deals_get",
)
MT5_REQUIRED_API_CONSTANTS = (
    "TRADE_ACTION_DEAL", "TRADE_ACTION_SLTP", "ORDER_TYPE_BUY", "ORDER_TYPE_SELL",
    "ORDER_TIME_GTC", "ORDER_FILLING_FOK", "ORDER_FILLING_IOC",
    "ORDER_FILLING_RETURN", "TIMEFRAME_M1", "TIMEFRAME_M5", "TIMEFRAME_M15",
)

def inspect_mt5_api_surface(module):
    """Verify the imported MetaTrader5 module exposes the connector's required API."""
    missing_methods = [name for name in MT5_REQUIRED_API_METHODS
                       if not callable(getattr(module, name, None))]
    missing_constants = [name for name in MT5_REQUIRED_API_CONSTANTS
                         if getattr(module, name, None) is None]
    return {
        "compatible": not missing_methods and not missing_constants,
        "missing_methods": missing_methods,
        "missing_constants": missing_constants,
        "checked_methods": len(MT5_REQUIRED_API_METHODS),
        "checked_constants": len(MT5_REQUIRED_API_CONSTANTS),
    }


class MT5Broker:
    DONE = (10009, 10008, 10010)
    def __init__(self, path=None):
        mt5 = ensure_package("MetaTrader5", "MetaTrader5")
        api_report = inspect_mt5_api_surface(mt5)
        if not api_report["compatible"]:
            missing = api_report["missing_methods"] + api_report["missing_constants"]
            raise RuntimeError("The installed MetaTrader5 Python API is incompatible with this connector; missing: %s" %
                               ", ".join(missing))
        self.mt5, self.path, self.terminal_process = mt5, path, None
        self.expected_credentials, self.expected_mode = None, None
    def connect(self, login, password, server, expected_mode=None):
        self.expected_credentials = {"login": str(login), "server": str(server)}
        self.expected_mode = str(expected_mode or "").strip().lower()
        if self.expected_mode not in ("demo", "live"):
            raise FatalMismatch("account assignment must explicitly select DEMO or LIVE")

        # The official initialize() call may launch MT5 itself. Start a narrowly
        # scoped window-suppression watcher BEFORE initialize so the account's
        # terminal window is hidden as soon as Windows creates it. This avoids
        # launching a competing /portable process and reduces visible login-window
        # flashes while preserving the official Python IPC lifecycle.
        window_stop = threading.Event()
        window_thread = None
        if platform.system() == "Windows" and self.path:
            try:
                psutil_module = ensure_package("psutil", "psutil")
                def suppress_startup_windows():
                    while not window_stop.is_set():
                        _hide_terminal_windows_for_path(self.path, psutil_module)
                        window_stop.wait(0.08)
                window_thread = threading.Thread(target=suppress_startup_windows,
                                                  name="GS-MT5-WindowGuard", daemon=True)
                window_thread.start()
            except Exception as exc:
                log.warning("could not start MT5 startup-window suppression: %s", _safe_diagnostic(exc))

        try:
            # Do not Popen a second /portable instance: competing terminal launches
            # are a common source of IPC timeout/send-failed errors on constrained PCs.
            portable = bool(self.path and os.environ.get("GS_MT5_PORTABLE") == "1")
            last_error = None
            for attempt in range(3):
                try:
                    if attempt:
                        try:
                            self.mt5.shutdown()
                        except Exception:
                            pass
                        time.sleep(2.0 * attempt)
                    if self.path:
                        initialized = self.mt5.initialize(
                            self.path, login=int(login), password=password, server=server,
                            timeout=60000, portable=portable)
                    else:
                        initialized = self.mt5.initialize(
                            login=int(login), password=password, server=server, timeout=60000)
                    if initialized:
                        break
                    last_error = self.mt5.last_error()
                    error_code = last_error[0] if isinstance(last_error, (tuple, list)) and last_error else None
                    if error_code not in (-10005, -10001) or attempt >= 2:
                        raise ConnectionError("mt5.initialize failed: %s" % (last_error,))
                    log.warning("MT5 IPC initialization failed (%s); retrying the same isolated terminal (%s/3)",
                                last_error, attempt + 1)
                except ConnectionError:
                    raise
                except Exception as exc:
                    last_error = _safe_diagnostic(exc)
                    if attempt >= 2:
                        raise ConnectionError("mt5.initialize failed: %s" % last_error)
            else:
                raise ConnectionError("mt5.initialize failed after bounded IPC retries: %s" % (last_error,))

            # initialize() can return before the terminal has completed its
            # connection handshake. Wait for a bounded, authenticated terminal
            # snapshot before accepting this account worker as connected.
            self.wait_for_terminal_ready()
            # A mismatch is fatal; never silently adopt a different account
            # from a reused terminal.
            self.assert_assigned_identity()
        finally:
            window_stop.set()
            if window_thread is not None:
                window_thread.join(timeout=1.0)
            if platform.system() == "Windows" and self.path:
                _hide_terminal_windows_for_path(self.path)
    def wait_for_terminal_ready(self, timeout=15.0, poll_interval=0.25):
        """Wait briefly for an authenticated, connected terminal after initialize().

        A transient empty account snapshot or disconnected terminal is treated as
        startup latency, not as a valid connection. Identity mismatches fail
        immediately; the bounded wait never adopts another terminal account.
        Trading permissions are reported separately and are not required merely
        to establish the authenticated connection.
        """
        if not self.expected_credentials or self.expected_mode not in ("demo", "live"):
            raise FatalMismatch("MT5 account identity has not been bound to an assignment")
        deadline = time.monotonic() + max(0.0, float(timeout))
        last_state = "account or terminal information is not yet available"
        while True:
            try:
                raw_account = self.mt5.account_info()
                raw_terminal = self.mt5.terminal_info()
                if raw_account is not None and raw_terminal is not None:
                    login = str(getattr(raw_account, "login", "") or "").strip()
                    server = str(getattr(raw_account, "server", "") or "").strip()
                    connected = bool(getattr(raw_terminal, "connected", False))
                    if login and server and connected:
                        # account() normalizes broker facts and validates the
                        # connection snapshot without assuming trade permission.
                        validate_account_identity(self.account(), self.expected_credentials,
                                                  self.expected_mode)
                        return True
                    last_state = "account identity incomplete" if not (login and server) else "terminal not connected"
                else:
                    last_state = "account or terminal information is not yet available"
            except FatalMismatch:
                raise
            except Exception as exc:
                last_state = _safe_diagnostic(exc)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ConnectionError("MT5 terminal did not become ready within %.1f seconds: %s" %
                                      (max(0.0, float(timeout)), last_state))
            time.sleep(min(max(0.05, float(poll_interval)), remaining))

    def check_connection_health(self):
        """Verify the live MT5 IPC session still belongs to the assigned account."""
        if not self.expected_credentials or self.expected_mode not in ("demo", "live"):
            raise FatalMismatch("MT5 account identity has not been bound to an assignment")
        try:
            raw_account = self.mt5.account_info()
            raw_terminal = self.mt5.terminal_info()
        except Exception as exc:
            raise ConnectionError("MT5 health check failed: %s" % _safe_diagnostic(exc))
        if raw_account is None or raw_terminal is None:
            raise ConnectionError("MT5 health check returned no account or terminal information")
        login = str(getattr(raw_account, "login", "") or "").strip()
        server = str(getattr(raw_account, "server", "") or "").strip()
        if not login or not server:
            raise ConnectionError("MT5 health check returned incomplete account identity")
        # Check login/server/mode independently of transport state. A dropped
        # connection is recoverable; an unexpected account identity is not.
        identity_snapshot = self.account()
        validate_account_identity(dict(identity_snapshot, connected=True),
                                  self.expected_credentials, self.expected_mode)
        if not bool(getattr(raw_terminal, "connected", False)):
            raise ConnectionError("MT5 terminal connection was lost")
        return {"healthy": True, "checked_at": time.time(), "login": login, "server": server}

    def assert_assigned_identity(self):
        if not self.expected_credentials or self.expected_mode not in ("demo", "live"):
            raise FatalMismatch("MT5 account identity has not been bound to an assignment")
        validate_account_identity(self.account(), self.expected_credentials, self.expected_mode)
        return True
    def shutdown(self):
        # Disconnect this Python worker from MT5. The isolated portable terminal
        # may remain open and hidden so a reconnect can reuse its own account session.
        try:
            self.mt5.shutdown()
        except Exception as exc:
            log.warning("MT5 API shutdown reported an error: %s", _safe_diagnostic(exc))
    def account(self):
        """Return broker facts and a conservative, explainable trading-readiness report.

        Terminal discovery or a successful initialize() call alone never means that
        the assigned account is authenticated or allowed to trade. Missing MT5
        permission fields fail closed rather than being assumed true.
        """
        a, ti = self.mt5.account_info(), self.mt5.terminal_info()
        if a is None:
            raise ConnectionError("MT5 account_info() returned no authenticated account; check broker login, password, and server")
        if ti is None:
            raise ConnectionError("MT5 terminal_info() is unavailable; terminal session is not ready")
        mode = {0: "demo", 1: "contest", 2: "live"}.get(getattr(a, "trade_mode", None), "unknown")
        connected = bool(getattr(ti, "connected", False))
        account_trade = bool(getattr(a, "trade_allowed", False))
        account_expert = bool(getattr(a, "trade_expert", False))
        terminal_trade = bool(getattr(ti, "trade_allowed", False))
        terminal_api_disabled = bool(getattr(ti, "tradeapi_disabled", True))
        permission_checks = {
            "terminal_connected": connected,
            "account_trade_allowed": account_trade,
            "account_expert_trading_allowed": account_expert,
            "terminal_trade_allowed": terminal_trade,
            "terminal_api_not_disabled": not terminal_api_disabled,
        }
        blockers = [name for name, passed in permission_checks.items() if not passed]
        trade_allowed = not blockers
        readiness = {
            "account_authenticated": bool(str(getattr(a, "login", "")).strip() and str(getattr(a, "server", "")).strip()),
            "terminal_connected": connected,
            "trade_permissions": permission_checks,
            "ready_for_new_entries": trade_allowed,
            "blockers": blockers,
            "checked_at": time.time(),
        }
        return dict(login=str(a.login), server=str(a.server), mode=mode,
                    company=str(getattr(a, "company", "") or "")[:120],
                    account_name=str(getattr(a, "name", "") or "")[:120],
                    leverage=int(getattr(a, "leverage", 0) or 0),
                    trade_mode_raw=int(getattr(a, "trade_mode", -1)),
                    balance=a.balance, equity=a.equity,
                    margin_free=a.margin_free, margin_level=a.margin_level, profit=a.profit, currency=a.currency,
                    trade_allowed=trade_allowed, connected=connected, trade_expert=account_expert,
                    terminal_trade_allowed=terminal_trade, terminal_tradeapi_disabled=terminal_api_disabled,
                    broker_readiness=readiness)
    def symbols(self):
        result = self.mt5.symbols_get()
        if result is None:
            raise ConnectionError("MT5 symbols_get failed; symbol state is unknown: %s" % (self.mt5.last_error(),))
        return [s.name for s in result]
    def select(self, symbol):
        return self.mt5.symbol_select(symbol, True)
    def spec(self, symbol):
        i = self.mt5.symbol_info(symbol)
        if i is None:
            raise ConnectionError("symbol_info none")
        # Preserve the complete broker-side sizing and price contract.  In
        # particular, tick value is distinct from tick size and must never be
        # guessed from digits, point, or the account currency.
        result = dict(
            digits=int(i.digits), point=float(i.point),
            tick_size=float(i.trade_tick_size or i.point),
            tick_value=float(getattr(i, "trade_tick_value", 0.0) or 0.0),
            tick_value_profit=float(getattr(i, "trade_tick_value_profit", 0.0) or 0.0),
            tick_value_loss=float(getattr(i, "trade_tick_value_loss", 0.0) or 0.0),
            contract_size=float(getattr(i, "trade_contract_size", 0.0) or 0.0),
            volume_min=float(i.volume_min), volume_max=float(i.volume_max),
            volume_step=float(i.volume_step),
            stops_level=int(i.trade_stops_level), freeze_level=int(i.trade_freeze_level),
            filling=int(i.filling_mode), trade_mode=int(i.trade_mode),
            order_mode=int(getattr(i, "order_mode", 0) or 0),
            calculation_mode=int(getattr(i, "trade_calc_mode", 0) or 0),
            execution_mode=int(getattr(i, "trade_exemode", 0) or 0),
            expiration_mode=int(getattr(i, "expiration_mode", 0) or 0),
            spread=int(getattr(i, "spread", 0) or 0),
            spread_float=bool(getattr(i, "spread_float", False)),
            currency_base=str(getattr(i, "currency_base", "") or "")[:16],
            currency_profit=str(getattr(i, "currency_profit", "") or "")[:16],
            currency_margin=str(getattr(i, "currency_margin", "") or "")[:16],
        )
        positive = ("point", "tick_size", "volume_min", "volume_max", "volume_step")
        nonnegative = ("tick_value", "tick_value_profit", "tick_value_loss", "contract_size")
        if any(not math.isfinite(float(result[k])) or float(result[k]) <= 0 for k in positive):
            raise ConnectionError("broker returned an invalid symbol specification")
        if any(not math.isfinite(float(result[k])) or float(result[k]) < 0 for k in nonnegative):
            raise ConnectionError("broker returned an invalid tick-value or contract specification")
        if (result["volume_max"] < result["volume_min"] or result["digits"] < 0 or
                result["stops_level"] < 0 or result["freeze_level"] < 0 or result["spread"] < 0):
            raise ConnectionError("broker returned an inconsistent symbol specification")
        return result
    def symbol_readiness(self, symbol):
        """Inspect the assigned gold symbol without placing a test order."""
        if not symbol or not self.select(symbol):
            return {"symbol": symbol, "selected": False, "trade_mode": None,
                    "ready_for_new_entries": False, "blockers": ["gold_symbol_not_selectable"]}
        spec = self.spec(symbol)
        trade_mode = int(spec.get("trade_mode", 0))
        mode_ok = trade_mode in (1, 2, 4)  # long-only, short-only, or full trading
        blockers = [] if mode_ok else ["gold_symbol_trading_disabled_or_close_only"]
        return {"symbol": symbol, "selected": True, "trade_mode": trade_mode,
                "digits": int(spec["digits"]), "volume_min": float(spec["volume_min"]),
                "volume_max": float(spec["volume_max"]), "volume_step": float(spec["volume_step"]),
                "specification": dict(spec),
                "ready_for_new_entries": mode_ok, "blockers": blockers}

    def margin_required(self, symbol, side, volume, price):
        """Use the broker terminal's OrderCalcMargin; never estimate leverage/margin."""
        order_type = self.mt5.ORDER_TYPE_BUY if side == "BUY" else self.mt5.ORDER_TYPE_SELL
        value = self.mt5.order_calc_margin(order_type, symbol, float(volume), float(price))
        if value is None:
            raise RuntimeError("order_calc_margin failed: %s" % (self.mt5.last_error(),))
        value = float(value)
        if not math.isfinite(value) or value < 0:
            raise RuntimeError("broker returned invalid margin requirement")
        return value
    def utc_minute(self):
        return int(time.time() // 60)
    def tick(self, symbol):
        t = self.mt5.symbol_info_tick(symbol)
        if t is None:
            raise ConnectionError("no tick")
        q = dict(ts=t.time_msc / 1000.0, bid=float(t.bid), ask=float(t.ask))
        if (not all(math.isfinite(float(q[k])) for k in ("ts", "bid", "ask"))
                or q["ts"] <= 0 or q["bid"] <= 0 or q["ask"] < q["bid"]):
            raise ConnectionError("MT5 returned an invalid or crossed quote")
        return q
    def minute_open(self, symbol):
        r = self.mt5.copy_rates_from_pos(symbol, self.mt5.TIMEFRAME_M1, 0, 1)
        return float(r[0]["open"]) if r is not None and len(r) else None
    def closes(self, symbol, tf, n):
        tfc = {"M5": self.mt5.TIMEFRAME_M5, "M15": self.mt5.TIMEFRAME_M15}[tf]
        r = self.mt5.copy_rates_from_pos(symbol, tfc, 0, n)
        return [float(x["close"]) for x in r] if r is not None else []
    def positions_all(self):
        """Return every open position on this MT5 account, not only EA-magic trades.

        None is an API failure (UNKNOWN), while an empty tuple is a complete flat
        observation. This method is for central broker reconciliation only; the
        existing strategy-facing positions(symbol) method remains unchanged.
        """
        raw = self.mt5.positions_get()
        if raw is None:
            raise ConnectionError("MT5 positions_get(all) failed; broker account state is UNKNOWN, not flat: %s" %
                                  (self.mt5.last_error(),))
        out = []
        for p in raw:
            out.append(dict(ticket=p.ticket, identifier=p.identifier,
                            magic=int(getattr(p, "magic", 0)),
                            side="BUY" if p.type == 0 else "SELL", volume=p.volume,
                            price_open=p.price_open, sl=p.sl, tp=p.tp, profit=p.profit,
                            swap=p.swap, time=p.time, price_current=p.price_current,
                            comment=str(getattr(p, "comment", ""))[:100], symbol=p.symbol))
        return out

    def trade_deals(self, window_seconds=86400):
        """Return bounded broker deal history. None/error is UNKNOWN, never empty history."""
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or not 60 <= window_seconds <= 7*86400:
            raise ValueError("trade history window must be 60 seconds to 7 days")
        end = time.time()
        start = end - window_seconds
        dt_from = datetime.datetime.fromtimestamp(start, tz=datetime.timezone.utc)
        dt_to = datetime.datetime.fromtimestamp(end, tz=datetime.timezone.utc)
        raw = self.mt5.history_deals_get(dt_from, dt_to)
        if raw is None:
            raise ConnectionError("MT5 history_deals_get failed; trade history is UNKNOWN, not empty: %s" % (self.mt5.last_error(),))
        if len(raw) > 2000:
            raise RuntimeError("broker returned more than 2000 deals; refusing truncated history evidence")
        deals = []
        seen = set()
        for d in raw:
            # Balance/credit/commission ledger rows are not trade executions and
            # commonly have no order, position or symbol identity. Exclude them.
            deal_type = int(getattr(d, "type", -1))
            if deal_type not in (int(getattr(self.mt5, "DEAL_TYPE_BUY", 0)),
                                 int(getattr(self.mt5, "DEAL_TYPE_SELL", 1))):
                continue
            ticket = str(getattr(d, "ticket", "") or "")
            if not ticket or ticket in seen:
                raise RuntimeError("MT5 returned a missing or duplicate trade deal ticket")
            seen.add(ticket)
            stamp = float(getattr(d, "time", 0) or 0)
            if stamp < start-5 or stamp > end+5:
                raise RuntimeError("MT5 deal timestamp outside requested history window")
            deals.append({
                "deal_ticket": ticket,
                "order_ticket": str(getattr(d, "order", "") or ""),
                "position_id": str(getattr(d, "position_id", "") or ""),
                "symbol": str(getattr(d, "symbol", "") or "")[:32],
                "magic": int(getattr(d, "magic", 0) or 0),
                "type": deal_type,
                "entry": int(getattr(d, "entry", -1)),
                "reason": int(getattr(d, "reason", -1)),
                "volume": float(getattr(d, "volume", 0) or 0),
                "price": float(getattr(d, "price", 0) or 0),
                "profit": float(getattr(d, "profit", 0) or 0),
                "commission": float(getattr(d, "commission", 0) or 0),
                "swap": float(getattr(d, "swap", 0) or 0),
                "time": stamp,
                "comment": str(getattr(d, "comment", "") or "")[:31],
            })
        for d in deals:
            if not d["order_ticket"] or not d["position_id"] or not d["symbol"]:
                raise RuntimeError("MT5 deal lacks order, position or symbol identity")
            for k in ("volume", "price", "profit", "commission", "swap", "time"):
                if not math.isfinite(float(d[k])):
                    raise RuntimeError("MT5 deal contains a non-finite value")
        return {"scope": "account_trade_deals", "complete": True, "window_start": start,
                "window_end": end, "observed_at": time.time(), "deals": deals, "count": len(deals)}

    def pending_orders_all(self):
        """Return a complete account-wide current pending-order snapshot; None is UNKNOWN."""
        raw = self.mt5.orders_get()
        if raw is None:
            raise ConnectionError("MT5 orders_get failed; pending-order state is UNKNOWN: %s" % (self.mt5.last_error(),))
        if len(raw) > 2000:
            raise RuntimeError("MT5 pending-order count exceeds the safe snapshot limit")
        records, seen = [], set()
        for order in raw:
            ticket = str(getattr(order, "ticket", "") or "")
            if not ticket or ticket in seen:
                raise RuntimeError("MT5 pending order has missing or duplicate ticket")
            seen.add(ticket)
            records.append({"id": ticket, "ticket": ticket,
                "symbol": str(getattr(order, "symbol", "") or "")[:32],
                "type": int(getattr(order, "type", -1)),
                "state": int(getattr(order, "state", -1)),
                "volume": float(getattr(order, "volume_initial", getattr(order, "volume_current", 0)) or 0),
                "current_volume": float(getattr(order, "volume_current", 0) or 0),
                "price": float(getattr(order, "price_open", 0) or 0),
                "stop_loss": float(getattr(order, "sl", 0) or 0),
                "take_profit": float(getattr(order, "tp", 0) or 0),
                "time": float(getattr(order, "time_setup", 0) or 0),
                "expiration": float(getattr(order, "time_expiration", 0) or 0),
                "magic": int(getattr(order, "magic", 0) or 0)})
        for record in records:
            if not record["symbol"] or record["volume"] < 0 or not all(math.isfinite(float(record[k])) for k in ("volume","current_volume","price","stop_loss","take_profit","time","expiration")):
                raise RuntimeError("MT5 pending order contains invalid broker fields")
        return {"scope":"entire_mt5_account", "complete":True, "observed_at":time.time(),
                "records":records, "count":len(records)}

    def historical_orders_all(self, window_seconds=86400):
        """Return bounded historical order evidence for the declared UTC window."""
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or not 60 <= window_seconds <= 7*86400:
            raise ValueError("historical order window must be 60 seconds to 7 days")
        end=time.time(); start=end-window_seconds
        raw=self.mt5.history_orders_get(
            datetime.datetime.fromtimestamp(start,tz=datetime.timezone.utc),
            datetime.datetime.fromtimestamp(end,tz=datetime.timezone.utc))
        if raw is None:
            raise ConnectionError("MT5 history_orders_get failed; historical order state is UNKNOWN: %s" % (self.mt5.last_error(),))
        if len(raw)>2000:
            raise RuntimeError("MT5 historical order count exceeds the safe snapshot limit")
        records=[]; seen=set()
        for order in raw:
            ticket=str(getattr(order,"ticket","") or "")
            if not ticket or ticket in seen:
                raise RuntimeError("MT5 historical order has missing or duplicate ticket")
            seen.add(ticket)
            stamp=float(getattr(order,"time_setup",0) or 0)
            done=float(getattr(order,"time_done",0) or 0)
            if stamp < start-5 or stamp > end+5 or (done and (done < start-5 or done > end+5)):
                raise RuntimeError("MT5 historical order timestamp is outside the declared window")
            records.append({"id":ticket,"ticket":ticket,"position_id":str(getattr(order,"position_id","") or ""),
                "symbol":str(getattr(order,"symbol","") or "")[:32],"type":int(getattr(order,"type",-1)),
                "state":int(getattr(order,"state",-1)),"volume":float(getattr(order,"volume_initial",0) or 0),
                "current_volume":float(getattr(order,"volume_current",0) or 0),
                "price":float(getattr(order,"price_open",0) or 0),"stop_loss":float(getattr(order,"sl",0) or 0),
                "take_profit":float(getattr(order,"tp",0) or 0),"time":stamp,"time_done":done,
                "expiration":float(getattr(order,"time_expiration",0) or 0),"magic":int(getattr(order,"magic",0) or 0)})
        for record in records:
            if not record["symbol"] or not all(math.isfinite(float(record[k])) for k in ("volume","current_volume","price","stop_loss","take_profit","time","time_done","expiration")):
                raise RuntimeError("MT5 historical order contains invalid broker fields")
        return {"scope":"account_historical_orders","complete":True,"window_start":start,
                "window_end":end,"observed_at":time.time(),"records":records,"count":len(records)}

    def positions(self, symbol):
        # MT5 returns None on an API/IPC error and an empty tuple when there are
        # genuinely no positions. Treating None as [] would falsely mark every
        # managed trade closed during a transient terminal failure, deleting its
        # recovery state and potentially releasing customer/account protections.
        raw = self.mt5.positions_get(symbol=symbol)
        if raw is None:
            raise ConnectionError("MT5 positions_get failed; broker position state is UNKNOWN, not flat: %s" %
                                  (self.mt5.last_error(),))
        out = []
        for p in raw:
            if p.magic != MAGIC:
                continue
            out.append(dict(ticket=p.ticket, identifier=p.identifier, side="BUY" if p.type == 0 else "SELL", volume=p.volume,
                            price_open=p.price_open, sl=p.sl, tp=p.tp, profit=p.profit, swap=p.swap, time=p.time,
                            price_current=p.price_current, comment=p.comment, symbol=p.symbol))
        return out
    def _fill(self, spec):
        f = spec["filling"]
        return self.mt5.ORDER_FILLING_IOC if f & 2 else self.mt5.ORDER_FILLING_FOK if f & 1 else self.mt5.ORDER_FILLING_RETURN
    def _validate_protective_prices(self, symbol, side, sl, tp, spec, quote=None):
        """Fail closed unless both protective prices satisfy the live broker symbol rules."""
        try:
            sl, tp = float(sl), float(tp)
            point = float(spec["point"])
            tick_size = float(spec["tick_size"])
            int(spec["digits"])  # Require a valid broker precision field as part of the spec.
            stops = float(spec.get("stops_level", 0))
            freeze = float(spec.get("freeze_level", 0))
            if (not all(math.isfinite(x) for x in (sl, tp, point, tick_size, stops, freeze)) or
                    sl <= 0 or tp <= 0 or point <= 0 or tick_size <= 0 or stops < 0 or freeze < 0):
                return "missing or invalid protective SL/TP or broker distance specification"
            # Prices must already be on the broker's tradable tick grid. Do not
            # silently round them here: the BOT owns directional stop construction.
            tol = max(tick_size * 1e-7, 1e-10)
            if abs(sl / tick_size - round(sl / tick_size)) * tick_size > tol or \
                    abs(tp / tick_size - round(tp / tick_size)) * tick_size > tol:
                return "protective SL/TP is not aligned to broker tick size"
            t = quote if quote is not None else self.tick(symbol)
            bid, ask = float(t["bid"]), float(t["ask"])
            if not all(math.isfinite(x) and x > 0 for x in (bid, ask)) or ask < bid:
                return "broker returned an invalid quote for protective-price validation"
            # MT5 evaluates BUY protection against Bid and SELL protection against Ask.
            ref = bid if side == "BUY" else ask
            min_distance = (max(stops, freeze) + 2.0) * point
            if side == "BUY":
                if not (sl < ref < tp):
                    return "BUY protective prices are on the wrong side of the market"
            elif side == "SELL":
                if not (tp < ref < sl):
                    return "SELL protective prices are on the wrong side of the market"
            else:
                return "unknown position direction for protective-price validation"
            if side == "BUY":
                sl_distance, tp_distance = ref - sl, tp - ref
            else:
                sl_distance, tp_distance = sl - ref, ref - tp
            if sl_distance + tol < min_distance or tp_distance + tol < min_distance:
                return "protective SL/TP violates broker stop/freeze distance"
            return None
        except (KeyError, TypeError, ValueError, OverflowError):
            return "protective-price validation could not verify broker specifications"

    def _send(self, req):
        # Bind the final broker submission boundary to the assigned account.
        # open()/modify()/close() also validate earlier, but quote/spec/preflight
        # calls create a window in which a terminal session could be switched.
        self.assert_assigned_identity()
        chk = self.mt5.order_check(req)
        if chk is None or chk.retcode not in (0, 10009):
            return dict(ok=False, retcode=getattr(chk, "retcode", None), comment="order_check: %s" % (getattr(chk, "comment", self.mt5.last_error()),))
        # Re-read identity AFTER order_check and immediately before order_send.
        # A mismatch is fatal and deliberately propagates; never submit to a
        # terminal that changed account during broker preflight.
        self.assert_assigned_identity()
        r = self.mt5.order_send(req)
        if r is None:
            raise UnknownOutcome("order_send returned None: %s" % (self.mt5.last_error(),))
        # MT5 TIMEOUT (10012) and CONNECTION (10031) may be reported after the
        # trade server received the request. Reconcile broker state; never retry blindly.
        if int(getattr(r, "retcode", -1)) in (10012, 10031):
            raise UnknownOutcome("MT5 ambiguous execution retcode %s: %s" % (r.retcode, getattr(r, "comment", "")))
        requested_volume = req.get("volume")
        fill_evidence = classify_broker_fill_result(requested_volume, getattr(r, "volume", None),
                                                    r.retcode, done_codes=self.DONE)
        return dict(ok=r.retcode in self.DONE, retcode=r.retcode, comment=r.comment,
                    order=r.order, deal=r.deal, price=r.price, volume=r.volume,
                    fill_evidence=fill_evidence,
                    partial_fill=fill_evidence.get("state") == "PARTIAL",
                    remaining_volume=fill_evidence.get("remaining_volume"),
                    retry_allowed=False)
    def open(self, symbol, side, volume, sl, tp, comment, spec):
        # Fresh identity and permission check immediately before submitting a new position.
        self.assert_assigned_identity()
        live_account = self.account()
        if not live_account.get("connected"):
            return dict(ok=False, retcode=None, comment="MT5 terminal is disconnected")
        if not live_account.get("trade_allowed"):
            return dict(ok=False, retcode=None, comment="terminal or account trading is disabled")
        mode = int(spec.get("trade_mode", -1))
        if mode == 1 and side != "BUY":
            return dict(ok=False, retcode=None, comment="broker permits long positions only")
        if mode == 2 and side != "SELL":
            return dict(ok=False, retcode=None, comment="broker permits short positions only")
        if mode not in (1, 2, 4):
            return dict(ok=False, retcode=None, comment="broker symbol trade mode does not permit new positions")
        t = self.tick(symbol)
        plan = validate_order_execution_plan(symbol, side, volume, t, spec)
        if not plan.get("valid"):
            return dict(ok=False, retcode=None, comment="execution preflight: %s" % plan.get("reason"))
        stop_error = self._validate_protective_prices(symbol, side, sl, tp, spec, quote=t)
        if stop_error:
            return dict(ok=False, retcode=None, comment=stop_error)
        req = dict(action=self.mt5.TRADE_ACTION_DEAL, symbol=symbol, volume=volume,
                   type=self.mt5.ORDER_TYPE_BUY if side == "BUY" else self.mt5.ORDER_TYPE_SELL,
                   price=t["ask"] if side == "BUY" else t["bid"], sl=sl, tp=tp, deviation=30, magic=MAGIC,
                   comment=comment[:31], type_time=self.mt5.ORDER_TIME_GTC, type_filling=self._fill(spec))
        return self._send(req)
    def modify(self, symbol, position_ref, sl, tp):
        self.assert_assigned_identity()
        # A ticket alone is insufficient: it may have been recycled. The caller
        # must provide the complete identity captured from a validated snapshot.
        if not isinstance(position_ref, dict):
            return dict(ok=False, retcode=None, comment="full position identity required; protective modification not sent")
        positions = self.positions(symbol)
        matches = [p for p in positions if _same_broker_position_identity(position_ref, p)]
        if len(matches) != 1:
            return dict(ok=False, retcode=None, comment="position identity missing or ambiguous; protective modification not sent")
        current = matches[0]
        spec = self.spec(symbol)
        quote = self.tick(symbol)
        modify_plan = validate_modify_execution_plan(current, sl, tp, spec, quote)
        if not modify_plan.get("valid"):
            return dict(ok=False, retcode=None, comment="protective modification preflight: %s" % modify_plan.get("reason"))
        return self._send(dict(action=self.mt5.TRADE_ACTION_SLTP, symbol=symbol, position=current["ticket"], sl=sl, tp=tp, magic=MAGIC))
    def close(self, symbol, pos, volume, comment, spec):
        self.assert_assigned_identity()
        if not isinstance(pos, dict):
            return dict(ok=False, retcode=None, comment="full position identity required; close not sent")
        live = self.positions(symbol)
        matches = [p for p in live if _same_broker_position_identity(pos, p)]
        if len(matches) != 1:
            return dict(ok=False, retcode=None, comment="position identity missing or ambiguous; close not sent")
        current = matches[0]
        volume_error = _close_volume_error(current.get("volume"), volume, spec)
        if volume_error:
            return dict(ok=False, retcode=None, comment=volume_error)
        t = self.tick(symbol)
        buy = current["side"] == "BUY"
        return self._send(dict(action=self.mt5.TRADE_ACTION_DEAL, symbol=symbol, volume=volume, position=current["ticket"],
                               type=self.mt5.ORDER_TYPE_SELL if buy else self.mt5.ORDER_TYPE_BUY,
                               price=t["bid"] if buy else t["ask"], deviation=30, magic=MAGIC, comment=comment[:31],
                               type_time=self.mt5.ORDER_TIME_GTC, type_filling=self._fill(spec)))
    def close_deal(self, position_id):
        """Return verified close evidence; MT5 None is UNKNOWN, never empty history."""
        if isinstance(position_id, bool) or not str(position_id or "").isdigit() or int(position_id) <= 0:
            raise ValueError("valid broker position identifier is required for close-history lookup")
        deals = self.mt5.history_deals_get(position=int(position_id))
        if deals is None:
            raise ConnectionError("MT5 close-deal history is UNKNOWN, not empty: %s" %
                                  (self.mt5.last_error(),))
        if not isinstance(deals, (tuple, list)) or len(deals) > 2000:
            raise RuntimeError("MT5 close-deal history response is malformed or exceeds its bound")
        if not deals:
            return None
        seen = set()
        clean = []
        for deal in deals:
            ticket = getattr(deal, "ticket", None)
            if isinstance(ticket, bool) or not str(ticket or "").isdigit() or int(ticket) <= 0 or str(ticket) in seen:
                raise RuntimeError("MT5 close-deal history contains a missing or duplicate deal ticket")
            seen.add(str(ticket))
            try:
                entry = int(deal.entry)
                stamp = float(deal.time)
                price = float(deal.price)
                profit = float(deal.profit)
                commission = float(deal.commission)
                swap = float(deal.swap)
                deal_position_id = getattr(deal, "position_id", None)
                deal_order = getattr(deal, "order", None)
                deal_symbol = str(getattr(deal, "symbol", "") or "")
                deal_type = int(getattr(deal, "type", -1))
            except (AttributeError, TypeError, ValueError, OverflowError) as exc:
                raise RuntimeError("MT5 close-deal history row is incomplete: %s" % exc)
            if (isinstance(deal_position_id, bool) or not str(deal_position_id or "").isdigit()
                    or int(deal_position_id) != int(position_id)):
                raise RuntimeError("MT5 close-deal history position identity does not match the requested position")
            if isinstance(deal_order, bool) or not str(deal_order or "").isdigit() or int(deal_order) <= 0:
                raise RuntimeError("MT5 close-deal history order identity is missing or invalid")
            if not deal_symbol or len(deal_symbol) > 32 or deal_type not in (0, 1):
                raise RuntimeError("MT5 close-deal history symbol or deal side is invalid")
            if entry not in (0, 1, 2, 3):
                raise RuntimeError("MT5 close-deal history entry type is invalid")
            if not all(math.isfinite(x) for x in (stamp, price, profit, commission, swap)) or stamp <= 0 or price <= 0:
                raise RuntimeError("MT5 close-deal history contains invalid numeric evidence")
            clean.append(dict(entry=entry, time=stamp, price=price, profit=profit,
                              commission=commission, swap=swap, position_id=str(deal_position_id),
                              reason=int(getattr(deal, "reason", -1))))
        outs = [d for d in clean if d["entry"] in (1, 3)]
        if not outs:
            return None
        outs.sort(key=lambda d: d["time"])
        return dict(price=outs[-1]["price"], profit=sum(d["profit"] for d in clean),
                    commission=sum(d["commission"] for d in clean),
                    swap=sum(d["swap"] for d in clean), reason=outs[-1]["reason"],
                    time=outs[-1]["time"], deal_count=len(clean), evidence="broker_deal_history")

class SimBroker:
    """Deterministic in-memory broker used by selftest/tests. Hedging account, gold-like spec."""
    def __init__(self, mode="demo", equity=100.0, login="1"):
        self.mode_, self.equity, self.login_, self.t, self.bid, self.spread = mode, equity, login, 1000.0, 2000.0, 0.20
        self.pos, self.next_ticket, self.sent, self.fail_next, self.none_next = {}, 1, [], None, False
        self.closed = {}
    def connect(self, *a): pass
    def shutdown(self): pass
    def assert_assigned_identity(self): return True
    def positions_all(self): return [dict(p, magic=int(p.get("magic", MAGIC))) for p in self.pos.values()]
    def pending_orders_all(self): return {"scope":"entire_mt5_account","complete":True,"observed_at":time.time(),"records":[],"count":0}
    def historical_orders_all(self, window_seconds=86400):
        end=time.time(); return {"scope":"account_historical_orders","complete":True,"window_start":end-int(window_seconds),"window_end":end,"observed_at":end,"records":[],"count":0}
    def account(self):
        return dict(login=self.login_, server="Sim", mode=self.mode_, balance=self.equity, equity=self.equity, margin_free=self.equity,
                    margin_level=0, profit=0, currency="USD", trade_allowed=True, connected=True)
    def symbols(self): return ["XAUUSDm"]
    def select(self, s): return True
    def spec(self, s):
        return dict(digits=2, point=0.01, tick_size=0.01, volume_min=0.01, volume_max=100, volume_step=0.01, stops_level=0, freeze_level=0, filling=2, trade_mode=4)
    def move(self, bid, dt=0.1):
        self.t += dt
        self.bid = bid
        ask = bid + self.spread
        for k, p in list(self.pos.items()):
            px = bid if p["side"] == "BUY" else ask
            if p["sl"] and ((p["side"] == "BUY" and bid <= p["sl"]) or (p["side"] == "SELL" and ask >= p["sl"])) or \
               p["tp"] and ((p["side"] == "BUY" and bid >= p["tp"]) or (p["side"] == "SELL" and ask <= p["tp"])):
                self.closed[p["identifier"]] = dict(price=px, profit=0.0, commission=0, swap=0, reason=4, time=int(self.t))
                del self.pos[k]
            else:
                p["price_current"] = px
    def margin_required(self, symbol, side, volume, price):
        # Deterministic simulation only; production uses MT5 order_calc_margin.
        return float(volume) * 100.0
    def utc_minute(self): return int(self.t // 60)
    def tick(self, s): return dict(ts=self.t, bid=self.bid, ask=self.bid + self.spread)
    def minute_open(self, s): return self.bid
    def closes(self, s, tf, n): return [self.bid + i * 0.1 for i in range(n)]
    def positions(self, s): return [dict(p) for p in self.pos.values()]
    def _gate(self):
        if self.none_next:
            self.none_next = False
            raise UnknownOutcome("timeout")
        if self.fail_next:
            r, self.fail_next = self.fail_next, None
            return dict(ok=False, retcode=r, comment="rejected")
    def open(self, symbol, side, volume, sl, tp, comment, spec):
        g = self._gate()
        if g: return g
        tk = self.next_ticket; self.next_ticket += 1
        price = self.bid + self.spread if side == "BUY" else self.bid
        self.pos[tk] = dict(ticket=tk, identifier=tk, side=side, volume=volume, price_open=price, sl=sl, tp=tp, profit=0.0, swap=0,
                            time=int(self.t), price_current=price, comment=comment, symbol=symbol)
        self.sent.append(("open", side, volume, sl, tp, comment))
        return dict(ok=True, retcode=10009, comment="done", order=tk, deal=tk, price=price, volume=volume)
    def modify(self, symbol, position_ref, sl, tp):
        g = self._gate()
        if g: return g
        if isinstance(position_ref, dict):
            matches = [p for p in self.pos.values() if _same_broker_position_identity(position_ref, p)]
            if len(matches) != 1:
                return dict(ok=False, retcode=None, comment="position identity mismatch")
            live = matches[0]; ticket = live["ticket"]
        else:
            ticket = position_ref
        if ticket not in self.pos:
            return dict(ok=False, retcode=None, comment="position not found")
        self.pos[ticket]["sl"], self.pos[ticket]["tp"] = sl, tp
        self.sent.append(("modify", ticket, sl, tp))
        return dict(ok=True, retcode=10009, comment="done")
    def close(self, symbol, pos, volume, comment, spec):
        g = self._gate()
        if g: return g
        p = self.pos[pos["ticket"]]
        p["volume"] = round(p["volume"] - volume, 8)
        self.sent.append(("close", pos["ticket"], volume))
        if p["volume"] <= 1e-9:
            self.closed[p["identifier"]] = dict(price=self.bid, profit=0.0, commission=0, swap=0, reason=0, time=int(self.t))
            del self.pos[pos["ticket"]]
        return dict(ok=True, retcode=10009, comment="done", price=self.bid)
    def close_deal(self, pid): return self.closed.get(pid)

# =============================================================================
# SECTION 4 - market reading (management only; never an entry gate)
# =============================================================================
# Trading strategy and position intelligence are implemented in the BOT module.
# This connector contains no entry strategy or position-management policy.
import importlib.util as _importlib_util
_BUNDLE_ROOT = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))

# The BOT and CONNECTOR live in separate GitHub repositories. The Windows connector
# therefore uses a local compatible engine if bundled, otherwise downloads the exact
# compatible BOT release from the BOT repository's raw source. A stale/incompatible
# main-branch file is rejected before it can be imported.
def _read_engine_metadata(source):
    import ast as _ast
    tree = _ast.parse(source, filename="GoldScalperAI_BOT.py")
    values = {}
    for node in tree.body:
        if isinstance(node, (_ast.Assign, _ast.AnnAssign)):
            targets = node.targets if isinstance(node, _ast.Assign) else [node.target]
            value_node = node.value
            for target in targets:
                if isinstance(target, _ast.Name) and target.id in ("VERSION", "CONNECTOR_ENGINE_PROTOCOL", "ENGINE_CONFIG_SCHEMA"):
                    try:
                        values[target.id] = _ast.literal_eval(value_node)
                    except Exception:
                        pass
    return values

def _valid_engine_source(source, origin):
    try:
        metadata = _read_engine_metadata(source)
        compile(source, origin, "exec")
    except Exception as exc:
        raise RuntimeError("BOT engine source is invalid (%s): %s" % (origin, exc))
    if metadata.get("CONNECTOR_ENGINE_PROTOCOL") != BOT_ENGINE_PROTOCOL_REQUIRED:
        raise RuntimeError("BOT engine connector protocol is incompatible at %s: expected protocol %s, found %s" %
                           (origin, BOT_ENGINE_PROTOCOL_REQUIRED, metadata.get("CONNECTOR_ENGINE_PROTOCOL", "missing")))
    # VERSION is deliberately not compared: it is useful diagnostic metadata,
    # not a compatibility gate. The required runtime API is checked immediately
    # after import, before any account worker can start.
    return True

def _is_immutable_engine_url(url):
    return bool(re.fullmatch(
        r"https://raw\.githubusercontent\.com/[^/]+/[^/]+/[0-9a-fA-F]{40}/GoldScalperAI_BOT\.py",
        str(url or "").strip(),
    ))

def _download_compatible_engine():
    import urllib.request as _urlrequest
    if not BOT_ENGINE_SOURCE_URL:
        raise RuntimeError(
            "No bundled BOT engine was found and GS_BOT_ENGINE_URL is not configured. "
            "Install the official paired Windows installer, or configure GS_BOT_ENGINE_URL "
            "to an immutable raw GitHub URL pinned to the intended 40-character BOT commit."
        )
    if not _is_immutable_engine_url(BOT_ENGINE_SOURCE_URL):
        raise RuntimeError(
            "BOT engine source URL must be an immutable raw.githubusercontent.com URL "
            "pinned to a 40-character commit SHA and ending in /GoldScalperAI_BOT.py"
        )
    request = _urlrequest.Request(BOT_ENGINE_SOURCE_URL, headers={
        "User-Agent": "GoldScalperAI-Connector/" + VERSION,
        "Accept": "text/plain, application/octet-stream",
    })
    with _urlrequest.urlopen(request, timeout=30) as response:
        raw = response.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise RuntimeError("BOT engine source exceeds the 8 MB safety limit")
    source = raw.decode("utf-8-sig")
    _valid_engine_source(source, BOT_ENGINE_SOURCE_URL)
    destination = os.path.join(data_dir(), "engine", "GoldScalperAI_BOT.py")
    atomic_write(destination, source.encode("utf-8"))
    log.info("downloaded BOT engine %s (protocol %s) from its separate GitHub repository",
             _read_engine_metadata(source).get("VERSION", "unknown"), BOT_ENGINE_PROTOCOL_REQUIRED)
    return destination

_engine_override = os.environ.get("GS_BOT_ENGINE_PATH", "").strip()
_engine_candidates = ([os.path.abspath(os.path.expandvars(os.path.expanduser(_engine_override)))]
                      if _engine_override else [])
if not _engine_override:
    # TASK 5.14.3.50: when running a versioned replacement pair directly from
    # source, bind connector_TASK...py to its exact bot_TASK...py partner. This
    # prevents an older task artifact in the same folder from being selected
    # merely because filesystem timestamps tie or sort unexpectedly. Packaged
    # releases continue to use the canonical bundled engine below.
    _connector_filename = os.path.basename(__file__)
    _paired_match = re.fullmatch(r"connector_(TASK[0-9_]+)\.py", _connector_filename, re.IGNORECASE)
    if _paired_match:
        _paired_engine = os.path.join(_BUNDLE_ROOT, "bot_%s.py" % _paired_match.group(1))
        if os.path.isfile(_paired_engine):
            _engine_candidates.append(_paired_engine)
    # The Windows Actions workflow downloads the paired engine from the separate
    # Gold-trading-bot repository to this exact filename before running tests and
    # packaging. Always prefer that explicit build input over generic bot.py,
    # good.py, timestamped bot*.py, or an old per-user cache. Those generic names
    # may be stale leftovers and must never shadow the engine selected by CI.
    _engine_candidates += [
        os.path.join(_BUNDLE_ROOT, "GoldScalperAI_BOT.py"),
    ]
    # Support manually paired/source installs that use legacy filenames only
    # when the canonical BOT source is absent.
    _engine_candidates += [
        os.path.join(_BUNDLE_ROOT, "bot.py"),
        os.path.join(_BUNDLE_ROOT, "good.py"),
    ]
    try:
        import glob as _glob
        _named_bot_sources = sorted(
            (x for x in _glob.glob(os.path.join(_BUNDLE_ROOT, "bot*.py"))
             if os.path.basename(x).lower() not in ("connector.py", "goldscalperai_connector.py")),
            key=lambda x: (os.path.basename(x).lower() != "bot.py", -os.path.getmtime(x)),
        )
        _engine_candidates += [x for x in _named_bot_sources
                               if os.path.abspath(x) not in {os.path.abspath(y) for y in _engine_candidates}]
    except Exception:
        pass
    # Preserve the verified offline cache as the final fallback only.
    _engine_candidates.append(os.path.join(data_dir(), "engine", "GoldScalperAI_BOT.py"))
_BOT_ENGINE_PATH = None
_engine_errors = []
for _candidate in _engine_candidates:
    if not _candidate or not os.path.isfile(_candidate):
        continue
    try:
        with open(_candidate, "r", encoding="utf-8-sig") as _f:
            _candidate_source = _f.read(8 * 1024 * 1024 + 1)
        if len(_candidate_source.encode("utf-8")) > 8 * 1024 * 1024:
            raise RuntimeError("source exceeds 8 MB")
        _valid_engine_source(_candidate_source, _candidate)
        _BOT_ENGINE_PATH = _candidate
        break
    except Exception as _exc:
        _engine_errors.append("%s: %s" % (_candidate, _safe_diagnostic(_exc, 300)))
if not _BOT_ENGINE_PATH and not _engine_override and BOT_ENGINE_SOURCE_URL:
    try:
        _BOT_ENGINE_PATH = _download_compatible_engine()
    except Exception as _exc:
        _engine_errors.append("GitHub engine download: %s" % _safe_diagnostic(_exc, 500))
if not _BOT_ENGINE_PATH:
    _message = ("A compatible BOT engine was not found. BOT and CONNECTOR are separate projects; "
                "the connector checked its bundled and persistent local engine locations. "
                "Remote fallback is disabled unless GS_BOT_ENGINE_URL is explicitly configured. "
                "The BOT engine must contain GoldScalperAI_BOT.py using connector protocol %s "
                "and the required engine API. Release labels are not used as compatibility gates. "
                "Details: %s" %
                (BOT_ENGINE_PROTOCOL_REQUIRED, " | ".join(_engine_errors)))
    _startup_error_dialog(_message)
    raise RuntimeError(_message)
_spec = _importlib_util.spec_from_file_location("gold_scalper_bot_engine", _BOT_ENGINE_PATH)
if _spec is None or _spec.loader is None:
    raise RuntimeError("BOT engine file cannot be loaded: %s" % _BOT_ENGINE_PATH)
_bot_engine = _importlib_util.module_from_spec(_spec)
sys.modules[_spec.name] = _bot_engine
try:
    _spec.loader.exec_module(_bot_engine)
except Exception as _engine_exc:
    sys.modules.pop(_spec.name, None)
    _startup_error_dialog("The local Gold Scalper AI BOT engine could not be loaded:\n\n%s" % str(_engine_exc)[:1000])
    raise
_required_engine_api = (
    "AccountEngine", "Supervisor", "original_equity_tier", "original_raw_score",
    "original_confidence", "original_dynamic_sl_tp", "original_lot_for_entry",
    "original_add_position_ok", "momentum_signal", "strategy_gaps", "floor_step",
    "round_tick", "NeedsOriginalSource", "UnknownOutcome",
    # TASK 56 customer dashboard telemetry contract; the connector self-tests
    # and runtime integration both call this BOT-owned normalizer.
    "normalize_customer_telemetry",
)
_missing_engine_api = [name for name in _required_engine_api if not hasattr(_bot_engine, name)]
if _missing_engine_api:
    raise RuntimeError("Loaded BOT engine is incompatible; missing required API: %s" % ", ".join(_missing_engine_api))
_bot_engine.log = log


def validate_step15_release_contract(contract):
    """Validate BOT release metadata without granting any trading authority."""
    if not isinstance(contract, dict):
        return {"valid": False, "reason": "release_contract_not_object"}
    required = {
        "momentum_signal", "build_tick_momentum_intelligence",
        "build_adaptive_tick_momentum_context", "build_tick_profit_capture_context",
        "build_execution_position_manager_context", "assess_execution_quality",
        "assess_spread_execution_cost", "assess_partial_fill",
        "validate_protective_levels", "classify_open_intent_resolution",
        "central_position_manager_cycle",
    }
    supplied = contract.get("available_capabilities")
    if not isinstance(supplied, list) or not required.issubset(set(x for x in supplied if isinstance(x, str))):
        return {"valid": False, "reason": "required_bot_capability_missing"}
    if contract.get("schema") != 1 or contract.get("engine_protocol") != BOT_ENGINE_PROTOCOL_REQUIRED:
        return {"valid": False, "reason": "release_protocol_or_schema_mismatch"}
    if contract.get("engine_config_schema") != BACKEND_CONFIG_SCHEMA_REQUIRED:
        return {"valid": False, "reason": "engine_config_schema_mismatch"}
    if contract.get("tick_momentum_entry_primary") is not True or contract.get("tick_momentum_position_manager_primary") is not True:
        return {"valid": False, "reason": "tick_momentum_primary_contract_missing"}
    if contract.get("broker_side_protection_preserved") is not True or contract.get("unknown_outcomes_require_reconciliation") is not True:
        return {"valid": False, "reason": "broker_safety_contract_missing"}
    if contract.get("descriptive_only") is not True or any(contract.get(k) is not False for k in
            ("entry_authorization", "execution_authorization", "position_action_authorization")):
        return {"valid": False, "reason": "release_contract_claims_action_authority"}
    if contract.get("release_candidate_ready") is not True or contract.get("missing_capabilities") or contract.get("strategy_gaps"):
        return {"valid": False, "reason": "bot_release_candidate_not_ready"}
    return {"valid": True, "reason": "paired_bot_contract_validated",
            "bot_version": str(contract.get("bot_version") or "unknown"),
            "tick_momentum_primary": True, "descriptive_only": True,
            "entry_authorization": False, "execution_authorization": False,
            "position_action_authorization": False}


def build_paired_release_readiness_report():
    """Inspect the locally loaded BOT/connector pair; never changes runtime state."""
    try:
        contract_fn = getattr(_bot_engine, "build_step15_release_contract", None)
        contract = contract_fn() if callable(contract_fn) else None
        validation = validate_step15_release_contract(contract)
    except Exception as exc:
        contract = None
        validation = {"valid": False, "reason": "bot_contract_probe_failed:%s" % type(exc).__name__}
    api_missing = [name for name in _required_engine_api if not hasattr(_bot_engine, name)]
    try:
        gaps = list(strategy_gaps())
    except Exception as exc:
        gaps = ["connector_strategy_probe_failed:%s" % type(exc).__name__]
    return {
        "connector_version": VERSION,
        "bot_version": getattr(_bot_engine, "VERSION", "unknown"),
        "bot_contract": validation,
        "missing_connector_engine_api": api_missing,
        "strategy_gaps": gaps,
        "tick_momentum_entry_primary": bool(contract and contract.get("tick_momentum_entry_primary") is True),
        "tick_momentum_position_manager_primary": bool(contract and contract.get("tick_momentum_position_manager_primary") is True),
        "descriptive_only": True,
        "entry_authorization": False,
        "execution_authorization": False,
        "position_action_authorization": False,
        "release_candidate_ready": bool(validation.get("valid") and not api_missing and not gaps),
    }

# Connector/BOT compatibility: older protocol-compatible BOT engines may not
# expose snapshot_fast(). Provide the same non-blocking status API at the
# connector boundary so the heartbeat/status writer never waits behind broker
# I/O while AccountEngine.step() owns its lock. This is diagnostics only; it
# does not participate in signal generation, entries, sizing, or trade actions.
if not callable(getattr(_bot_engine.AccountEngine, "snapshot_fast", None)):
    def _connector_snapshot_fast(self):
        engine_lock = getattr(self, "lock", None)
        if engine_lock is None:
            result = self.snapshot()
            if isinstance(result, dict):
                result.setdefault("snapshot_stale", False)
                result.setdefault("snapshot_generated_at", time.time())
            return result
        if not engine_lock.acquire(blocking=False):
            cached = getattr(self, "_snapshot_cache", None)
            if isinstance(cached, dict):
                result = dict(cached)
                result["snapshot_stale"] = True
                result.setdefault("snapshot_generated_at", 0)
                return result
            return {
                "account_id": getattr(self, "account_id", None),
                "snapshot_stale": True,
                "snapshot_generated_at": 0,
                "snapshot_busy": True,
                "engine_state": "STATUS_SNAPSHOT_BUSY",
                "entry_block": "broker_operation_in_progress",
            }
        try:
            result = self.snapshot()
            if not isinstance(result, dict):
                result = {"account_id": getattr(self, "account_id", None),
                          "engine_state": "STATUS_SNAPSHOT_INVALID"}
            result["snapshot_stale"] = False
            result["snapshot_generated_at"] = time.time()
            try:
                self._snapshot_cache = dict(result)
            except Exception:
                pass
            return result
        finally:
            engine_lock.release()
    _bot_engine.AccountEngine.snapshot_fast = _connector_snapshot_fast

# The connector is the final execution boundary for live-account supervision.
# Older BOT engine revisions may not yet contain the live-validation guard, so
# enforce the policy here as well. Until the server explicitly sends the JSON
# boolean true for thresholds_validated, live positions are observation-only:
# preserve the broker-attached SL/TP and do not close, partially close, trail,
# or extend targets. This guard affects post-entry management only; it never
# changes the original entry strategy or entry eligibility.
_BOT_SUPERVISOR_BASE = _bot_engine.Supervisor
class _ConnectorSafetySupervisor(_BOT_SUPERVISOR_BASE):
    @staticmethod
    def _live_supervisor_validated(engine):
        return engine.mode != "live" or engine.sup.get("thresholds_validated") is True

    def manage(self, st, pos, tick):
        if not self._live_supervisor_validated(self.e):
            st["last_management_reason"] = "LIVE_SUPERVISOR_ADVISORY_UNVALIDATED"
            self.e._persist_position(st)
            return
        return super().manage(st, pos, tick)

    def manage_basket(self, tick):
        # Basket reporting is observational only, so it remains available in DEMO and LIVE.
        return super().manage_basket(tick)

# AccountEngine.step() resolves Supervisor from the BOT module's globals.
# Replacing that class here makes the safety boundary effective for every
# account worker, including when an older compatible BOT file is bundled.
_bot_engine.Supervisor = _ConnectorSafetySupervisor

AccountEngine = _bot_engine.AccountEngine
Supervisor = _bot_engine.Supervisor
original_equity_tier = _bot_engine.original_equity_tier
original_raw_score = _bot_engine.original_raw_score
original_confidence = _bot_engine.original_confidence
original_dynamic_sl_tp = _bot_engine.original_dynamic_sl_tp
original_lot_for_entry = _bot_engine.original_lot_for_entry
original_add_position_ok = _bot_engine.original_add_position_ok
momentum_signal = _bot_engine.momentum_signal
strategy_gaps = _bot_engine.strategy_gaps
floor_step = _bot_engine.floor_step
round_tick = _bot_engine.round_tick
NeedsOriginalSource = _bot_engine.NeedsOriginalSource
UnknownOutcome = _bot_engine.UnknownOutcome
# Explicit bridge bindings: never rely on names leaking from the dynamically loaded BOT module.
MAGIC = int(_bot_engine.MAGIC)
POLL_DELAY = float(_bot_engine.POLL_DELAY)
HEARTBEAT_SECONDS = max(1.0, min(60.0, float(_bot_engine.HEARTBEAT_SECONDS)))
# An isolated MT5 worker can take longer than 30-60 seconds to initialize after
# Windows startup, especially while the terminal is recovering or the IPC bridge
# is retrying. Keep its lease during this bounded startup window; the coordinator
# still terminates/reconciles workers that fail to publish a valid status afterward.
WORKER_STARTUP_GRACE_SECONDS = max(120, min(300, int(os.environ.get("GS_WORKER_STARTUP_GRACE_SECONDS", "180"))))

def bounded_reconnect_delay(backoff, status=None, jitter_factor=None):
    """Return a bounded retry delay with jitter; auth failures wait for operator repair."""
    if status in (401, 403):
        return 60.0
    if isinstance(backoff, bool) or not isinstance(backoff, (int, float)) or not math.isfinite(float(backoff)):
        raise ValueError("reconnect backoff must be finite")
    base = max(2.0, min(30.0, float(backoff)))
    if jitter_factor is None:
        jitter_factor = 0.8 + secrets.randbelow(401) / 1000.0
    if (isinstance(jitter_factor, bool) or not isinstance(jitter_factor, (int, float))
            or not math.isfinite(float(jitter_factor)) or not 0.8 <= float(jitter_factor) <= 1.2):
        raise ValueError("reconnect jitter factor is outside the allowed range")
    return max(1.0, min(36.0, base * float(jitter_factor)))


def account_reconnect_delay(backoff, jitter_factor=None):
    """Bound account-to-broker reconnect waits; the local trading loop is never busy-spun."""
    if isinstance(backoff, bool) or not isinstance(backoff, (int, float)) or not math.isfinite(float(backoff)):
        raise ValueError("account reconnect backoff must be finite")
    base = max(2.0, min(60.0, float(backoff)))
    if jitter_factor is None:
        jitter_factor = 0.8 + secrets.randbelow(401) / 1000.0
    if (isinstance(jitter_factor, bool) or not isinstance(jitter_factor, (int, float))
            or not math.isfinite(float(jitter_factor)) or not 0.8 <= float(jitter_factor) <= 1.2):
        raise ValueError("account reconnect jitter is outside the allowed range")
    return max(1.0, min(72.0, base * float(jitter_factor)))


def account_process_restart_delay(attempt, jitter_factor=None):
    """Exponential, jittered restart delay for a dead/stalled account subprocess."""
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1 or attempt > 1000000:
        raise ValueError("account process restart attempt is invalid")
    base = min(120.0, 10.0 * (2 ** min(attempt - 1, 4)))
    if jitter_factor is None:
        jitter_factor = 0.8 + secrets.randbelow(401) / 1000.0
    if (isinstance(jitter_factor, bool) or not isinstance(jitter_factor, (int, float))
            or not math.isfinite(float(jitter_factor)) or not 0.8 <= float(jitter_factor) <= 1.2):
        raise ValueError("account process restart jitter is outside the allowed range")
    return max(1.0, min(144.0, base * float(jitter_factor)))


class ApiError(Exception):
    def __init__(self, status, body):
        super().__init__("HTTP %s %s" % (status, body))
        self.status, self.body = status, body

def strict_json_loads(raw):
    """Decode bounded JSON without duplicate keys or non-standard constants.

    Engine configuration is limited to 64 KiB at the byte boundary, before
    parsing, so an oversized HTTP response or cache cannot consume unbounded
    memory before the structural validator gets a chance to run.
    """
    if isinstance(raw, bytes):
        raw_size = len(raw)
    elif isinstance(raw, str):
        try:
            raw_size = len(raw.encode("utf-8"))
        except UnicodeError as exc:
            raise ValueError("JSON input is not valid UTF-8 text") from exc
    else:
        raise TypeError("JSON input must be bytes or text")
    if raw_size > 65536:
        raise ValueError("JSON input exceeds the 65536-byte limit")
    def _unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON object key")
            result[key] = value
        return result
    def _reject_constant(value):
        raise ValueError("non-standard JSON numeric constant: %s" % value)
    return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)

ENGINE_CONFIG_MAX_RESPONSE_BYTES = 65536
BACKEND_API_MAX_RESPONSE_BYTES = 2 * 1024 * 1024


def _reject_engine_config_redirect(response):
    """Reject redirects for the authenticated engine-config endpoint.

    The endpoint must answer directly; following redirects can move a sensitive
    configuration request to an unexpected origin or hide a proxy/login page.
    """
    status = getattr(response, "status_code", None)
    if isinstance(status, bool) or not isinstance(status, int):
        try:
            response.close()
        finally:
            raise ValueError("engine config response has an invalid HTTP status")
    if 300 <= status < 400:
        location = (getattr(response, "headers", {}) or {}).get("Location")
        try:
            response.close()
        finally:
            raise ValueError("engine config endpoint returned an HTTP redirect" +
                             (" to an unexpected location" if location else ""))
    return True


def _reject_api_redirect(response):
    """Reject every HTTP redirect from the authenticated BOT API.

    API calls must return directly from the configured origin. Redirects are
    disabled at the requests layer as well, so bearer-authenticated requests
    cannot be silently replayed to a login page, proxy, or alternate host.
    """
    status = getattr(response, "status_code", None)
    if isinstance(status, bool) or not isinstance(status, int):
        try:
            response.close()
        finally:
            raise ValueError("BOT API response has an invalid HTTP status")
    if 300 <= status < 400:
        try:
            response.close()
        finally:
            raise ValueError("BOT API returned an HTTP redirect; redirects are not permitted")
    return True


def _validate_api_success_status(response):
    """Require HTTP 200 for successful BOT API responses.

    The BOT API contract returns a JSON document for successful calls. Other
    2xx statuses (notably 202/204) can otherwise be mistaken for completed
    commands with missing result data. Error statuses remain available to the
    caller so structured API errors can still be decoded.
    """
    status = getattr(response, "status_code", None)
    if isinstance(status, bool) or not isinstance(status, int):
        try:
            response.close()
        finally:
            raise ValueError("BOT API response has an invalid HTTP status")
    if 200 <= status < 300 and status != 200:
        try:
            response.close()
        finally:
            raise ValueError("BOT API returned unexpected success status %s; HTTP 200 is required" % status)
    if 100 <= status < 200:
        try:
            response.close()
        finally:
            raise ValueError("BOT API returned an informational HTTP status")
    return True


def _validate_engine_config_content_type(response):
    """Require a JSON media type before parsing the engine-config response."""
    headers = getattr(response, "headers", {}) or {}
    content_type = headers.get("Content-Type", "")
    media_type = str(content_type).split(";", 1)[0].strip().lower()
    if media_type != "application/json" and not media_type.endswith("+json"):
        try:
            response.close()
        finally:
            raise ValueError("engine config response has an unsupported content type")
    return True


def _read_bounded_response(response, max_bytes=ENGINE_CONFIG_MAX_RESPONSE_BYTES, chunk_size=16384):
    """Read a streamed HTTP response with a hard post-decompression byte cap."""
    limit = int(max_bytes)
    label = "engine config" if limit == ENGINE_CONFIG_MAX_RESPONSE_BYTES else "BOT API"
    message = "%s response exceeds the %s-byte limit" % (label, limit)
    try:
        declared = response.headers.get("Content-Length")
        if declared is not None:
            try:
                declared_size = int(declared)
            except (TypeError, ValueError):
                declared_size = None
            if declared_size is not None and declared_size < 0:
                raise ValueError("invalid negative Content-Length")
            if declared_size is not None and declared_size > limit:
                raise ValueError(message)
        chunks = []
        total = 0
        for chunk in response.iter_content(chunk_size=chunk_size):
            if not chunk:
                continue
            total += len(chunk)
            if total > limit:
                raise ValueError(message)
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        response.close()

def validate_backend_base_url(url, allow_http=None):
    """Validate a backend origin before credentials or requests are attached.

    Production requires HTTPS. HTTP is permitted only for an explicit local
    development host, or when GS_ALLOW_HTTP=1 is deliberately enabled.
    User-info, query strings, fragments, malformed ports and ambiguous paths
    are rejected so the bearer token cannot be sent to a surprising URL.
    """
    if not isinstance(url, str) or not url.strip() or len(url) > 2048:
        raise ValueError("BOT url must be a non-empty URL")
    raw = url.strip()
    try:
        parsed = urlparse.urlsplit(raw)
        hostname = parsed.hostname
        port = parsed.port  # Forces malformed/out-of-range ports to raise.
    except (TypeError, ValueError) as exc:
        raise ValueError("BOT url is malformed") from exc
    if parsed.scheme.lower() not in ("https", "http") or not hostname:
        raise ValueError("BOT url must contain an HTTP(S) hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("BOT url must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("BOT url must not contain a query string or fragment")
    if parsed.path not in ("", "/"):
        raise ValueError("BOT url must be an origin without a path")
    local_host = hostname.lower() in ("localhost", "127.0.0.1", "::1")
    permit_http = (os.environ.get("GS_ALLOW_HTTP") == "1") if allow_http is None else bool(allow_http)
    if parsed.scheme.lower() != "https" and not (local_host or permit_http):
        raise ValueError("BOT url must use HTTPS outside explicit local development")
    # Normalize only the trailing slash; preserve host spelling/port otherwise.
    return raw.rstrip("/")


def normalize_backend_urls(urls=None):
    """Return validated BOT origins; omitted URLs resolve the current paired BOT only."""
    if urls is None:
        candidates = connector_backend_urls()
    elif isinstance(urls, str):
        candidates = [urls]
    elif isinstance(urls, (list, tuple)):
        candidates = list(urls)
    else:
        raise ValueError("BOT urls must be a URL or a list of URLs")
    normalized = []
    for candidate in candidates:
        value = validate_backend_base_url(candidate)
        if value not in normalized:
            normalized.append(value)
    if not normalized:
        raise ValueError("at least one BOT Render URL is required")
    return normalized


def discover_wave_authority(force_refresh=False, timeout=(4, 8)):
    """Discover the one active wave from the shared Neon-backed WEB authority.

    All three WEB URLs are compiled into the connector, matching the frontend's
    WEB service list. A response is trusted only when its local WEB identity agrees
    with that URL's expected identity. At least one valid response is required;
    every valid response observed in the same probe must agree on wave, epoch and
    state. An unavailable or contradictory authority fails closed.
    """
    global _WAVE_AUTHORITY_CACHE, _WAVE_AUTHORITY_CACHE_UNTIL
    now_mono = time.monotonic()
    with _WAVE_AUTHORITY_CACHE_LOCK:
        if (not force_refresh and isinstance(_WAVE_AUTHORITY_CACHE, dict)
                and now_mono < _WAVE_AUTHORITY_CACHE_UNTIL):
            return dict(_WAVE_AUTHORITY_CACHE)

    requests = ensure_package("requests", "requests")
    session = requests.Session()
    session.verify = True
    valid = []
    failures = []
    try:
        for index, base_url in enumerate(_DEFAULT_WEB_API_URLS, start=1):
            response = None
            try:
                response = session.get(
                    base_url + "/api/wave/current", timeout=timeout, stream=True,
                    verify=True, allow_redirects=False,
                    headers={"Accept": "application/json", "Cache-Control": "no-cache",
                             "User-Agent": "GoldScalperConnector/" + VERSION})
                _reject_api_redirect(response)
                if response.status_code != 200:
                    failures.append("WEB%d returned HTTP %s" % (index, response.status_code))
                    continue
                content_type = str((getattr(response, "headers", {}) or {}).get("Content-Type", "")).split(";", 1)[0].strip().lower()
                if content_type != "application/json" and not content_type.endswith("+json"):
                    failures.append("WEB%d returned a non-JSON authority response" % index)
                    continue
                payload = strict_json_loads(_read_bounded_response(response, max_bytes=32768))
                if not isinstance(payload, dict) or payload.get("ok") is not True:
                    failures.append("WEB%d returned an invalid authority document" % index)
                    continue
                authority = payload.get("authority")
                local_web = payload.get("local_web")
                if not isinstance(authority, dict) or not isinstance(local_web, dict):
                    failures.append("WEB%d omitted authority identity fields" % index)
                    continue
                wave = authority.get("active_wave")
                epoch = authority.get("epoch")
                state = authority.get("state")
                selected_provider = authority.get("selected_provider")
                provider_revision = authority.get("provider_revision")
                routing_allowed = payload.get("routing_allowed")
                configured_wave = local_web.get("configured_wave")
                service_id = local_web.get("service_id")
                is_active_instance = local_web.get("is_active_wave_instance")
                bot_route = payload.get("bot_route")
                if not isinstance(bot_route, dict):
                    failures.append("WEB%d omitted its paired BOT route" % index)
                    continue
                bot_service_id = bot_route.get("service_id")
                bot_base_url = bot_route.get("base_url")
                try:
                    parsed_bot = urlparse.urlsplit(str(bot_base_url or ""))
                    bot_port = parsed_bot.port
                except ValueError:
                    parsed_bot = None
                    bot_port = None
                if (bot_service_id != "BOT%d" % wave or parsed_bot is None
                        or parsed_bot.scheme != "https" or not parsed_bot.hostname
                        or parsed_bot.username or parsed_bot.password
                        or parsed_bot.query or parsed_bot.fragment
                        or parsed_bot.path not in ("", "/")
                        or (bot_port is not None and not (1 <= bot_port <= 65535))):
                    failures.append("WEB%d supplied an invalid paired BOT route" % index)
                    continue
                if (isinstance(wave, bool) or not isinstance(wave, int) or wave not in (1, 2, 3)
                        or isinstance(epoch, bool) or not isinstance(epoch, int)
                        or epoch < 0 or epoch > 9223372036854775807
                        or state not in ("ACTIVE", "BLOCKED")
                        or selected_provider not in ("connector", "metaapi")
                        or isinstance(provider_revision, bool) or not isinstance(provider_revision, int)
                        or provider_revision < 1 or provider_revision > 9223372036854775807
                        or not isinstance(routing_allowed, bool)
                        or routing_allowed != (state == "ACTIVE")
                        or isinstance(configured_wave, bool) or not isinstance(configured_wave, int)
                        or configured_wave != index
                        or service_id != "WEB%d" % index
                        or not isinstance(is_active_instance, bool)
                        or is_active_instance != (configured_wave == wave)):
                    failures.append("WEB%d failed its wave authority identity/shape check" % index)
                    continue
                valid.append({"active_wave": wave, "epoch": epoch, "state": state,
                              "selected_provider": selected_provider,
                              "provider_revision": provider_revision,
                              "routing_allowed": routing_allowed,
                              "bot_service_id": bot_service_id,
                              "bot_base_url": parsed_bot.scheme + "://" + parsed_bot.netloc,
                              "source_web_id": service_id, "source_web_url": base_url,
                              "observed_at": time.time()})
            except Exception as exc:
                failures.append("WEB%d probe failed: %s" % (index, _safe_diagnostic(exc, limit=180)))
            finally:
                if response is not None:
                    try: response.close()
                    except Exception: pass
    finally:
        try: session.close()
        except Exception: pass

    if not valid:
        detail = "; ".join(failures[:3]) or "no WEB authority response was available"
        raise RuntimeError("shared wave authority could not be verified; connector remains disconnected: " + detail)
    snapshots = {(item["active_wave"], item["epoch"], item["state"], item["routing_allowed"],
                  item["selected_provider"], item["provider_revision"],
                  item["bot_service_id"], item["bot_base_url"]) for item in valid}
    if len(snapshots) != 1:
        raise RuntimeError("WEB services returned conflicting wave authority snapshots; connector remains disconnected")
    result = dict(valid[0])
    result["verified_web_count"] = len(valid)
    result["unavailable_web_count"] = len(_DEFAULT_WEB_API_URLS) - len(valid)
    with _WAVE_AUTHORITY_CACHE_LOCK:
        _WAVE_AUTHORITY_CACHE = dict(result)
        _WAVE_AUTHORITY_CACHE_UNTIL = time.monotonic() + _WAVE_AUTHORITY_CACHE_SECONDS
    return result


_CONNECTOR_AUTHORITY_FENCE_LOCK = threading.RLock()
_CONNECTOR_AUTHORITY_FENCE = None

def require_connector_execution_authority(expected_wave=None):
    """Fresh, fail-closed provider gate for every centrally authorized MT5 send.

    This deliberately bypasses the two-second discovery cache. The Connector is
    allowed to submit only while the shared WEB authority is ACTIVE, routes are
    enabled, and Windows Connector is the selected provider for the exact paired
    wave. A process-local monotonic fence also rejects authority rollback.
    """
    global _CONNECTOR_AUTHORITY_FENCE
    snapshot = discover_wave_authority(force_refresh=True)
    if not isinstance(snapshot, dict):
        raise PermissionError("shared provider authority is unavailable; MT5 execution fenced")
    wave = snapshot.get("active_wave")
    epoch = snapshot.get("epoch")
    revision = snapshot.get("provider_revision")
    if (snapshot.get("state") != "ACTIVE"
            or snapshot.get("routing_allowed") is not True
            or snapshot.get("selected_provider") != "connector"):
        raise PermissionError("Windows Connector is not the active execution authority; MT5 execution fenced")
    if (isinstance(wave, bool) or not isinstance(wave, int) or wave not in (1, 2, 3)
            or isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
            or isinstance(revision, bool) or not isinstance(revision, int) or revision < 1):
        raise PermissionError("shared provider authority identity is malformed; MT5 execution fenced")
    if expected_wave is not None:
        try:
            expected = int(expected_wave)
        except (TypeError, ValueError, OverflowError):
            raise PermissionError("Connector paired wave identity is invalid; MT5 execution fenced")
        if expected not in (1, 2, 3) or wave != expected:
            raise PermissionError("shared active wave does not match this Connector process; MT5 execution fenced")
    with _CONNECTOR_AUTHORITY_FENCE_LOCK:
        previous = _CONNECTOR_AUTHORITY_FENCE
        if isinstance(previous, dict):
            previous_epoch = int(previous.get("epoch", -1))
            previous_revision = int(previous.get("provider_revision", -1))
            if epoch < previous_epoch or (epoch == previous_epoch and revision < previous_revision):
                raise PermissionError("shared provider authority revision moved backwards; MT5 execution fenced")
        _CONNECTOR_AUTHORITY_FENCE = {"active_wave": wave, "epoch": epoch,
                                      "provider_revision": revision,
                                      "selected_provider": "connector"}
    return dict(snapshot)


def connector_wave_id(config=None, allow_authority_change=False):
    """Return active wave from WEB; stale persisted pairings fail closed by default."""
    config = config if isinstance(config, dict) else {}
    snapshot = discover_wave_authority()
    if snapshot.get("state") != "ACTIVE" or snapshot.get("routing_allowed") is not True:
        raise RuntimeError("shared wave authority is BLOCKED; connector will not contact a BOT")
    if snapshot.get("selected_provider") != "connector":
        raise RuntimeError("MetaApi is the authoritative execution provider; Windows Connector execution is fenced off")
    wave = snapshot["active_wave"]
    saved_wave = config.get("wave_id")
    saved_wave_matches = (not isinstance(saved_wave, bool) and saved_wave in (None, "", wave, str(wave)))
    if not saved_wave_matches and not allow_authority_change:
        raise RuntimeError("shared wave changed; connector must complete automatic pairing recovery before BOT work")
    return wave


def connector_backend_urls(config=None, allow_authority_change=False):
    """Discover the active wave and return only the paired BOT URL from WEB authority."""
    config = config if isinstance(config, dict) else {}
    snapshot = discover_wave_authority()
    if snapshot.get("state") != "ACTIVE" or snapshot.get("routing_allowed") is not True:
        raise RuntimeError("shared wave authority is BLOCKED; connector will not contact a BOT")
    if snapshot.get("selected_provider") != "connector":
        raise RuntimeError("MetaApi is the authoritative execution provider; Windows Connector BOT routing is disabled")
    wave = snapshot["active_wave"]
    selected = str(snapshot.get("bot_base_url") or "").strip().rstrip("/")
    expected_service = "BOT%d" % wave
    if not selected or snapshot.get("bot_service_id") != expected_service:
        raise RuntimeError("shared WEB authority did not provide the active paired BOT endpoint")
    saved_url = str(config.get("url") or "").strip().rstrip("/")
    saved_wave = config.get("wave_id")
    saved_wave_matches = (not isinstance(saved_wave, bool) and saved_wave in (None, "", wave, str(wave)))
    pairing_changed = bool((saved_url and saved_url != selected) or not saved_wave_matches)
    if pairing_changed and not allow_authority_change:
        raise RuntimeError("shared wave changed; connector must complete automatic pairing recovery before BOT work")
    if pairing_changed:
        log.info("shared wave authority selected BOT%d; automatic pairing recovery is required", wave)
    return normalize_backend_urls([selected])


def _is_safe_connect_failure(exc):
    """Classify connection-establishment failures for diagnostics only; never fail over to another BOT.

    Read/response failures are deliberately excluded because the BOT may already
    have processed a state-changing request. Such requests stay on the original
    endpoint and are retried by the existing durable operation supervisor.
    """
    seen, stack = set(), [exc]
    safe_names = {"ConnectTimeout", "ConnectTimeoutError", "NewConnectionError", "NameResolutionError"}
    while stack:
        item = stack.pop()
        if item is None or id(item) in seen:
            continue
        seen.add(id(item))
        name = type(item).__name__
        if name in safe_names:
            return True
        for attr in ("reason", "__cause__", "__context__"):
            try:
                child = getattr(item, attr, None)
            except Exception:
                child = None
            if child is not None:
                stack.append(child)
        try:
            stack.extend(x for x in getattr(item, "args", ()) if isinstance(x, BaseException))
        except Exception:
            pass
    return False


def _normalize_backend_timeout(timeout):
    """Validate requests timeouts before opening a network connection.

    A scalar retains the connector's established (5, read_timeout) behavior.
    A two-item tuple is passed through after strict finite-positive validation.
    """
    def _valid(value):
        return (not isinstance(value, bool) and isinstance(value, (int, float))
                and math.isfinite(float(value)) and float(value) > 0)
    if isinstance(timeout, tuple):
        if len(timeout) != 2 or not all(_valid(value) for value in timeout):
            raise ValueError("BOT API timeout must be a pair of finite positive numbers")
        return (float(timeout[0]), float(timeout[1]))
    if not _valid(timeout):
        raise ValueError("BOT API timeout must be a finite positive number")
    return (5, float(timeout))


def _validate_backend_api_path(path):
    """Require an origin-relative BOT API path; never allow URL/host override."""
    if not isinstance(path, str) or not path:
        raise ValueError("BOT API path must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path) or "\\" in path:
        raise ValueError("BOT API path contains forbidden characters")
    parsed = urlparse.urlsplit(path)
    if (not path.startswith("/api/") or path.startswith("//")
            or parsed.scheme or parsed.netloc or parsed.fragment):
        raise ValueError("BOT API path must be an origin-relative /api/ path without a fragment")
    # Reject malformed escapes and encoded path separators/control characters.
    # These can be interpreted differently by proxies and application servers.
    if re.search(r"%(?![0-9A-Fa-f]{2})", path):
        raise ValueError("BOT API path contains a malformed percent escape")
    decoded_path = urlparse.unquote(parsed.path)
    if ("\\" in decoded_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded_path)
            or re.search(r"%(?:2f|5c|0[0-9a-f]|1[0-9a-f]|7f)", parsed.path, re.IGNORECASE)
            or any(segment in (".", "..") for segment in decoded_path.split("/"))):
        raise ValueError("BOT API path contains an encoded separator, control character, or dot segment")
    return path


class BackendClient:
    def __init__(self, url, token=None, expected_wave=None):
        requests = ensure_package("requests", "requests")
        self.urls = normalize_backend_urls(url)
        if len(self.urls) != 1:
            raise RuntimeError("connector refuses a multi-wave BOT endpoint pool")
        self.expected_wave = int(expected_wave if expected_wave is not None else connector_wave_id())
        self._authority_probe = discover_wave_authority
        authority = self._authority_probe()
        authority_url = str(authority.get("bot_base_url") or "").rstrip("/")
        authority_service = authority.get("bot_service_id")
        if (self.expected_wave not in (1, 2, 3)
                or authority.get("active_wave") != self.expected_wave
                or authority_service != "BOT%d" % self.expected_wave
                or not authority_url or self.urls[0] != authority_url):
            raise RuntimeError("connector BOT endpoint does not match the paired BOT route from shared WEB authority")
        self._paired_bot_url = authority_url
        self._wave_identity_verified = False
        self.url, self.token, self.s = self.urls[0], token, requests.Session()
        self._requests = requests
        # Requests verifies TLS certificates by default; make the security
        # requirement explicit so later session configuration cannot weaken it.
        self.s.verify = True
        self._request_lock = threading.RLock()
        self._endpoint_cooldowns = {}
        # Retry connection establishment only against this same paired origin. Do not replay a request
        # after a response may have been processed; the outer supervisor retries
        # the durable/idempotent operation with its own backoff.
        try:
            from requests.adapters import HTTPAdapter
            from urllib3.util.retry import Retry
            retry = Retry(total=4, connect=4, read=0, status=0, backoff_factor=0.6,
                          allowed_methods=frozenset(["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"]))
            adapter = HTTPAdapter(max_retries=retry, pool_connections=8, pool_maxsize=16)
            self.s.mount("https://", adapter)
            self.s.mount("http://", adapter)
        except Exception as exc:
            log.warning("HTTP connection retry adapter unavailable; supervisor retry remains active: %s", _safe_diagnostic(exc))

    def _verify_wave_identity(self):
        """Verify current shared authority and selected BOT before every API operation."""
        authority_probe = getattr(self, "_authority_probe", discover_wave_authority)
        authority = authority_probe()
        if authority.get("state") != "ACTIVE" or authority.get("routing_allowed") is not True:
            raise RuntimeError("shared wave authority is BLOCKED; BOT requests are paused")
        expected_wave = int(self.expected_wave)
        if int(authority.get("active_wave") or 0) != expected_wave:
            raise RuntimeError("shared wave changed; connector will not operate against a mismatched BOT")
        expected_service = "BOT%d" % expected_wave
        expected_url = str(authority.get("bot_base_url") or "").rstrip("/")
        if (authority.get("bot_service_id") != expected_service or not expected_url
                or getattr(self, "_paired_bot_url", None) != expected_url
                or getattr(self, "url", None) != expected_url
                or getattr(self, "urls", None) != [expected_url]):
            raise RuntimeError("connector BOT endpoint no longer matches the paired route from shared WEB authority")
        if getattr(self, "_wave_identity_verified", False):
            return True
        response = self.s.get(expected_url + "/api/v1/wave/identity", timeout=(5, 10),
                              verify=True, allow_redirects=False, stream=True,
                              headers={"Accept": "application/json", "User-Agent": "GoldScalperConnector/" + VERSION})
        try:
            _reject_api_redirect(response)
            if response.status_code != 200:
                raise RuntimeError("paired BOT wave identity probe did not return HTTP 200")
            data = strict_json_loads(_read_bounded_response(response, max_bytes=32768))
            expected_service = "BOT%d" % expected_wave
            if (not isinstance(data, dict) or data.get("ok") is not True
                    or data.get("ready") is not True or data.get("identity_ok") is not True
                    or data.get("database_ready") is not True
                    or data.get("service") != "BOT"
                    or data.get("service_id") != expected_service
                    or data.get("expected_service_id") != expected_service
                    or data.get("configured_wave") != expected_wave):
                raise RuntimeError("BOT identity does not match the automatically discovered Wave %d; connection refused" % expected_wave)
            self._wave_identity_verified = True
            return True
        finally:
            try: response.close()
            except Exception: pass

    def call(self, method, path, body=None, timeout=15):
        """Send one operation only to the immutable, authority-paired BOT.

        Connection retries are handled by the HTTP adapter against this same
        origin. This method never rotates, falls back, or replays an operation
        against another wave's BOT.
        """
        path = _validate_backend_api_path(path)
        expected_wave = int(self.expected_wave)
        if expected_wave not in (1, 2, 3):
            raise RuntimeError("connector has no valid automatically discovered wave")
        expected_url = str(getattr(self, "_paired_bot_url", "") or "").rstrip("/")
        with self._request_lock:
            # Revalidate the entire endpoint against the current shared WEB
            # authority on every operation; the BOT host is never inferred from
            # a stale compiled-in wave mapping.
            if (not expected_url or getattr(self, "url", None) != expected_url
                    or getattr(self, "urls", None) != [expected_url]):
                raise RuntimeError("connector endpoint changed; refusing cross-wave BOT routing")
            # Authority is checked before every operation. The BOT identity probe
            # is cached only after a successful match to this exact paired origin.
            self._verify_wave_identity()
            h = {"Content-Type": "application/json", "User-Agent": "GoldScalperConnector/" + VERSION}
            if self.token:
                h["Authorization"] = "Bearer " + self.token
            request_timeout = _normalize_backend_timeout(timeout)
            is_engine_config = path == "/api/v1/engine/config"
            request_module = getattr(self, "_requests", None) or ensure_package("requests", "requests")
            response = self.s.request(
                method, expected_url + path, json=body, headers=h,
                timeout=request_timeout, stream=True, verify=True,
                allow_redirects=False)
        # Always release the response, including JSON decode errors, structured
        # API errors, and validation failures. Engine-config reads are bounded too.
        try:
            if not is_engine_config:
                try:
                    _reject_api_redirect(response)
                    _validate_api_success_status(response)
                except ValueError as exc:
                    raise RuntimeError("BOT API response rejected: %s" % str(exc)) from exc
            if is_engine_config:
                try:
                    _reject_engine_config_redirect(response)
                    _validate_api_success_status(response)
                    _validate_engine_config_content_type(response)
                    raw_body = _read_bounded_response(response)
                    data = strict_json_loads(raw_body)
                except (ValueError, TypeError) as exc:
                    raise RuntimeError("BOT engine config response rejected: %s" % str(exc)) from exc
            else:
                raw_body = _read_bounded_response(response, max_bytes=BACKEND_API_MAX_RESPONSE_BYTES)
                try:
                    data = json.loads(raw_body.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    data = {"raw": raw_body[:200].decode("utf-8", errors="replace")}
            if response.status_code >= 400:
                raise ApiError(response.status_code, data)
            return data
        finally:
            try:
                response.close()
            except Exception as exc:
                log.debug("BOT API response close failed: %s", _safe_diagnostic(exc))


def validate_tick_batch_ack(response, message_id, first_sequence, last_sequence, tick_count):
    """Reject ambiguous/malformed HTTP-200 responses before durable outbox deletion.

    The server's compact idempotent replay acknowledgement intentionally omits
    fields that are only returned on first acceptance; both forms must prove the
    same stable message identity and final sequence.
    """
    if not isinstance(response, dict) or response.get("accepted") is not True:
        raise RuntimeError("BOT tick acknowledgement is missing accepted=true")
    if str(response.get("message_id") or "") != str(message_id):
        raise RuntimeError("BOT tick acknowledgement message ID does not match the submitted batch")
    try:
        acknowledged_last = int(response.get("last_tick_sequence"))
    except (TypeError, ValueError):
        raise RuntimeError("BOT tick acknowledgement has no valid last sequence")
    if acknowledged_last != int(last_sequence):
        raise RuntimeError("BOT tick acknowledgement sequence does not match the submitted batch")
    if response.get("idempotent") is True:
        return True
    if response.get("idempotent") is not False:
        raise RuntimeError("BOT tick acknowledgement is missing a valid idempotency flag")
    try:
        acknowledged_first = int(response.get("first_tick_sequence"))
        acknowledged_count = int(response.get("tick_count"))
    except (TypeError, ValueError):
        raise RuntimeError("BOT tick acknowledgement is missing batch range metadata")
    if acknowledged_first != int(first_sequence) or acknowledged_count != int(tick_count):
        raise RuntimeError("BOT tick acknowledgement batch range does not match the submitted batch")
    if response.get("shadow_only") is not True or response.get("shadow_job_queued") is not True:
        raise RuntimeError("BOT did not confirm durable shadow-job queuing")
    if response.get("entry_authorized") is not False or response.get("broker_actions_created") is not False:
        raise RuntimeError("BOT tick acknowledgement violates the shadow-only bridge contract")
    return True


def build_broker_margin_evidence(broker, symbol, side, price, candidate_volumes, observed_at=None):
    """Calculate bounded, broker-authoritative margin evidence for central planning.

    This is an evidence adapter only: it never opens, modifies, or closes a trade.
    The caller must provide the exact candidate volumes requested for evaluation;
    this function deliberately does not guess leverage or invent volume candidates.
    """
    symbol = str(symbol or "").strip()
    side = str(side or "").upper()
    if not symbol or side not in ("BUY", "SELL"):
        raise ValueError("valid symbol and BUY/SELL side are required")
    try:
        price = float(price)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("margin quote price must be finite and positive")
    if not math.isfinite(price) or price <= 0:
        raise ValueError("margin quote price must be finite and positive")
    if not isinstance(candidate_volumes, (list, tuple)) or not candidate_volumes:
        raise ValueError("at least one candidate volume is required")
    if len(candidate_volumes) > 64:
        raise ValueError("candidate volume request exceeds the 64-volume safety bound")
    if observed_at is None:
        observed_at = time.time()
    try:
        observed_at = float(observed_at)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("margin evidence timestamp must be finite and positive")
    if not math.isfinite(observed_at) or observed_at <= 0:
        raise ValueError("margin evidence timestamp must be finite and positive")

    normalized = []
    seen = set()
    for raw in candidate_volumes:
        if isinstance(raw, bool):
            raise ValueError("candidate volumes must be finite positive numbers")
        try:
            volume = float(raw)
        except (TypeError, ValueError, OverflowError):
            raise ValueError("candidate volumes must be finite positive numbers")
        if not math.isfinite(volume) or volume <= 0:
            raise ValueError("candidate volumes must be finite positive numbers")
        key = format(volume, ".8f").rstrip("0").rstrip(".")
        if key in seen:
            raise ValueError("candidate volumes must be unique")
        seen.add(key)
        normalized.append((volume, key))

    quotes = {}
    for volume, key in normalized:
        required = broker.margin_required(symbol, side, volume, price)
        if isinstance(required, bool):
            raise RuntimeError("broker returned an invalid margin requirement")
        try:
            required = float(required)
        except (TypeError, ValueError, OverflowError):
            raise RuntimeError("broker returned an invalid margin requirement")
        if not math.isfinite(required) or required < 0:
            raise RuntimeError("broker returned an invalid margin requirement")
        quotes[key] = required

    return {
        "schema": "gold_scalper_broker_margin_evidence_v1",
        "symbol": symbol,
        "side": side,
        "price": price,
        "observed_at": observed_at,
        "margin_required_by_volume": quotes,
        "broker_calculated": True,
        "entry_authorized": False,
        "broker_action_created": False,
    }


class CentralBridgeTransport:
    """Authenticated outbound-only transport for the central BOT bridge.

    This class deliberately does not run strategy or execute broker actions. It
    only sends broker snapshots, fetches centrally authorised action records, and
    reports execution outcomes from the MT5 adapter layer.
    """
    def __init__(self, api_client, worker_id, state_store):
        self.client = api_client
        self.worker_id = str(worker_id or "")
        self.store = state_store
        if not self.worker_id:
            raise ValueError("worker_id is required for central bridge transport")

    def _next_sequence(self, account_id, kind):
        # One monotonic sequence per account across every bridge message kind.
        key = "central_bridge_seq:%s" % account_id
        current = int(self.store.kv_get(key, 0) or 0) + 1
        self.store.kv_set(key, current)
        return current

    def send_snapshot(self, account_id, lease_id, kind, payload, timeout=12):
        if kind not in ("account_snapshot", "market_snapshot", "connector_health", "position_snapshot", "trade_history_snapshot", "strategy_state_snapshot"):
            raise ValueError("unsupported snapshot kind")
        msg = central_bridge_envelope(kind, self.worker_id, str(account_id), str(lease_id),
                                      self._next_sequence(account_id, kind), payload)
        return self.client.call("POST", "/api/v1/workers/bridge/snapshots", msg, timeout=timeout)

    def send_tick_batch(self, account_id, lease_id, payload, message_id, timeout=8):
        """Send one durable tick batch and require an exact server acknowledgement."""
        ticks = payload.get("ticks") if isinstance(payload, dict) else None
        if not isinstance(ticks, list) or not ticks:
            raise ValueError("tick batch must contain a non-empty ticks list")
        try:
            first = int(ticks[0]["tick_sequence"])
            last = int(ticks[-1]["tick_sequence"])
            count = len(ticks)
        except (KeyError, TypeError, ValueError, IndexError):
            raise ValueError("tick batch sequence metadata is invalid")
        if first < 1 or last < first or last - first + 1 != count:
            raise ValueError("tick batch sequence range is invalid")
        msg = central_bridge_envelope("tick_batch", self.worker_id, str(account_id), str(lease_id),
                                      self._next_sequence(account_id, "tick_batch"), payload,
                                      message_id=message_id)
        response = self.client.call("POST", "/api/v1/workers/bridge/ticks", msg, timeout=timeout)
        validate_tick_batch_ack(response, str(message_id), first, last, count)
        return response

    def poll_margin_requests(self, account_id, lease_id, timeout=10):
        """Fetch short-lived broker-margin evidence requests for this exact lease."""
        account_id, lease_id = str(account_id), str(lease_id)
        query = urlparse.urlencode({"account_id": account_id, "lease_id": lease_id})
        response = self.client.call("GET", "/api/v1/workers/bridge/margin-requests?" + query, timeout=timeout)
        if not isinstance(response, dict):
            raise RuntimeError("BOT returned an invalid margin-request response")
        try:
            server_time = float(response.get("server_time"))
        except (TypeError, ValueError, OverflowError):
            raise RuntimeError("BOT margin-request response has an invalid server timestamp")
        if not math.isfinite(server_time) or server_time <= 0 or response.get("batch_limit") != 16:
            raise RuntimeError("BOT margin-request response metadata is invalid")
        if response.get("entry_authorized") is not False or response.get("broker_actions_created") is not False:
            raise RuntimeError("BOT margin-request response violates the evidence-only contract")
        rows = response.get("requests")
        if not isinstance(rows, list) or len(rows) > 16:
            raise RuntimeError("BOT returned an invalid margin-request batch")
        seen = set()
        for row in rows:
            if not isinstance(row, dict):
                raise RuntimeError("BOT returned a malformed margin request")
            rid = row.get("request_id")
            if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{16,128}", rid) or rid in seen:
                raise RuntimeError("BOT returned a missing or duplicate margin request ID")
            seen.add(rid)
            if (row.get("account_id") != account_id or row.get("worker_id") != self.worker_id
                    or row.get("lease_id") != lease_id):
                raise RuntimeError("BOT returned a margin request for a different worker/account/lease")
            symbol = row.get("symbol")
            if not isinstance(symbol, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", symbol):
                raise RuntimeError("BOT returned a margin request with an invalid symbol")
            if row.get("side") not in ("BUY", "SELL"):
                raise RuntimeError("BOT returned a margin request with an invalid side")
            price = row.get("price")
            if isinstance(price, bool) or not isinstance(price, (int, float)) or not math.isfinite(float(price)) or float(price) <= 0:
                raise RuntimeError("BOT returned a margin request with an invalid quote")
            requested_at, expires_at = row.get("requested_at"), row.get("expires_at")
            if any(isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(float(x)) for x in (requested_at, expires_at)):
                raise RuntimeError("BOT returned a margin request with invalid validity timestamps")
            if float(requested_at) > server_time + 5 or float(expires_at) <= server_time or float(expires_at) - float(requested_at) > 60:
                raise RuntimeError("BOT returned a stale or invalid margin request")
            volumes = row.get("candidate_volumes")
            if not isinstance(volumes, list) or not volumes or len(volumes) > 64:
                raise RuntimeError("BOT returned an invalid candidate-volume set")
            normalized, keys = [], set()
            for value in volumes:
                if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) or float(value) <= 0:
                    raise RuntimeError("BOT returned an invalid candidate volume")
                key = format(float(value), ".8f").rstrip("0").rstrip(".")
                if key in keys:
                    raise RuntimeError("BOT returned duplicate candidate volumes")
                keys.add(key); normalized.append(float(key))
            canonical = {"request_id": rid, "account_id": account_id, "worker_id": self.worker_id,
                         "lease_id": lease_id, "symbol": symbol, "side": row["side"],
                         "price": float(price), "candidate_volumes": normalized,
                         "requested_at": float(requested_at), "expires_at": float(expires_at)}
            wire = json.dumps(canonical, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            digest = hashlib.sha256(wire).hexdigest()
            supplied = row.get("request_sha256")
            if not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied) or not hmac.compare_digest(digest, supplied):
                raise RuntimeError("BOT margin request failed canonical fingerprint verification")
            row["candidate_volumes"] = normalized
        return rows, server_time

    def submit_margin_result(self, account_id, lease_id, request_id, request_sha256, evidence, timeout=12):
        """Submit broker-calculated evidence; this endpoint cannot authorize trading."""
        payload = {"account_id": str(account_id), "lease_id": str(lease_id),
                   "request_id": str(request_id), "request_sha256": str(request_sha256),
                   "evidence": evidence}
        response = self.client.call("POST", "/api/v1/workers/bridge/margin-results", payload, timeout=timeout)
        if (not isinstance(response, dict) or response.get("accepted") is not True
                or response.get("request_id") != str(request_id)
                or response.get("entry_authorized") is not False
                or response.get("broker_action_created") is not False):
            raise RuntimeError("BOT did not acknowledge the margin evidence under the evidence-only contract")
        return response

    def poll_actions(self, account_id, lease_id, timeout=10):
        query = urlparse.urlencode({"account_id": str(account_id), "lease_id": str(lease_id)})
        response = self.client.call("GET", "/api/v1/workers/bridge/actions?" + query, timeout=timeout)
        actions = response.get("actions") if isinstance(response, dict) else None
        if not isinstance(actions, list) or len(actions) > 50:
            raise RuntimeError("BOT returned an invalid bridge action batch")
        # TASK 57: require explicit bounded-batch metadata and a finite server
        # timestamp. A malformed response must fail closed before staging.
        try:
            server_time = float(response.get("server_time"))
        except (TypeError, ValueError, OverflowError):
            raise RuntimeError("BOT action response has an invalid server timestamp")
        if not math.isfinite(server_time) or server_time <= 0:
            raise RuntimeError("BOT action response has an invalid server timestamp")
        if response.get("batch_limit") != 50:
            raise RuntimeError("BOT action response is missing the expected batch limit")
        # Fence every returned record to this exact worker/account/lease before
        # any action reaches the durable stager.  The server query is scoped too,
        # but the connector independently verifies the response boundary.
        seen_ids = set()
        for action in actions:
            if not isinstance(action, dict):
                raise RuntimeError("BOT returned a malformed bridge action record")
            action_id = str(action.get("id") or "")
            if not action_id or len(action_id) > 128 or action_id in seen_ids:
                raise RuntimeError("BOT returned a missing or duplicate bridge action id")
            seen_ids.add(action_id)
            if str(action.get("account_id") or "") != str(account_id):
                raise RuntimeError("BOT returned a bridge action for a different account")
            if str(action.get("lease_id") or "") != str(lease_id):
                raise RuntimeError("BOT returned a bridge action for a different lease")
            if str(action.get("worker_id") or "") != self.worker_id:
                raise RuntimeError("BOT returned a bridge action for a different worker")
            payload = action.get("payload")
            if not isinstance(payload, dict):
                raise RuntimeError("BOT returned a bridge action with a non-object payload")
            try:
                payload_wire = json.dumps(payload, separators=(",", ":"),
                                          ensure_ascii=False, allow_nan=False).encode("utf-8")
            except (TypeError, ValueError, UnicodeError):
                raise RuntimeError("BOT returned a bridge action with an invalid JSON payload")
            if len(payload_wire) > 16384:
                raise RuntimeError("BOT returned a bridge action payload exceeding the 16 KiB limit")
            # TASK 66: validate expiry against the BOT server timestamp, not
            # the Windows host clock, which may be behind or ahead.
            try:
                expires_at = float(action.get("expires_at"))
            except (TypeError, ValueError, OverflowError):
                raise RuntimeError("BOT returned a bridge action with an invalid expiry")
            if not math.isfinite(expires_at) or expires_at <= server_time:
                raise RuntimeError("BOT returned an expired bridge action")
            # TASK 62: verify the action body against the immutable server-side
            # execution-intent digest before it can reach the durable stager.
            supplied_digest = action.get("payload_sha256")
            if not isinstance(supplied_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied_digest):
                raise RuntimeError("BOT action is missing a valid immutable payload digest")
            canonical_payload = json.dumps(payload, separators=(",", ":"), sort_keys=True,
                                           ensure_ascii=False, allow_nan=False).encode("utf-8")
            actual_digest = hashlib.sha256(canonical_payload).hexdigest()
            if not hmac.compare_digest(actual_digest, supplied_digest):
                raise RuntimeError("BOT action payload failed immutable digest verification")
        return actions

    def report_action_result(self, account_id, lease_id, action_id, status, result=None, timeout=12):
        # TASK 5.14.3.70: validate caller values before coercion, sequence
        # allocation, or network I/O. Invalid results must not be silently
        # converted into a different action identity/status or empty payload.
        if not isinstance(action_id, str) or not action_id.strip() or len(action_id) > 200:
            raise ValueError("bridge action result requires a valid string action_id")
        if not isinstance(status, str) or not status.strip() or len(status) > 64:
            raise ValueError("bridge action result requires a valid string status")
        if result is not None and not isinstance(result, dict):
            raise ValueError("bridge action result payload must be an object")
        if not isinstance(account_id, str) or not account_id.strip():
            raise ValueError("bridge action result requires a valid account_id")
        if not isinstance(lease_id, str) or not lease_id.strip():
            raise ValueError("bridge action result requires a valid lease_id")
        msg = central_bridge_envelope("action_result", self.worker_id, account_id, lease_id,
                                      self._next_sequence(account_id, "action_result"),
                                      {"action_id": action_id.strip(), "status": status.strip(),
                                       "result": result if result is not None else {}})
        response = self.client.call("POST", "/api/v1/workers/bridge/actions/result", msg, timeout=timeout)
        validate_bridge_action_result_ack(response, action_id.strip(), status.strip().lower())
        return response
    def report_reconciliation(self, account_id, lease_id, report, timeout=12):
        """Deliver saved broker evidence only; never issues or authorizes a broker action."""
        if not isinstance(report, dict):
            raise ValueError("reconciliation report must be an object")
        required=("action_id","fingerprint","account_id","lease_id","evidence_hash","state","evidence")
        if any(k not in report for k in required):
            raise ValueError("reconciliation report is incomplete")
        if str(report["account_id"]) != str(account_id) or str(report["lease_id"]) != str(lease_id):
            raise ValueError("reconciliation report belongs to a different account or lease")
        payload={k:report[k] for k in required}
        delivery_identity=self.store.get_or_create_central_reconciliation_delivery_identity(
            str(report["action_id"]),str(report["evidence_hash"]),str(account_id))
        msg=central_bridge_envelope("reconciliation_result",self.worker_id,str(account_id),str(lease_id),
                                    delivery_identity["sequence"],payload,
                                    message_id=delivery_identity["message_id"])
        response=self.client.call("POST","/api/v1/workers/bridge/reconciliation",msg,timeout=timeout)
        if (not isinstance(response,dict) or response.get("accepted") is not True
                or str(response.get("action_id") or "") != str(report["action_id"])
                or str(response.get("evidence_hash") or "") != str(report["evidence_hash"])
                or response.get("message_id") != delivery_identity["message_id"]
                or isinstance(response.get("sequence"), bool)
                or response.get("sequence") != delivery_identity["sequence"]
                or response.get("server_verified") is not False
                or response.get("trade_confirmation") is not False
                or not isinstance(response.get("idempotent"), bool)):
            raise RuntimeError("BOT reconciliation acknowledgement does not match the submitted evidence or safety contract")
        return response

    def report_recovery(self, account_id, current_lease_id, records, timeout=12):
        """Report old connector journal identities under the currently assigned lease.

        No broker command is sent and no journal record is cleared by this call.
        """
        # TASK 5.14.3.52: validate every local journal identity before creating
        # an envelope or consuming a durable recovery_snapshot sequence. Never
        # silently skip malformed rows or truncate a page at the transport edge.
        safe = validate_recovery_records_for_transport(records)
        # TASK 5.14.3.44: the BOT independently fences this ordered stream
        # per worker/account/lease/kind before importing any recovery evidence.
        # TASK 5.14.3.53: bind the submitted ordered page to its deterministic digest.
        page_fingerprint = recovery_page_fingerprint(safe)
        msg = central_bridge_envelope("recovery_snapshot", self.worker_id, str(account_id),
                                      str(current_lease_id), self._next_sequence(account_id,"recovery_snapshot"),
                                      {"records":safe,"records_fingerprint":page_fingerprint,
                                       "observed_at":time.time()})
        response = self.client.call("POST", "/api/v1/workers/bridge/recovery", msg, timeout=timeout)
        validate_recovery_ack(response, msg)
        # TASK 5.14.3.48: carry the exact submitted envelope identity to the
        # persistent journal commit boundary. This private local field is never
        # sent to BOT and is excluded from the persisted server acknowledgement.
        response["_submitted_message_identity"] = {
            field: msg[field] for field in
            ("message_id", "worker_id", "account_id", "lease_id", "kind", "sequence")
        }
        return response


class CentralTickPublisher(threading.Thread):
    """Durable, asynchronous publisher of the exact tick observations consumed locally.

    Capture is called after AccountEngine.step(); network I/O occurs on this daemon
    thread, never on the entry-evaluation thread. Unacknowledged rows remain on disk.
    """
    def __init__(self, bridge, store, account_id, lease_id, symbol):
        super().__init__(daemon=True, name="tick-publisher-" + str(account_id)[:6])
        self.bridge, self.store = bridge, store
        self.account_id, self.lease_id, self.symbol = str(account_id), str(lease_id), str(symbol)
        scope = "%s:%s" % (self.account_id, self.lease_id)
        self.stream_id = str(store.kv_get("central_tick_stream:" + scope) or "")
        if not self.stream_id:
            self.stream_id = uuid.uuid4().hex
            store.kv_set("central_tick_stream:" + scope, self.stream_id)
        self.last_key = store.kv_get("central_tick_last:" + scope)
        self.next_seq = int(store.kv_get("central_tick_seq:" + scope, 0) or 0)
        self.stop_evt = threading.Event()
        self.last_error = None
        self.last_capture_at = float(store.kv_get("central_tick_last_capture_at:" + scope, 0.0) or 0.0)
        self.last_engine_tick_at = float(store.kv_get("central_tick_last_engine_tick_at:" + scope, 0.0) or 0.0)
        self.last_ack_at = float(store.kv_get("central_tick_last_ack_at:" + scope, 0.0) or 0.0)
        self.last_acked_sequence = int(store.kv_get("central_tick_last_acked_sequence:" + scope, 0) or 0)
        with store.lock:
            store.c.execute("""DELETE FROM central_tick_outbox WHERE account_id=? AND lease_id=?
                              AND stream_id<>?""", (self.account_id, self.lease_id, self.stream_id))
            store.c.commit()

    def capture(self, engine):
        ticks = getattr(engine, "ticks", None)
        if not ticks:
            return False
        tick = dict(ticks[-1])
        try:
            ts, bid, ask = float(tick["ts"]), float(tick["bid"]), float(tick["ask"])
            minute_utc = int(getattr(engine, "_entry_minute_utc", int(ts // 60)))
            minute_open = float(getattr(engine, "entry_candle_open", 0.0) or 0.0)
            if not (math.isfinite(ts) and math.isfinite(bid) and math.isfinite(ask) and
                    math.isfinite(minute_open) and ts > 0 and bid > 0 and ask >= bid and minute_open > 0):
                return False
            key = [ts, bid, ask]
            if key == self.last_key:
                return False
            seq = self.next_seq + 1
            # Shadow-only calculation after AccountEngine.step() has completed.
            # It uses the exact engine deque and UTC minute anchor for this tick;
            # no entry gate, broker call, or network operation is added here.
            local_side, local_confidence = momentum_signal(list(ticks), minute_open)
            row = {"tick_sequence": seq, "ts": ts, "bid": bid, "ask": ask,
                   "minute_utc": minute_utc, "minute_open": minute_open,
                   "local_shadow": {"signal": str(local_side), "confidence": float(local_confidence),
                                    "tick_window_count": min(20, len(ticks)), "minute_open": minute_open}}
            scope = "%s:%s" % (self.account_id, self.lease_id)
            with self.store.lock:
                self.store.c.execute("BEGIN IMMEDIATE")
                self.store.c.execute("""INSERT INTO central_tick_outbox
                    (account_id,lease_id,stream_id,tick_sequence,symbol,tick_json,created_at)
                    VALUES(?,?,?,?,?,?,?)""", (self.account_id,self.lease_id,self.stream_id,seq,
                    self.symbol,json.dumps(row,separators=(",",":"),allow_nan=False),time.time()))
                self.store.c.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)",
                    ("central_tick_seq:" + scope,json.dumps(seq)))
                self.store.c.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)",
                    ("central_tick_last:" + scope,json.dumps(key)))
                captured_at = time.time()
                self.store.c.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", ("central_tick_last_capture_at:" + scope,json.dumps(captured_at)))
                self.store.c.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", ("central_tick_last_engine_tick_at:" + scope,json.dumps(ts)))
                self.store.c.commit()
            self.last_capture_at, self.last_engine_tick_at = captured_at, ts
            self.next_seq, self.last_key = seq, key
            return True
        except Exception as exc:
            self.last_error = _safe_diagnostic(exc)
            log.warning("tick capture deferred for account %s: %s", self.account_id, self.last_error)
            return False

    def _make_batch(self):
        with self.store.lock:
            rows = self.store.c.execute("""SELECT tick_sequence,symbol,tick_json FROM central_tick_outbox
                WHERE account_id=? AND lease_id=? AND stream_id=? ORDER BY tick_sequence LIMIT 100""",
                (self.account_id,self.lease_id,self.stream_id)).fetchall()
            if not rows:
                return None
            # Do not transmit across a local sequence gap. The server also enforces this.
            decoded = [json.loads(r[2]) for r in rows]
            for i in range(1,len(decoded)):
                if decoded[i]["tick_sequence"] != decoded[i-1]["tick_sequence"] + 1:
                    raise RuntimeError("local tick outbox contains a sequence gap")
            payload = {"symbol": str(rows[0][1]), "stream_id": self.stream_id, "ticks": decoded}
            message_id = uuid.uuid5(uuid.NAMESPACE_URL,
                "%s|%s|%s|%s" % (self.account_id,self.lease_id,decoded[0]["tick_sequence"],decoded[-1]["tick_sequence"])).hex
            self.store.c.execute("""INSERT OR IGNORE INTO central_tick_batches
                (message_id,account_id,lease_id,stream_id,first_sequence,last_sequence,payload_json,created_at)
                VALUES(?,?,?,?,?,?,?,?)""", (message_id,self.account_id,self.lease_id,self.stream_id,
                decoded[0]["tick_sequence"],decoded[-1]["tick_sequence"],json.dumps(payload,allow_nan=False),time.time()))
            self.store.c.commit()
            return message_id, payload, decoded[0]["tick_sequence"], decoded[-1]["tick_sequence"]

    def flush_once(self):
        batch = self._make_batch()
        if not batch:
            return False
        message_id,payload,first,last = batch
        try:
            acknowledgement = self.bridge.send_tick_batch(self.account_id,self.lease_id,payload,message_id)
            validate_tick_batch_ack(acknowledgement, message_id, first, last, len(payload["ticks"]))
            with self.store.lock:
                self.store.c.execute("DELETE FROM central_tick_outbox WHERE account_id=? AND lease_id=? AND stream_id=? AND tick_sequence BETWEEN ? AND ?",
                    (self.account_id,self.lease_id,self.stream_id,first,last))
                self.store.c.execute("DELETE FROM central_tick_batches WHERE message_id=?",(message_id,))
                ack_at = time.time()
                self.store.c.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", ("central_tick_last_ack_at:%s:%s" % (self.account_id,self.lease_id),json.dumps(ack_at)))
                self.store.c.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", ("central_tick_last_acked_sequence:%s:%s" % (self.account_id,self.lease_id),json.dumps(last)))
                self.store.c.commit()
            self.last_ack_at, self.last_acked_sequence = ack_at, last
            self.last_error = None
            return True
        except Exception as exc:
            with self.store.lock:
                self.store.c.execute("UPDATE central_tick_batches SET attempts=attempts+1 WHERE message_id=?",(message_id,))
                self.store.c.commit()
            self.last_error = _safe_diagnostic(exc)
            return False

    def health_snapshot(self):
        """Return bounded publisher health; never performs network I/O."""
        scope = "%s:%s" % (self.account_id,self.lease_id)
        with self.store.lock:
            rows = self.store.c.execute("SELECT COUNT(*),MIN(created_at) FROM central_tick_outbox WHERE account_id=? AND lease_id=? AND stream_id=?",
                (self.account_id,self.lease_id,self.stream_id)).fetchone()
        count = int(rows[0] or 0)
        oldest_age = max(0.0,time.time()-float(rows[1])) if count and rows[1] is not None else 0.0
        return {"stream_id":self.stream_id, "publisher_alive":bool(self.is_alive() and not self.stop_evt.is_set()),
                "outbox_count":count, "oldest_outbox_age_seconds":oldest_age,
                "last_capture_at":self.last_capture_at or None,
                "last_engine_tick_at":self.last_engine_tick_at or None,
                "last_ack_at":self.last_ack_at or None,
                "last_acked_sequence":self.last_acked_sequence,
                "last_captured_sequence":self.next_seq,
                "last_error":str(self.last_error)[:500] if self.last_error else None}

    def run(self):
        while not self.stop_evt.is_set():
            try:
                if not self.flush_once():
                    self.stop_evt.wait(0.15)
            except Exception as exc:
                self.last_error = _safe_diagnostic(exc)
                log.warning("tick publisher paused for account %s: %s",self.account_id,self.last_error)
                self.stop_evt.wait(0.5)

    def stop(self):
        self.stop_evt.set()


def central_bridge_action_fingerprint(action, worker_id):
    """Hash the complete immutable identity of a staged central action."""
    if not isinstance(action, dict):
        raise ValueError("action must be an object")
    # TASK 5.14.3.65: never create a durable fingerprint for an incomplete
    # action identity. Hashing empty/defaulted identity fields would make a
    # malformed action look stable even though it cannot be safely assigned.
    required_identity = {
        "id": (128, None),
        "action_type": (32, {"OPEN", "MODIFY", "CLOSE", "PARTIAL_CLOSE", "CLOSE_ALL"}),
        "account_id": (128, None),
        "lease_id": (128, None),
        "idempotency_key": (200, None),
    }
    normalized_identity = {}
    for field, (max_length, allowed) in required_identity.items():
        value = action.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > max_length:
            raise ValueError("action %s is missing or invalid for fingerprinting" % field)
        normalized = value.strip()
        if allowed is not None:
            normalized = normalized.upper()
            if normalized not in allowed:
                raise ValueError("action type is unsupported for fingerprinting")
        normalized_identity[field] = normalized
    if not isinstance(worker_id, str) or not worker_id.strip() or len(worker_id) > 128:
        raise ValueError("worker identity is missing or invalid for fingerprinting")
    worker_identity = worker_id.strip()
    payload = action.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("action payload must be an object")
    try:
        payload_wire = json.dumps(payload, separators=(",", ":"), sort_keys=True,
                                  ensure_ascii=False, allow_nan=False).encode("utf-8")
        expires_at = float(action.get("expires_at"))
    except (TypeError, ValueError, UnicodeError, OverflowError):
        raise ValueError("action payload or expiry is not canonical finite data")
    if not math.isfinite(expires_at) or expires_at <= 0:
        raise ValueError("action expiry is invalid for fingerprinting")
    payload_digest = hashlib.sha256(payload_wire).hexdigest()
    identity = {
        "schema": "gold-scalper-central-action-v2",
        "action_id": normalized_identity["id"],
        "action_type": normalized_identity["action_type"],
        "account_id": normalized_identity["account_id"],
        "worker_id": worker_identity,
        "lease_id": normalized_identity["lease_id"],
        "idempotency_key": normalized_identity["idempotency_key"],
        # TASK 5.14.3.64: expiry is part of the immutable action identity;
        # otherwise the same action ID could be replayed with a changed lifetime.
        "expires_at": expires_at,
        "payload_sha256": payload_digest,
    }
    wire = json.dumps(identity, separators=(",", ":"), sort_keys=True,
                      ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(wire).hexdigest()


def verify_central_bridge_authorization(action, authorization, secret=None, clock_skew_seconds=30):
    """Verify BOT HMAC authorization against the exact immutable action.

    The verifier is fail-closed. It does not itself submit broker requests.
    """
    if not isinstance(action, dict) or not isinstance(authorization, dict):
        return False
    secret = str(secret if secret is not None else os.environ.get("CENTRAL_BRIDGE_AUTH_SECRET", ""))
    if len(secret.encode("utf-8")) < 32:
        return False
    claims = dict(authorization)
    signature = claims.pop("signature", None)
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        return False
    try:
        # Accept only the signed claim schema issued by the paired BOT. This
        # prevents a valid signature from silently carrying unrecognized
        # authority fields into later connector versions. OPEN has two extra
        # claims, and both are mandatory so tick momentum remains its basis.
        base_claim_keys = {
            "schema", "action_id", "account_id", "worker_id", "lease_id",
            "action_type", "idempotency_key", "payload_sha256", "expires_at",
            "issued_at", "approved",
        }
        action_kind = str(action.get("action_type") or "").upper()
        expected_claim_keys = set(base_claim_keys)
        if action_kind == "OPEN":
            expected_claim_keys.update({"strategy", "momentum_signal_id"})
        if set(claims) != expected_claim_keys or not isinstance(claims.get("approved"), bool):
            return False
        payload = action.get("payload")
        if not isinstance(payload, dict):
            return False
        payload_wire = json.dumps(payload, separators=(",", ":"), sort_keys=True,
                                  ensure_ascii=False, allow_nan=False).encode("utf-8")
        expected = {
            "schema": 1,
            "action_id": str(action.get("id") or ""),
            "account_id": str(action.get("account_id") or ""),
            "worker_id": str(action.get("worker_id") or ""),
            "lease_id": str(action.get("lease_id") or ""),
            "action_type": str(action.get("action_type") or "").upper(),
            "idempotency_key": str(action.get("idempotency_key") or ""),
            "payload_sha256": hashlib.sha256(payload_wire).hexdigest(),
            "expires_at": float(action.get("expires_at") or 0),
        }
        for key, value in expected.items():
            if claims.get(key) != value:
                return False
        issued = float(claims.get("issued_at"))
        expires = float(claims.get("expires_at"))
        current = time.time()
        if issued > current + float(clock_skew_seconds) or expires <= current:
            return False
        raw = json.dumps(claims, separators=(",", ":"), sort_keys=True,
                         allow_nan=False).encode("utf-8")
        calculated = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calculated, signature):
            return False
        kind = expected["action_type"]
        if kind == "OPEN":
            return (claims.get("approved") is True
                    and claims.get("strategy") == "tick_momentum"
                    and claims.get("strategy") == payload.get("strategy")
                    and claims.get("momentum_signal_id") == payload.get("momentum_signal_id")
                    and bool(re.fullmatch(r"[0-9a-f]{64}", str(claims.get("momentum_signal_id") or ""))))
        return claims.get("approved") is True and kind in ("MODIFY", "CLOSE", "PARTIAL_CLOSE", "CLOSE_ALL")
    except (TypeError, ValueError, OverflowError, KeyError):
        return False


class CentralBridgeActionStager:
    """Validate and stage central broker actions without touching MT5 order_send.

    This staging path validates the command contract, account/lease binding,
    expiry and idempotency metadata. Broker execution remains disabled until
    the separately tested worker integration is authorized.
    """
    ACTIONS = {"OPEN", "MODIFY", "CLOSE", "PARTIAL_CLOSE", "CLOSE_ALL"}

    @staticmethod
    def _number(value, positive=False):
        try:
            n = float(value)
            return math.isfinite(n) and (n > 0 if positive else n >= 0)
        except (TypeError, ValueError, OverflowError):
            return False

    @classmethod
    def validate(cls, action, account_id, lease_id, now_ts=None, expected_worker_id=None):
        if not isinstance(action, dict):
            raise ValueError("action must be an object")
        aid = str(action.get("id") or "")
        if not aid or len(aid) > 128:
            raise ValueError("action id is missing or invalid")
        if str(action.get("account_id") or "") != str(account_id):
            raise ValueError("action account does not match this account worker")
        if str(action.get("lease_id") or "") != str(lease_id):
            raise ValueError("action lease does not match this account worker")
        action_worker_id = action.get("worker_id")
        if (not isinstance(action_worker_id, str) or not action_worker_id.strip()
                or len(action_worker_id) > 128):
            raise ValueError("action worker identity is missing or invalid")
        if expected_worker_id is not None:
            if (not isinstance(expected_worker_id, str) or not expected_worker_id.strip()
                    or len(expected_worker_id) > 128
                    or action_worker_id.strip() != expected_worker_id.strip()):
                raise ValueError("action worker does not match this connector")
        kind = str(action.get("action_type") or "").upper()
        if kind not in cls.ACTIONS:
            raise ValueError("unsupported broker action type")
        payload = action.get("payload")
        if not isinstance(payload, dict):
            raise ValueError("action payload must be an object")
        # TASK 61: repeat the server's canonical UTF-8 size bound immediately
        # before durable staging, including callers that bypass HTTP polling.
        try:
            payload_wire = json.dumps(payload, separators=(",", ":"),
                                      ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, UnicodeError):
            raise ValueError("action payload is not valid finite JSON")
        if len(payload_wire) > 16384:
            raise ValueError("action payload exceeds the 16 KiB limit")
        # TASK 5.14.3.63: the staging boundary is independently callable, so
        # it must enforce the same immutable payload digest as HTTP polling.
        # Never rely on the caller having passed through CentralBridgeTransport.
        supplied_digest = action.get("payload_sha256")
        if not isinstance(supplied_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied_digest):
            raise ValueError("action is missing a valid immutable payload digest")
        canonical_payload = json.dumps(payload, separators=(",", ":"), sort_keys=True,
                                       ensure_ascii=False, allow_nan=False).encode("utf-8")
        actual_digest = hashlib.sha256(canonical_payload).hexdigest()
        if not hmac.compare_digest(actual_digest, supplied_digest):
            raise ValueError("action payload failed immutable digest verification")
        now_ts = time.time() if now_ts is None else float(now_ts)
        try: expires = float(action.get("expires_at"))
        except (TypeError, ValueError, OverflowError): raise ValueError("action expiry is invalid")
        if not math.isfinite(expires) or expires <= now_ts:
            raise ValueError("action is expired")
        idem = str(action.get("idempotency_key") or "")
        if not idem or len(idem) > 200:
            raise ValueError("action idempotency key is missing or invalid")
        if kind in ("OPEN", "MODIFY", "CLOSE", "PARTIAL_CLOSE"):
            symbol = payload.get("symbol")
            if not isinstance(symbol, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", symbol):
                raise ValueError("action symbol is invalid")
        if kind == "OPEN":
            if str(payload.get("side", "")).upper() not in ("BUY", "SELL"):
                raise ValueError("OPEN side must be BUY or SELL")
            if not cls._number(payload.get("volume"), True):
                raise ValueError("OPEN volume must be positive and finite")
            if not cls._number(payload.get("sl")) or not cls._number(payload.get("tp")):
                raise ValueError("OPEN SL and TP must be finite non-negative prices")
        elif kind == "MODIFY":
            if not str(payload.get("ticket", "")).isdigit():
                raise ValueError("MODIFY ticket must be numeric")
            if not cls._number(payload.get("sl")) or not cls._number(payload.get("tp")):
                raise ValueError("MODIFY SL and TP must be finite non-negative prices")
        elif kind in ("CLOSE", "PARTIAL_CLOSE"):
            if not str(payload.get("ticket", "")).isdigit():
                raise ValueError("CLOSE ticket must be numeric")
            if not cls._number(payload.get("volume"), True):
                raise ValueError("CLOSE volume must be positive and finite")
        elif kind == "CLOSE_ALL":
            symbol = payload.get("symbol")
            if symbol is not None and (not isinstance(symbol, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", symbol)):
                raise ValueError("CLOSE_ALL symbol is invalid")
        # Defensive recursive secret-field rejection.
        forbidden = {"password", "passwd", "secret", "credential", "access_token", "worker_token", "token"}
        def has_secret(v):
            if isinstance(v, dict):
                return any(str(k).casefold() in forbidden or has_secret(x) for k, x in v.items())
            if isinstance(v, list): return any(has_secret(x) for x in v)
            return False
        if has_secret(payload):
            raise ValueError("action payload contains a forbidden secret field")
        return {"action_id": aid, "action_type": kind, "idempotency_key": idem,
                "payload_valid": True, "execution_enabled": False,
                "reason": "execution_disabled_in_step_2_part_4"}

    def __init__(self, bridge, account_id, lease_id):
        self.bridge = bridge
        self.account_id = str(account_id)
        self.lease_id = str(lease_id)

    def poll_and_stage(self, preflight_executor=None):
        """Durably stage validated actions; optional BOT-signature preflight only.

        This proportion deliberately does not call execute()/execute_once_with_journal()
        and never touches the broker. When supplied, the preflight executor verifies
        the BOT signature and exact action/account/lease/worker binding before staging.
        """
        actions = self.bridge.poll_actions(self.account_id, self.lease_id)
        # TASK 58: idempotency keys are unique within one returned batch. Two
        # distinct action IDs sharing a key are ambiguous: the durable journal
        # could otherwise collapse separate broker intents into one identity.
        # Reject the batch before reporting/staging any member.
        seen_action_ids = set()
        seen_idempotency_keys = set()
        for action in actions:
            if not isinstance(action, dict):
                continue  # The normal per-action validator reports malformed rows.
            action_id = str(action.get("id") or "")
            if action_id:
                if action_id in seen_action_ids:
                    raise RuntimeError("BOT returned duplicate action IDs in one batch")
                seen_action_ids.add(action_id)
            key = str(action.get("idempotency_key") or "")
            if not key:
                continue  # The normal per-action validator reports missing keys.
            if key in seen_idempotency_keys:
                raise RuntimeError("BOT returned duplicate action idempotency keys in one batch")
            seen_idempotency_keys.add(key)
        staged = []
        for action in actions:
            aid = str(action.get("id") or "") if isinstance(action, dict) else ""
            try:
                verdict = self.validate(action, self.account_id, self.lease_id,
                                         expected_worker_id=getattr(self.bridge, "worker_id", None))
                if preflight_executor is not None:
                    authorization = action.get("authorization")
                    fingerprint_for_preflight = central_bridge_action_fingerprint(
                        action, getattr(self.bridge, "worker_id", ""))
                    preflight = preflight_executor.preflight(
                        action, authorization, fingerprint_for_preflight)
                    if not isinstance(preflight, dict) or preflight.get("status") != "preflight_ready":
                        reason = (preflight.get("reason") if isinstance(preflight, dict)
                                  else "BOT authorization preflight returned malformed evidence")
                        raise ValueError("BOT authorization preflight failed: " + str(reason))
                    verdict["authorization_preflight"] = preflight
                    verdict["execution_enabled"] = False
                    verdict["broker_touched"] = False
                # TASK 64: bind the local recovery fingerprint to the complete
                # action identity, including worker and idempotency key, not only
                # its account/lease and command body.
                fingerprint = central_bridge_action_fingerprint(
                    action, getattr(self.bridge, "worker_id", ""))
                journal = getattr(self.bridge, "store", None)
                worker_id = getattr(self.bridge, "worker_id", "")
                if journal is None or not callable(getattr(journal, "save_central_action_handoff", None)):
                    raise RuntimeError("durable action handoff storage is unavailable; action acknowledgement is blocked")
                authorization = action.get("authorization")
                if not isinstance(authorization, dict):
                    raise ValueError("BOT authorization evidence is missing from the action")
                # Persist the complete immutable action and its signed BOT
                # authorization BEFORE acknowledging it as staged. A lost HTTP
                # acknowledgement therefore leaves a recoverable queued envelope.
                handoff_state, _handoff_created = journal.save_central_action_handoff(
                    action, authorization, fingerprint, self.account_id, self.lease_id, worker_id)
                if handoff_state != "queued":
                    raise RuntimeError("durable action handoff is not queued; acknowledgement is blocked")
                if callable(getattr(journal, "prepare_central_action", None)):
                    state, saved_result = journal.prepare_central_action(
                        aid, verdict["idempotency_key"], fingerprint, self.account_id, self.lease_id, verdict,
                        worker_id)
                    if state == "reported":
                        # Legacy staging used to consume the execution-journal state.
                        # Do not reinterpret that historical row as executable.
                        staged.append((aid, "legacy_reported_not_executable"))
                        continue
                    verdict = saved_result
                if not callable(getattr(journal, "mark_central_action_handoff_journaled", None)):
                    raise RuntimeError("atomic handoff-to-journal transition is unavailable; acknowledgement is blocked")
                journal.mark_central_action_handoff_journaled(
                    aid, fingerprint, self.account_id, self.lease_id, worker_id)
                # Deliberately no broker reference and no order_send call here.
                # If the HTTP result is lost, the exact action+authorization remain
                # queued locally and can be recovered after a connector restart.
                acknowledgement = self.bridge.report_action_result(self.account_id, self.lease_id, aid, "staged", verdict)
                if (not isinstance(acknowledgement, dict)
                        or str(acknowledgement.get("action_id") or "") != aid
                        or str(acknowledgement.get("status") or "") != "staged"):
                    raise RuntimeError("BOT did not return a matching staged acknowledgement; journal remains prepared")
                if journal is None or not callable(getattr(journal, "record_central_action_staged_ack", None)):
                    raise RuntimeError("durable staged-acknowledgement storage is unavailable")
                journal.record_central_action_staged_ack(aid, acknowledgement)
                staged.append((aid, "staged"))
            except ValueError as exc:
                rejection = {"reason": str(exc), "execution_attempted": False}
                try:
                    self.bridge.report_action_result(self.account_id, self.lease_id, aid, "rejected", rejection)
                except Exception:
                    raise
                staged.append((aid, "rejected"))
        return staged

    def recover_pending_handoffs(self, preflight_executor=None, limit=50):
        """Revalidate durable queued handoffs after restart; never touches MT5.

        Recovery is read-only: only the exact current account/lease/worker rows
        are considered. Expired, tampered, malformed, or unauthorized records
        are returned as blocked and remain unexecutable for later reconciliation.
        A successful result means authorization is valid *now*, not that the
        action is approved for broker submission by this method.
        """
        if preflight_executor is None:
            return [{"action_id":"", "status":"blocked",
                     "reason":"BOT authorization preflight is unavailable"}]
        journal = getattr(self.bridge, "store", None)
        if journal is None or not callable(getattr(journal, "pending_central_action_handoffs", None)):
            return [{"action_id":"", "status":"blocked",
                     "reason":"durable handoff journal is unavailable"}]
        worker_id = str(getattr(self.bridge, "worker_id", "") or "")
        if not worker_id:
            return [{"action_id":"", "status":"blocked",
                     "reason":"current connector worker identity is unavailable"}]
        rows = journal.pending_central_action_handoffs(
            self.account_id, self.lease_id, worker_id, limit=limit)
        recovered = []
        for row in rows:
            aid = str(row.get("action_id") or "")
            action, authorization = row.get("action"), row.get("authorization")
            try:
                if not isinstance(action, dict) or not isinstance(authorization, dict):
                    raise ValueError("durable handoff envelope is malformed")
                if str(action.get("id") or "") != aid:
                    raise ValueError("durable handoff action ID does not match its journal key")
                created_at = float(row.get("created_at"))
                if not math.isfinite(created_at) or created_at <= 0 or created_at > time.time() + 60:
                    raise ValueError("durable handoff creation timestamp is invalid")
                fingerprint = str(row.get("fingerprint") or "")
                expected = central_bridge_action_fingerprint(action, worker_id)
                if not hmac.compare_digest(fingerprint, expected):
                    raise ValueError("durable handoff fingerprint does not match its action")
                self.validate(action, self.account_id, self.lease_id,
                              expected_worker_id=worker_id)
                preflight = preflight_executor.preflight(action, authorization, fingerprint)
                if not isinstance(preflight, dict) or preflight.get("status") != "preflight_ready":
                    reason = (preflight.get("reason") if isinstance(preflight, dict)
                              else "BOT authorization preflight returned malformed evidence")
                    raise PermissionError("recovered BOT authorization is not valid: " + str(reason))
                link = getattr(journal, "mark_central_action_handoff_journaled", None)
                if not callable(link):
                    raise RuntimeError("atomic handoff-to-journal transition is unavailable")
                link(aid, fingerprint, self.account_id, self.lease_id, worker_id)
                recovered.append({"action_id":aid, "status":"journaled",
                                  "created_at":created_at, "execution_enabled":False,
                                  "journal_claimed":False, "broker_touched":False})
            except Exception as exc:
                recovered.append({"action_id":aid, "status":"blocked",
                                  "reason":_safe_diagnostic(exc),
                                  "execution_enabled":False, "broker_touched":False})
        return recovered


def validate_execution_permission_snapshot(account, action_type, entries_allowed):
    """Fail-closed permission gate shared by central execution actions.

    Broker connectivity and broker trading permission are required for every
    broker request. The server assignment's entries_allowed flag applies only
    to OPEN; it never blocks risk-reducing management actions by itself.
    """
    blockers = []
    if not isinstance(account, dict):
        return {"valid": False, "blockers": ["broker_account_snapshot_unavailable"]}
    kind = str(action_type or "").upper()
    if kind not in ("OPEN", "MODIFY", "CLOSE", "PARTIAL_CLOSE", "CLOSE_ALL"):
        blockers.append("unsupported_action_type")
    if account.get("connected") is not True:
        blockers.append("broker_terminal_not_confirmed_connected")
    if account.get("trade_allowed") is not True:
        blockers.append("broker_or_account_trade_permission_not_confirmed")
    if not str(account.get("login") or "").strip():
        blockers.append("broker_login_identity_missing")
    if not str(account.get("server") or "").strip():
        blockers.append("broker_server_identity_missing")
    if account.get("mode") not in ("demo", "live"):
        blockers.append("broker_account_mode_not_supported")
    readiness = account.get("broker_readiness")
    if readiness is not None:
        if not isinstance(readiness, dict):
            blockers.append("broker_readiness_snapshot_malformed")
        else:
            if readiness.get("account_authenticated") is not True:
                blockers.append("broker_account_authentication_not_confirmed")
            if readiness.get("terminal_connected") is not True:
                blockers.append("broker_terminal_connection_not_confirmed")
            checks = readiness.get("trade_permissions")
            required = ("terminal_connected", "account_trade_allowed", "account_expert_trading_allowed",
                        "terminal_trade_allowed", "terminal_api_not_disabled")
            if not isinstance(checks, dict) or any(checks.get(key) is not True for key in required):
                blockers.append("complete_broker_trade_permission_set_not_confirmed")
    if kind == "OPEN" and entries_allowed is not True:
        blockers.append("server_assignment_does_not_allow_new_entries")
    return {"valid": not blockers, "blockers": blockers, "action_type": kind,
            "entries_allowed": entries_allowed is True}


def validate_open_execution_risk(volume, spec, positions, account, required_margin, magic=MAGIC, max_positions=18):
    """Validate broker volume grid, managed-position cap and free margin."""
    try:
        if isinstance(volume, bool):
            raise ValueError("volume_boolean")
        requested = float(volume)
        if not math.isfinite(requested) or requested <= 0:
            raise ValueError("volume_not_positive_finite")
        if not isinstance(spec, dict):
            raise ValueError("broker_symbol_spec_unavailable")
        vmin, vmax, step = (float(spec[k]) for k in ("volume_min", "volume_max", "volume_step"))
        if not all(math.isfinite(x) and x > 0 for x in (vmin, vmax, step)) or vmax < vmin:
            raise ValueError("broker_volume_spec_invalid")
        units = (requested - vmin) / step
        if requested < vmin - 1e-9 or requested > vmax + 1e-9 or abs(units - round(units)) > 1e-7:
            raise ValueError("requested_volume_outside_broker_volume_grid")
        if not isinstance(positions, list):
            raise ValueError("complete_broker_position_snapshot_unavailable")
        managed = 0
        for row in positions:
            if not isinstance(row, dict):
                raise ValueError("broker_position_snapshot_malformed")
            row_magic = row.get("magic", magic)
            if isinstance(row_magic, bool):
                raise ValueError("broker_position_magic_invalid")
            if int(row_magic) == int(magic):
                managed += 1
        if isinstance(max_positions, bool) or not isinstance(max_positions, int) or max_positions < 1 or max_positions > 18:
            raise ValueError("configured_managed_position_cap_invalid")
        if managed >= max_positions:
            raise ValueError("managed_position_limit_reached")
        free_margin = float(account.get("margin_free")) if isinstance(account, dict) else float("nan")
        required = float(required_margin)
        if not math.isfinite(free_margin) or free_margin <= 0:
            raise ValueError("free_margin_unavailable_or_nonpositive")
        if not math.isfinite(required) or required < 0:
            raise ValueError("broker_margin_calculation_unavailable_or_invalid")
        if required > free_margin + 1e-9:
            raise ValueError("insufficient_free_margin")
        return {"valid": True, "managed_positions": managed, "max_positions": max_positions,
                "requested_volume": requested, "required_margin": required, "free_margin": free_margin}
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        return {"valid": False, "reason": str(exc)}


class CentralBridgeActionExecutor:
    """Broker-side executor foundation for centrally authorized actions.

    The account worker binds this executor only to its authenticated MT5 session.
    Execution requires the signed BOT authorization, exact assignment, durable
    staged acknowledgement, and one-shot journal claim. Payload validation alone
    never authorizes a broker request.
    """
    ACTIONS = frozenset(("OPEN", "MODIFY", "CLOSE", "PARTIAL_CLOSE", "CLOSE_ALL"))

    def __init__(self, broker, account_id, lease_id, worker_id,
                 authorization_validator=None, allowed_magic=None, entries_allowed=False,
                 authority_validator=None):
        self.broker = broker
        self.account_id = str(account_id)
        self.lease_id = str(lease_id)
        self.worker_id = str(worker_id)
        self.authorization_validator = authorization_validator
        self.authority_validator = authority_validator
        self.allowed_magic = MAGIC if allowed_magic is None else int(allowed_magic)
        # New entries are denied until the latest server assignment explicitly permits them.
        self.entries_allowed = entries_allowed is True
        # Set from the latest authenticated assignment using monotonic time.
        # None is fail-closed: this executor cannot trade without a live lease.
        self.lease_deadline = None

    def _assert_provider_authority(self):
        validator = self.authority_validator
        if not callable(validator):
            raise PermissionError("fresh shared provider authority verifier is not configured; MT5 execution denied")
        snapshot = validator()
        if (not isinstance(snapshot, dict)
                or snapshot.get("state") != "ACTIVE"
                or snapshot.get("routing_allowed") is not True
                or snapshot.get("selected_provider") != "connector"):
            raise PermissionError("fresh shared authority does not authorize Windows Connector execution")
        return snapshot

    def _assert_lease_active(self):
        deadline = self.lease_deadline
        if (isinstance(deadline, bool) or not isinstance(deadline, (int, float))
                or not math.isfinite(float(deadline)) or time.monotonic() >= float(deadline)):
            raise PermissionError("account assignment lease is absent or expired; broker execution denied")

    @staticmethod
    def _positive_number(value, field):
        if isinstance(value, bool):
            raise ValueError("%s must be a positive finite number" % field)
        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError):
            raise ValueError("%s must be a positive finite number" % field)
        if not math.isfinite(number) or number <= 0:
            raise ValueError("%s must be a positive finite number" % field)
        return number

    @staticmethod
    def _ticket(value):
        if isinstance(value, bool) or not str(value or "").isdigit() or int(value) <= 0:
            raise ValueError("position ticket must be a positive integer")
        return int(value)

    def _authorize(self, action, authorization):
        if not callable(self.authorization_validator):
            raise PermissionError("BOT authorization verifier is not configured; broker execution remains disabled")
        verdict = self.authorization_validator(action, authorization)
        if verdict is not True:
            raise PermissionError("BOT authorization was absent, invalid, expired, or not bound to this action")
        if not isinstance(authorization, dict):
            raise PermissionError("BOT authorization object is missing")
        required = {
            "action_id": str(action.get("id") or ""),
            "account_id": self.account_id,
            "lease_id": self.lease_id,
            "worker_id": self.worker_id,
        }
        for key, expected in required.items():
            if str(authorization.get(key) or "") != expected:
                raise PermissionError("BOT authorization %s does not match this connector assignment" % key)
        if str(action.get("action_type") or "").upper() == "OPEN":
            if (authorization.get("approved") is not True
                    or authorization.get("strategy") != "tick_momentum"
                    or not str(authorization.get("momentum_signal_id") or "").strip()):
                raise PermissionError("OPEN requires explicit BOT tick-momentum authorization")
        elif authorization.get("approved") is not True:
            raise PermissionError("broker-management action is not explicitly approved by the BOT")

    def _assert_broker_ready(self, action_type="OPEN"):
        identity_check = getattr(self.broker, "assert_assigned_identity", None)
        self._assert_lease_active()
        self._assert_provider_authority()
        if callable(identity_check):
            identity_check()
        account = self.broker.account()
        verdict = validate_execution_permission_snapshot(account, action_type, self.entries_allowed)
        if not verdict.get("valid"):
            raise PermissionError("execution permission denied: %s" % ", ".join(verdict.get("blockers", [])))
        return account

    def _all_positions(self):
        getter = getattr(self.broker, "positions_all", None)
        if not callable(getter):
            raise ConnectionError("broker does not provide a complete account position snapshot")
        rows = getter()
        if not isinstance(rows, list):
            raise ConnectionError("broker position snapshot is UNKNOWN or malformed")
        clean = []
        seen = set()
        for row in rows:
            if not isinstance(row, dict):
                raise ConnectionError("broker position snapshot contains a malformed row")
            ticket = self._ticket(row.get("ticket"))
            if ticket in seen:
                raise ConnectionError("broker position snapshot contains duplicate tickets")
            seen.add(ticket)
            if not isinstance(row.get("symbol"), str) or not row["symbol"]:
                raise ConnectionError("broker position snapshot is missing symbol identity")
            if row.get("side") not in ("BUY", "SELL"):
                raise ConnectionError("broker position snapshot has an invalid side")
            volume = self._positive_number(row.get("volume"), "broker position volume")
            row = dict(row)
            row["ticket"] = ticket
            row["volume"] = volume
            clean.append(row)
        return clean

    def _find_position(self, rows, ticket, symbol):
        ticket = self._ticket(ticket)
        matches = [p for p in rows if p["ticket"] == ticket and p["symbol"] == symbol
                   and not isinstance(p.get("magic"), bool)
                   and str(p.get("magic", "")).lstrip("-").isdigit()
                   and int(p.get("magic")) == self.allowed_magic]
        if len(matches) != 1:
            raise ValueError("managed position identity is missing, unowned, or ambiguous; no broker request sent")
        return matches[0]

    @staticmethod
    def _require_stable_close_identity(position):
        identifier = position.get("identifier")
        opened = position.get("time")
        if (isinstance(identifier, bool) or not str(identifier or "").isdigit()
                or int(identifier or 0) <= 0):
            raise ValueError("CLOSE requires stable broker position identifier")
        if (isinstance(opened, bool) or not str(opened or "").isdigit()
                or int(opened or 0) <= 0):
            raise ValueError("CLOSE requires broker position opening-time identity")

    @staticmethod
    def _validate_close_execution_plan(position, volume, spec, quote, *, now_ts=None, max_quote_age=3.0):
        """Fail closed on stale prices, malformed broker volume rules, or unsafe partial remainder."""
        try:
            if not isinstance(position, dict) or not isinstance(spec, dict) or not isinstance(quote, dict):
                raise ValueError("close broker evidence is incomplete")
            current = CentralBridgeActionExecutor._positive_number(position.get("volume"), "current position volume")
            requested = CentralBridgeActionExecutor._positive_number(volume, "close volume")
            minimum = CentralBridgeActionExecutor._positive_number(spec.get("volume_min"), "broker minimum volume")
            maximum = CentralBridgeActionExecutor._positive_number(spec.get("volume_max"), "broker maximum volume")
            step = CentralBridgeActionExecutor._positive_number(spec.get("volume_step"), "broker volume step")
            if maximum < minimum or current > maximum + 1e-9:
                raise ValueError("broker position volume is outside symbol limits")
            if requested > current + 1e-9:
                raise ValueError("requested close exceeds fresh position volume")
            units = (requested - minimum) / step
            if requested < minimum - 1e-9 or abs(units - round(units)) > 1e-6:
                raise ValueError("requested close volume is not aligned to broker minimum and step")
            remainder = max(0.0, current - requested)
            if remainder > 1e-9:
                if remainder < minimum - 1e-9:
                    raise ValueError("partial close would leave a position below broker minimum volume")
                remainder_units = (remainder - minimum) / step
                if abs(remainder_units - round(remainder_units)) > 1e-6:
                    raise ValueError("partial close would leave an off-grid broker remainder")
            bid = CentralBridgeActionExecutor._positive_number(quote.get("bid"), "close quote bid")
            ask = CentralBridgeActionExecutor._positive_number(quote.get("ask"), "close quote ask")
            stamp = float(quote.get("ts"))
            now = time.time() if now_ts is None else float(now_ts)
            if not all(math.isfinite(x) for x in (stamp, now, max_quote_age)) or stamp <= 0 or ask < bid:
                raise ValueError("close quote is malformed")
            age = now - stamp
            if age < -1.0 or age > max_quote_age:
                raise ValueError("close quote is stale or from the future")
            return {"valid": True, "current_volume": current, "requested_volume": requested,
                    "remaining_volume": remainder, "quote_age_seconds": max(0.0, age)}
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            return {"valid": False, "reason": str(exc)}

    def execute(self, action, authorization=None):
        """Execute one approved action once; ambiguous broker outcomes are never retried."""
        if not isinstance(action, dict):
            return {"status": "rejected", "reason": "action must be an object", "execution_attempted": False}
        kind = str(action.get("action_type") or "").upper()
        if kind not in self.ACTIONS:
            return {"status": "rejected", "reason": "unsupported central action", "execution_attempted": False}
        try:
            self._assert_lease_active()
            self._authorize(action, authorization)
            account = self._assert_broker_ready(action_type=kind)
            payload = action.get("payload")
            if not isinstance(payload, dict):
                raise ValueError("action payload must be an object")
            action_id = str(action.get("id") or "")
            if not action_id:
                raise ValueError("action ID is missing")

            if kind == "OPEN":
                symbol = payload.get("symbol")
                side = str(payload.get("side") or "").upper()
                if not isinstance(symbol, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", symbol):
                    raise ValueError("OPEN symbol is invalid")
                if side not in ("BUY", "SELL"):
                    raise ValueError("OPEN side is invalid")
                volume = self._positive_number(payload.get("volume"), "OPEN volume")
                sl = self._positive_number(payload.get("sl"), "OPEN SL")
                tp = self._positive_number(payload.get("tp"), "OPEN TP")
                spec = self.broker.spec(symbol)
                if not isinstance(spec, dict):
                    raise ValueError("broker symbol specification is unavailable")
                quote = self.broker.tick(symbol)
                plan = validate_order_execution_plan(symbol, side, volume, quote, spec)
                if not plan.get("valid"):
                    raise ValueError("OPEN execution preflight rejected: %s" % plan.get("reason"))
                trade_mode = int(spec.get("trade_mode", -1))
                if (trade_mode == 1 and side != "BUY") or (trade_mode == 2 and side != "SELL") or trade_mode not in (1, 2, 4):
                    raise ValueError("broker symbol trade mode does not permit this OPEN direction")
                positions = self._all_positions()
                margin_calc = getattr(self.broker, "margin_required", None)
                if not callable(margin_calc):
                    raise ValueError("broker margin calculator is unavailable; OPEN denied")
                reference_price = float(quote["ask"] if side == "BUY" else quote["bid"])
                required_margin = margin_calc(symbol, side, volume, reference_price)
                risk = validate_open_execution_risk(volume, spec, positions, account, required_margin,
                                                    magic=self.allowed_magic, max_positions=18)
                if not risk.get("valid"):
                    raise ValueError("OPEN risk validation rejected: %s" % risk.get("reason"))
                self._assert_lease_active()
                self._assert_provider_authority()
                result = self.broker.open(symbol, side, volume, sl, tp,
                                          str(payload.get("comment") or payload.get("broker_comment_token") or "GS-CENTRAL")[:31], spec)
                return self._broker_result(action_id, kind, result)

            if kind in ("MODIFY", "CLOSE", "PARTIAL_CLOSE"):
                symbol = payload.get("symbol")
                if not isinstance(symbol, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", symbol):
                    raise ValueError("position action symbol is invalid")
                rows = self._all_positions()
                position = self._find_position(rows, payload.get("ticket"), symbol)
                # The BOT binds central management actions to the stable broker
                # position identity so a reused ticket can never inherit an old action.
                expected_identifier = payload.get("identifier")
                expected_opened_at = payload.get("opened_at")
                if expected_identifier is not None:
                    if (isinstance(expected_identifier, bool) or not str(expected_identifier).isdigit() or
                            int(expected_identifier) != int(position.get("identifier") or 0)):
                        raise ValueError("central action position identifier does not match the live broker position")
                if expected_opened_at is not None:
                    try:
                        expected_opened = float(expected_opened_at)
                        actual_opened = float(position.get("time"))
                    except (TypeError, ValueError, OverflowError):
                        raise ValueError("central action opening-time identity is invalid")
                    if (not math.isfinite(expected_opened) or not math.isfinite(actual_opened) or
                            abs(expected_opened-actual_opened) > 1.0):
                        raise ValueError("central action opening-time identity does not match the live broker position")
                spec = self.broker.spec(symbol)
                if kind == "MODIFY":
                    sl = self._positive_number(payload.get("sl"), "MODIFY SL")
                    tp = self._positive_number(payload.get("tp"), "MODIFY TP")
                    # A ticket is not a stable identity. MODIFY requires the broker
                    # identifier and opening time from the same complete snapshot.
                    if (isinstance(position.get("identifier"), bool) or
                            not str(position.get("identifier") or "").isdigit() or
                            int(position.get("identifier") or 0) <= 0 or
                            position.get("time") is None or not str(position.get("time")).isdigit()):
                        raise ValueError("MODIFY requires complete stable broker position identity")
                    if not isinstance(spec, dict):
                        raise ValueError("MODIFY broker symbol specification is unavailable")
                    quote = self.broker.tick(symbol)
                    plan = validate_modify_execution_plan(position, sl, tp, spec, quote)
                    if not plan.get("valid"):
                        raise ValueError("MODIFY execution preflight rejected: %s" % plan.get("reason"))
                    self._assert_lease_active()
                    self._assert_provider_authority()
                    result = self.broker.modify(symbol, position, sl, tp)
                else:
                    self._require_stable_close_identity(position)
                    if not isinstance(spec, dict):
                        raise ValueError("CLOSE broker symbol specification is unavailable")
                    volume = self._positive_number(payload.get("volume"), "close volume")
                    if kind == "CLOSE" and abs(volume - position["volume"]) > 1e-9:
                        raise ValueError("CLOSE volume must equal the full fresh broker position volume; use PARTIAL_CLOSE otherwise")
                    if kind == "PARTIAL_CLOSE" and volume >= position["volume"] - 1e-9:
                        raise ValueError("PARTIAL_CLOSE must leave a positive managed position; use CLOSE for full liquidation")
                    quote = self.broker.tick(symbol)
                    close_plan = self._validate_close_execution_plan(position, volume, spec, quote)
                    if not close_plan.get("valid"):
                        raise ValueError("%s execution preflight rejected: %s" % (kind, close_plan.get("reason")))
                    self._assert_lease_active()
                    self._assert_provider_authority()
                    result = self.broker.close(symbol, position, volume,
                                               str(payload.get("comment") or "GS-CENTRAL")[:31], spec)
                return self._broker_result(action_id, kind, result)

            # TASK 64: managed CLOSE_ALL. Build and validate a complete immutable
            # target set before the first broker request. Never infer missing magic
            # numbers, never include manual/other-EA positions, and never chase new
            # positions that appear after this action's initial snapshot.
            symbol_filter = payload.get("symbol")
            if symbol_filter is not None and (not isinstance(symbol_filter, str)
                    or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", symbol_filter)):
                raise ValueError("CLOSE_ALL symbol filter is invalid")
            rows = self._all_positions()
            for row in rows:
                magic_value = row.get("magic")
                if (isinstance(magic_value, bool)
                        or not str(magic_value if magic_value is not None else "").lstrip("-").isdigit()):
                    raise ValueError("CLOSE_ALL cannot classify every position owner from the broker snapshot")
            targets = [p for p in rows if int(p["magic"]) == self.allowed_magic
                       and (symbol_filter is None or p["symbol"] == symbol_filter)]
            if not targets:
                return {"status": "completed", "action_id": action_id, "action_type": kind,
                        "execution_attempted": False, "closed": [], "remaining": [],
                        "target_count": 0,
                        "reason": "fresh complete broker snapshot confirms no matching managed positions"}

            # Preflight EVERY target before closing ANY target. This prevents a
            # malformed later position from causing a partially executed batch.
            target_plan = []
            for original in targets:
                self._require_stable_close_identity(original)
                spec = self.broker.spec(original["symbol"])
                if not isinstance(spec, dict):
                    raise ValueError("CLOSE_ALL broker symbol specification is unavailable")
                quote = self.broker.tick(original["symbol"])
                plan = self._validate_close_execution_plan(
                    original, original["volume"], spec, quote)
                if not plan.get("valid"):
                    raise ValueError("CLOSE_ALL preflight rejected ticket %s: %s" %
                                     (original["ticket"], plan.get("reason")))
                target_plan.append({"ticket": original["ticket"], "symbol": original["symbol"],
                                    "identifier": int(original["identifier"]),
                                    "time": int(original["time"]),
                                    "volume": original["volume"], "spec": spec})

            closed = []
            for target in target_plan:
                # Re-read the full account before each close. Any missing, replaced,
                # resized, or no-longer-managed target stops the batch for reconcile.
                try:
                    fresh = self._all_positions()
                    current = self._find_position(fresh, target["ticket"], target["symbol"])
                except Exception as exc:
                    return {"status": "unknown" if closed else "rejected",
                            "action_id": action_id, "action_type": kind,
                            "execution_attempted": bool(closed), "closed": closed,
                            "stopped_on": {"ticket": target["ticket"],
                                           "reason": _safe_diagnostic(exc)},
                            "retry_allowed": False}
                self._require_stable_close_identity(current)
                if (int(current["identifier"]) != target["identifier"]
                        or int(current["time"]) != target["time"]
                        or abs(current["volume"] - target["volume"]) > 1e-9):
                    return {"status": "unknown" if closed else "rejected",
                            "action_id": action_id, "action_type": kind,
                            "execution_attempted": bool(closed), "closed": closed,
                            "stopped_on": {"ticket": target["ticket"],
                                           "reason": "managed position identity or volume changed after preflight"},
                            "retry_allowed": False}
                # Refresh the quote and volume rules immediately before submission.
                spec = self.broker.spec(current["symbol"])
                quote = self.broker.tick(current["symbol"])
                plan = self._validate_close_execution_plan(current, current["volume"], spec, quote)
                if not plan.get("valid"):
                    return {"status": "unknown" if closed else "rejected",
                            "action_id": action_id, "action_type": kind,
                            "execution_attempted": bool(closed), "closed": closed,
                            "stopped_on": {"ticket": target["ticket"], "reason": plan.get("reason")},
                            "retry_allowed": False}
                try:
                    self._assert_lease_active()
                    self._assert_provider_authority()
                    result = self.broker.close(current["symbol"], current, current["volume"],
                                               "GS-CENTRAL", spec)
                except UnknownOutcome as exc:
                    return {"status": "unknown", "action_id": action_id, "action_type": kind,
                            "execution_attempted": True, "closed": closed,
                            "stopped_on": {"ticket": current["ticket"],
                                           "reason": _safe_diagnostic(exc)},
                            "retry_allowed": False}
                normalized = self._broker_result(action_id, kind, result)
                if normalized["status"] != "submitted":
                    return {"status": "partial" if closed else normalized["status"],
                            "action_id": action_id, "action_type": kind,
                            "execution_attempted": True, "closed": closed,
                            "stopped_on": {"ticket": current["ticket"], "result": normalized},
                            "retry_allowed": False}
                closed.append({"ticket": current["ticket"], "symbol": current["symbol"],
                               "volume": current["volume"], "result": normalized})

            # A fresh post-batch snapshot is evidence for reconciliation, not a fill
            # guarantee. The action remains SUBMITTED until the BOT confirms flat.
            try:
                after = self._all_positions()
            except Exception as exc:
                return {"status": "unknown", "action_id": action_id, "action_type": kind,
                        "execution_attempted": True, "closed": closed,
                        "reason": "post-close broker snapshot unavailable: %s" % _safe_diagnostic(exc),
                        "retry_allowed": False}
            remaining = [p for p in after if int(p.get("magic", -1)) == self.allowed_magic
                         and (symbol_filter is None or p["symbol"] == symbol_filter)]
            return {"status": "submitted", "action_id": action_id, "action_type": kind,
                    "execution_attempted": True, "closed": closed,
                    "remaining": [{"ticket": p["ticket"], "symbol": p["symbol"],
                                    "volume": p["volume"]} for p in remaining],
                    "target_count": len(target_plan), "submitted_count": len(closed),
                    "retry_allowed": False,
                    "reason": "all target close requests accepted; BOT must reconcile fresh broker evidence before confirming flat"}
        except UnknownOutcome as exc:
            return {"status": "unknown", "action_id": str(action.get("id") or ""),
                    "action_type": kind, "execution_attempted": True,
                    "reason": _safe_diagnostic(exc), "retry_allowed": False}
        except PermissionError as exc:
            return {"status": "rejected", "action_id": str(action.get("id") or ""),
                    "action_type": kind, "execution_attempted": False,
                    "reason": _safe_diagnostic(exc), "retry_allowed": False}
        except (ValueError, TypeError, KeyError) as exc:
            return {"status": "rejected", "action_id": str(action.get("id") or ""),
                    "action_type": kind, "execution_attempted": False,
                    "reason": _safe_diagnostic(exc), "retry_allowed": False}
        except Exception as exc:
            # Once a broker call may have occurred, callers must treat the result
            # as UNKNOWN. Never convert an unexpected transport/API error to failure.
            return {"status": "unknown", "action_id": str(action.get("id") or ""),
                    "action_type": kind, "execution_attempted": True,
                    "reason": _safe_diagnostic(exc), "retry_allowed": False}

    def preflight(self, action, authorization, fingerprint):
        """Validate a prospective handoff without touching MT5 or the journal.

        This is a read-only gate for the later worker integration. It verifies
        the BOT authorization and immutable action binding, but deliberately
        does not claim, submit, modify, close, or otherwise execute anything.
        execute_once() repeats authorization immediately before its durable
        one-shot claim, so preflight can never substitute for execution checks.
        """
        if not isinstance(action, dict):
            return {"status": "rejected", "execution_attempted": False,
                    "reason": "action must be an object"}
        aid = str(action.get("id") or "")
        kind = str(action.get("action_type") or "").upper()
        if not aid or kind not in self.ACTIONS:
            return {"status": "rejected", "action_id": aid,
                    "execution_attempted": False, "reason": "action identity or type is invalid"}
        if not re.fullmatch(r"[0-9a-f]{64}", str(fingerprint or "")):
            return {"status": "rejected", "action_id": aid,
                    "execution_attempted": False, "reason": "action fingerprint is invalid"}
        if not isinstance(action.get("payload"), dict):
            return {"status": "rejected", "action_id": aid,
                    "execution_attempted": False, "reason": "action payload must be an object"}
        try:
            self._authorize(action, authorization)
            if kind == "OPEN" and self.entries_allowed is not True:
                raise PermissionError("server assignment does not permit new entries")
            if str(action.get("account_id") or "") != self.account_id:
                raise PermissionError("action account does not match executor assignment")
            if str(action.get("lease_id") or "") != self.lease_id:
                raise PermissionError("action lease does not match executor assignment")
            if str(action.get("worker_id") or "") != self.worker_id:
                raise PermissionError("action worker does not match executor assignment")
        except Exception as exc:
            return {"status": "rejected", "action_id": aid,
                    "execution_attempted": False, "reason": _safe_diagnostic(exc)}
        return {"status": "preflight_ready", "action_id": aid,
                "action_type": kind, "execution_attempted": False,
                "broker_touched": False, "journal_claimed": False,
                "requires_execute_once_reauthorization": True}

    def execute_journaled_handoff(self, action_id, journal):
        """Consume and execute one exact journaled handoff through the one-shot latch.

        This method does not poll the server or select arbitrary queued actions. The
        caller must explicitly supply an action ID; the durable journal lookup binds
        it to this executor's account, lease and worker. The one-shot claim is committed
        before execute() can issue a broker request. It is intentionally not auto-retried.
        """
        if journal is None or not callable(getattr(journal, "get_journaled_central_action_handoff", None)):
            return {"status": "rejected", "execution_attempted": False,
                    "retry_allowed": False, "reason": "durable journaled handoff lookup is unavailable"}
        try:
            record = journal.get_journaled_central_action_handoff(
                action_id, self.account_id, self.lease_id, self.worker_id)
            if not isinstance(record, dict):
                raise ValueError("journaled handoff was not found for this exact assignment")
            action = record.get("action")
            authorization = record.get("authorization")
            fingerprint = record.get("fingerprint")
            if not isinstance(action, dict) or not isinstance(authorization, dict):
                raise ValueError("journaled handoff is malformed")
            expected = central_bridge_action_fingerprint(action, self.worker_id)
            if not isinstance(fingerprint, str) or not hmac.compare_digest(expected, fingerprint):
                raise ValueError("journaled handoff fingerprint does not match its immutable action")
            return self.execute_once_with_journal(action, authorization, journal, fingerprint)
        except Exception as exc:
            return {"status": "rejected", "action_id": str(action_id or ""),
                    "execution_attempted": False, "retry_allowed": False,
                    "reason": _safe_diagnostic(exc)}

    def execute_once_with_journal(self, action, authorization, journal, fingerprint):
        """One-shot execution primitive used by the authenticated account worker.

        The signed BOT authorization is checked before the durable claim. The
        claim is committed before execute() can reach a broker method. A second
        invocation (including after process restart) receives already_claimed
        and MUST NOT call the broker again. The local result is persisted as
        evidence only; it is never a broker confirmation.
        """
        if not isinstance(action, dict):
            return {"status": "rejected", "execution_attempted": False,
                    "reason": "action must be an object"}
        if journal is None:
            return {"status": "rejected", "execution_attempted": False,
                    "reason": "durable action journal is required"}
        claim = getattr(journal, "claim_central_action_handoff_execution", None)
        save = getattr(journal, "record_central_action_execution_result", None)
        if not callable(claim) or not callable(save):
            return {"status": "rejected", "execution_attempted": False,
                    "reason": "journal does not support journal-linked one-shot handoff execution"}
        aid = str(action.get("id") or "")
        try:
            # Signature, expiry, worker/account/lease binding and OPEN's genuine
            # tick-momentum approval are verified before consuming the claim.
            self._authorize(action, authorization)
            if str(action.get("account_id") or "") != self.account_id:
                raise PermissionError("action account does not match executor assignment")
            if str(action.get("lease_id") or "") != self.lease_id:
                raise PermissionError("action lease does not match executor assignment")
            if str(action.get("worker_id") or "") != self.worker_id:
                raise PermissionError("action worker does not match executor assignment")
            # Do not consume the durable one-shot latch for an assignment that
            # is already expired. execute() checks again after the claim to close
            # the race where the lease expires between this check and broker use.
            self._assert_lease_active()
            # Fresh provider check immediately before consuming the one-shot claim.
            self._assert_provider_authority()
            acquired = claim(aid, fingerprint, self.account_id, self.lease_id, self.worker_id)
            if acquired is not True:
                return {"status": "already_claimed", "action_id": aid,
                        "execution_attempted": False, "retry_allowed": False,
                        "reason": "durable execution claim already exists; reconcile broker state"}
        except Exception as exc:
            return {"status": "rejected", "action_id": aid,
                    "execution_attempted": False, "retry_allowed": False,
                    "reason": _safe_diagnostic(exc)}

        # From this line onward the journal is recovery_required. Even if the
        # broker adapter raises or the process crashes, automatic resend is off.
        result = self.execute(action, authorization)
        try:
            save(aid, fingerprint, self.account_id, self.lease_id, result)
        except Exception as exc:
            # Do not call execute again. The durable claim remains latched and
            # recovery reporting must resolve this action from fresh broker facts.
            return {"status": "unknown", "action_id": aid,
                    "execution_attempted": bool(result.get("execution_attempted", True)),
                    "retry_allowed": False,
                    "reason": "broker outcome could not be durably recorded: %s" % _safe_diagnostic(exc),
                    "local_execution_result": result}
        return result

    @staticmethod
    def bridge_report_status(execution_result):
        """Map a local executor outcome to a BOT report without claiming broker confirmation.

        A successful order_send is only SUBMITTED until independent broker-state
        reconciliation proves the resulting position/deal. UNKNOWN is never retried.
        """
        if not isinstance(execution_result, dict):
            return "ambiguous", {"reason": "executor returned a malformed result",
                                  "execution_attempted": True, "retry_allowed": False}
        state = str(execution_result.get("status") or "").lower()
        if state in ("submitted", "completed"):
            return "submitted", execution_result
        if state == "rejected":
            return "rejected", execution_result
        if state == "unknown":
            return "ambiguous", execution_result
        # Any unrecognized state after entering the executor is treated as uncertain.
        return "ambiguous", {"reason": "unrecognized executor outcome",
                              "execution_attempted": bool(execution_result.get("execution_attempted", True)),
                              "retry_allowed": False}

    @staticmethod
    def _broker_result(action_id, kind, result):
        if not isinstance(result, dict):
            return {"status": "unknown", "action_id": action_id, "action_type": kind,
                    "execution_attempted": True, "reason": "broker returned malformed execution result",
                    "retry_allowed": False}
        if result.get("ok") is True:
            return {"status": "submitted", "action_id": action_id, "action_type": kind,
                    "execution_attempted": True, "broker_result": result,
                    "retry_allowed": False,
                    "reason": "broker accepted request; fresh broker evidence is still required"}
        return {"status": "rejected", "action_id": action_id, "action_type": kind,
                "execution_attempted": True, "broker_result": result,
                "retry_allowed": False}

def validate_recovery_records_for_transport(records):
    """Reject corrupt local recovery identities before consuming a server message sequence."""
    if not isinstance(records, list) or not records or len(records) > 100:
        raise ValueError("recovery records must be a non-empty list of at most 100 items")
    seen = set()
    safe = []
    for row in records:
        if not isinstance(row, dict):
            raise ValueError("recovery journal contains a non-object record")
        action_id = row.get("action_id")
        origin_worker_id = row.get("origin_worker_id")
        origin_lease_id = row.get("origin_lease_id")
        journal_state = row.get("journal_state")
        fingerprint = row.get("fingerprint")
        if (not isinstance(action_id, str) or not action_id.strip() or len(action_id) > 128
                or action_id in seen
                or not isinstance(origin_worker_id, str) or not origin_worker_id.strip() or len(origin_worker_id) > 128
                or not isinstance(origin_lease_id, str) or not origin_lease_id.strip() or len(origin_lease_id) > 128
                or journal_state not in ("prepared", "reported", "recovery_required")
                or not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint)):
            raise ValueError("recovery journal contains an invalid or duplicate identity record")
        seen.add(action_id)
        safe.append({"action_id":action_id, "origin_worker_id":origin_worker_id,
                     "origin_lease_id":origin_lease_id, "journal_state":journal_state,
                     "fingerprint":fingerprint})
    return safe


def recovery_page_fingerprint(records):
    """Return a deterministic SHA-256 identity for the exact ordered transport page."""
    raw = json.dumps(records, separators=(",", ":"), sort_keys=True,
                     ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_recovery_ack(response, message):
    """Accept only a complete, non-executable acknowledgement for this exact recovery message."""
    if not isinstance(response, dict) or not isinstance(message, dict):
        raise RuntimeError("BOT recovery acknowledgement or submitted message is not an object")
    for field in ("message_id", "worker_id", "account_id", "lease_id", "kind", "sequence"):
        expected = message.get(field)
        actual = response.get(field)
        if field == "sequence":
            if (isinstance(expected, bool) or not isinstance(expected, int)
                    or isinstance(actual, bool) or not isinstance(actual, int) or actual != expected):
                raise RuntimeError("BOT recovery acknowledgement does not match submitted %s" % field)
        elif not isinstance(expected, str) or not isinstance(actual, str) or actual != expected:
            raise RuntimeError("BOT recovery acknowledgement does not match submitted %s" % field)
    if message.get("kind") != "recovery_snapshot":
        raise RuntimeError("submitted bridge message is not a recovery snapshot")
    for field in ("accepted_count", "rejected_count"):
        value = response.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 100:
            raise RuntimeError("BOT recovery acknowledgement contains an invalid %s" % field)
    records = message.get("payload", {}).get("records") if isinstance(message.get("payload"), dict) else None
    if not isinstance(records, list) or len(records) > 100:
        raise RuntimeError("submitted recovery message has an invalid record collection")
    if response["accepted_count"] + response["rejected_count"] != len(records):
        raise RuntimeError("BOT recovery acknowledgement counts do not account for every submitted record")
    expected_fingerprint = recovery_page_fingerprint(records)
    actual_fingerprint = response.get("records_fingerprint")
    if (not isinstance(actual_fingerprint, str)
            or not re.fullmatch(r"[0-9a-f]{64}", actual_fingerprint)
            or not hmac.compare_digest(actual_fingerprint, expected_fingerprint)):
        raise RuntimeError("BOT recovery acknowledgement does not match the exact submitted recovery page")
    if response.get("execution_enabled") is not False or response.get("automatic_retry") is not False:
        raise RuntimeError("BOT recovery acknowledgement must keep execution and automatic retry disabled")
    return response


def classify_heartbeat_freshness(last_successful_heartbeat, now=None, heartbeat_interval=None):
    """Classify the age of the last validated BOT heartbeat without changing trading state."""
    current = time.time() if now is None else float(now)
    interval = HEARTBEAT_SECONDS if heartbeat_interval is None else float(heartbeat_interval)
    if not math.isfinite(current) or current <= 0:
        return {"status": "UNKNOWN", "reason": "invalid_clock", "age_seconds": None, "stale_after_seconds": None}
    if not math.isfinite(interval) or interval <= 0:
        return {"status": "UNKNOWN", "reason": "invalid_heartbeat_interval", "age_seconds": None, "stale_after_seconds": None}
    stale_after = max(20.0, interval * 3.0)
    if last_successful_heartbeat is None:
        return {"status": "UNKNOWN", "reason": "no_successful_heartbeat", "age_seconds": None,
                "stale_after_seconds": stale_after}
    if isinstance(last_successful_heartbeat, bool):
        return {"status": "UNKNOWN", "reason": "invalid_heartbeat_timestamp", "age_seconds": None,
                "stale_after_seconds": stale_after}
    try:
        stamp = float(last_successful_heartbeat)
    except (TypeError, ValueError, OverflowError):
        stamp = float("nan")
    if not math.isfinite(stamp) or stamp <= 0 or stamp > current + 5.0:
        return {"status": "UNKNOWN", "reason": "invalid_heartbeat_timestamp", "age_seconds": None,
                "stale_after_seconds": stale_after}
    age = max(0.0, current - stamp)
    return {"status": "STALE" if age > stale_after else "FRESH",
            "reason": "heartbeat_age_exceeded" if age > stale_after else "heartbeat_recently_acknowledged",
            "age_seconds": age, "stale_after_seconds": stale_after}



def classify_heartbeat_latency(latency_ms):
    """Classify validated heartbeat round-trip time for diagnostics only."""
    if latency_ms is None or isinstance(latency_ms, bool):
        return {"status": "UNKNOWN", "reason": "latency_unavailable"}
    try:
        value = float(latency_ms)
    except (TypeError, ValueError, OverflowError):
        value = float("nan")
    if not math.isfinite(value) or value < 0:
        return {"status": "UNKNOWN", "reason": "invalid_latency"}
    status = "NORMAL" if value <= 500.0 else "ELEVATED" if value <= 1500.0 else "SLOW"
    return {"status": status, "latency_ms": round(value, 1), "reason": "measured_round_trip"}

def validate_heartbeat_ack(response, expected_worker_id, expected_sequence):
    """Accept only a complete acknowledgement for this worker and exact heartbeat sequence."""
    if not isinstance(response, dict):
        raise RuntimeError("BOT heartbeat endpoint returned a non-object acknowledgement")
    if (isinstance(expected_sequence, bool) or not isinstance(expected_sequence, int)
            or expected_sequence <= 0 or expected_sequence > 9223372036854775807):
        raise RuntimeError("connector heartbeat sequence is invalid")
    acknowledged_sequence = response.get("heartbeat_sequence")
    if (isinstance(acknowledged_sequence, bool) or not isinstance(acknowledged_sequence, int)
            or acknowledged_sequence != expected_sequence):
        raise RuntimeError("BOT heartbeat acknowledgement does not match the sent heartbeat sequence")
    try:
        server_time = float(response.get("server_time"))
        lease_ttl = int(response.get("lease_ttl_seconds"))
    except (TypeError, ValueError):
        raise RuntimeError("BOT heartbeat acknowledgement is missing valid server time or lease TTL")
    if not math.isfinite(server_time) or server_time <= 0:
        raise RuntimeError("BOT heartbeat acknowledgement contains invalid server time")
    if not 30 <= lease_ttl <= 600:
        raise RuntimeError("BOT heartbeat acknowledgement contains an invalid lease TTL")
    if not expected_worker_id or str(response.get("worker_id", "")) != str(expected_worker_id):
        raise RuntimeError("BOT heartbeat acknowledgement belongs to a different or unknown worker")
    assignments, commands = response.get("assignments"), response.get("commands")
    if not isinstance(assignments, list) or len(assignments) > 256 or not isinstance(commands, list) or len(commands) > 500:
        raise RuntimeError("BOT heartbeat acknowledgement is missing or exceeds assignment/command limits")
    seen_accounts, seen_commands = set(), set()
    # One connector host must never start two isolated workers against the same
    # broker login/server identity. The backend scheduler owns the global lock;
    # this local heartbeat fence catches duplicate or corrupted batch delivery.
    seen_broker_identities = set()
    for assignment in assignments:
        if not isinstance(assignment, dict):
            raise RuntimeError("BOT heartbeat acknowledgement contains a malformed account assignment")
        required = ("account_id", "login", "server", "mode", "entries_allowed", "lease_expires_at", "worker_id", "lease_id")
        if any(k not in assignment for k in required):
            raise RuntimeError("BOT heartbeat acknowledgement contains an incomplete account assignment")
        aid = str(assignment.get("account_id", ""))
        if not aid or aid in seen_accounts or str(assignment.get("worker_id")) != str(expected_worker_id):
            raise RuntimeError("BOT heartbeat acknowledgement contains a duplicate or foreign account assignment")
        try:
            broker_identity = validate_broker_assignment_identity(assignment)
        except (TypeError, ValueError) as identity_exc:
            raise RuntimeError("BOT heartbeat acknowledgement contains an invalid broker account identity: %s" % identity_exc)
        broker_key = (broker_identity["server"].casefold(), broker_identity["login"])
        if broker_key in seen_broker_identities:
            raise RuntimeError("BOT heartbeat acknowledgement assigns the same broker login/server to multiple accounts")
        seen_broker_identities.add(broker_key)
        if not isinstance(assignment.get("entries_allowed"), bool):
            raise RuntimeError("BOT heartbeat acknowledgement contains invalid account permissions")
        try: lease_expiry = float(assignment.get("lease_expires_at"))
        except (TypeError, ValueError, OverflowError):
            raise RuntimeError("BOT heartbeat acknowledgement contains an invalid account lease")
        if not math.isfinite(lease_expiry) or lease_expiry <= server_time:
            raise RuntimeError("BOT heartbeat acknowledgement contains an expired account lease")
        seen_accounts.add(aid)
    assigned_account_ids = seen_accounts
    for command in commands:
        try:
            normalized_command = validate_worker_command_envelope(
                command, assigned_account_ids=assigned_account_ids, server_time=server_time)
        except (TypeError, ValueError) as command_exc:
            raise RuntimeError("BOT heartbeat acknowledgement contains an invalid command envelope: %s" % command_exc)
        cid = normalized_command["command_id"]
        if cid in seen_commands:
            raise RuntimeError("BOT heartbeat acknowledgement contains a duplicate command ID")
        seen_commands.add(cid)
    return server_time


def validate_worker_command_envelope(command, assigned_account_ids=None, server_time=None):
    """Validate the exact v1 command envelope before it can enter dispatch.

    This validates transport identity and shape only; execution permission and
    trading risk checks remain separate downstream gates.
    """
    if not isinstance(command, dict):
        raise ValueError("command envelope must be an object")
    required = {"command_id", "account_id", "type", "expires_at"}
    if set(command) != required:
        raise ValueError("command envelope must contain exactly command_id, account_id, type and expires_at")
    cid = command.get("command_id")
    if not isinstance(cid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", cid):
        raise ValueError("command ID must be a bounded safe identifier")
    aid = command.get("account_id")
    if not isinstance(aid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", aid):
        raise ValueError("command account ID must be a bounded safe identifier")
    if assigned_account_ids is not None and aid not in assigned_account_ids:
        raise ValueError("command account is not assigned to this worker")
    ctype = command.get("type")
    allowed = {"START", "STOP", "CLOSE_ALL", "EMERGENCY_STOP", "RESET"}
    if not isinstance(ctype, str) or ctype not in allowed:
        raise ValueError("command type is unsupported or not canonical")
    expiry = command.get("expires_at")
    if isinstance(expiry, bool) or not isinstance(expiry, (int, float)) or not math.isfinite(float(expiry)):
        raise ValueError("command expiry must be a finite numeric timestamp")
    if float(expiry) <= 0:
        raise ValueError("command expiry must be positive")
    if server_time is not None:
        if isinstance(server_time, bool) or not isinstance(server_time, (int, float)) or not math.isfinite(float(server_time)):
            raise ValueError("server time must be a finite numeric timestamp")
        if float(expiry) <= float(server_time):
            raise ValueError("command has expired")
    return {"command_id": cid, "account_id": aid, "type": ctype, "expires_at": float(expiry)}


def _validate_engine_config_bounds(value):
    """Bound untrusted engine-config complexity before canonical serialization."""
    nodes = 0
    stack = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > 4096 or depth > 12:
            raise ValueError("engine config exceeds structural limits")
        if isinstance(item, dict):
            if len(item) > 512:
                raise ValueError("engine config object is too large")
            for key, child in item.items():
                if not isinstance(key, str) or len(key) > 128:
                    raise ValueError("engine config contains an invalid key")
                stack.append((child, depth + 1))
        elif isinstance(item, list):
            if len(item) > 2048:
                raise ValueError("engine config array is too large")
            stack.extend((child, depth + 1) for child in item)
        elif isinstance(item, str) and len(item) > 4096:
            raise ValueError("engine config string is too large")
        elif item is not None and not isinstance(item, (str, int, float, bool)):
            raise ValueError("engine config contains a non-JSON value")

def _backend_config_fingerprint(config):
    """Recompute the BOT config consistency fingerprint with strict canonical JSON."""
    if not isinstance(config, dict):
        raise RuntimeError("BOT engine config response is not a JSON object")
    payload = {key: value for key, value in config.items() if key != "hash"}
    try:
        _validate_engine_config_bounds(payload)
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise RuntimeError("BOT engine config contains a non-canonical or oversized JSON value") from exc
    if len(canonical) > 65536:
        raise RuntimeError("BOT engine config exceeds the 65536-byte limit")
    return hashlib.sha256(canonical).hexdigest()[:16]

def validate_backend_contract(config):
    """Validate the stable API contract, not an exact BOT release string."""
    if not isinstance(config, dict):
        raise RuntimeError("BOT engine config response is not a JSON object")
    # bot_version is displayed for diagnostics only. It must never gate a
    # compatible connector/backend pair.
    actual_version = str(config.get("bot_version", "unknown")).strip() or "unknown"
    actual_protocol = config.get("connector_engine_protocol")
    schema = config.get("config_schema", config.get("version"))
    if actual_protocol != BOT_ENGINE_PROTOCOL_REQUIRED:
        raise RuntimeError("BOT connector protocol is incompatible: expected %s, received %s" %
                           (BOT_ENGINE_PROTOCOL_REQUIRED, actual_protocol))
    if schema != BACKEND_CONFIG_SCHEMA_REQUIRED:
        raise RuntimeError("BOT engine config schema is incompatible: expected %s, received %s" %
                           (BACKEND_CONFIG_SCHEMA_REQUIRED, schema))
    capabilities = config.get("capabilities")
    # Capabilities are a protocol descriptor, not arbitrary values to stringify.
    # Reject duplicates, blanks, oversized labels and non-string JSON values.
    if (not isinstance(capabilities, list) or not capabilities or len(capabilities) > 128
            or any(not isinstance(x, str) or not x or x != x.strip() or len(x) > 96 for x in capabilities)
            or len(capabilities) != len(set(capabilities))):
        raise RuntimeError("BOT backend capability descriptor is malformed")
    # The v2 heartbeat acknowledgement is mandatory: without an advertised
    # capability the connector cannot prove that Render acknowledged this exact
    # worker identity, so it must not mark the computer online.
    missing = sorted(REQUIRED_BACKEND_CAPABILITIES.difference(capabilities))
    if missing:
        raise RuntimeError("BOT backend is missing required connector capabilities: %s" % ", ".join(missing))
    fingerprint = str(config.get("hash", ""))
    if not re.fullmatch(r"[a-fA-F0-9]{16}", fingerprint):
        raise RuntimeError("BOT engine config fingerprint is missing or invalid")
    # The fingerprint is a consistency check, not an authentication mechanism;
    # HTTPS and the worker token authenticate the source. Recompute it here so
    # a truncated/corrupted or internally inconsistent config cannot be cached
    # and passed to account workers as if it were validated.
    expected_fingerprint = _backend_config_fingerprint(config)
    if not secrets.compare_digest(fingerprint.lower(), expected_fingerprint.lower()):
        raise RuntimeError("BOT engine config fingerprint does not match its contents")
    return True

def make_broker():
    if platform.system() != "Windows":
        raise RuntimeError("MT5 Python execution requires a Windows connector computer")
    return MT5Broker(os.environ.get("MT5_PATH") or None)

class FatalMismatch(Exception):
    pass

def broker_identity_matches_assignment(identity, assignment):
    """Compare a live authenticated MT5 identity with a new server assignment."""
    if not isinstance(identity, dict) or identity.get("verified") is not True or not isinstance(assignment, dict):
        return False
    expected_login = str(assignment.get("login") or "").strip()
    expected_server = str(assignment.get("server") or "").strip()
    expected_mode = str(assignment.get("mode") or "").strip().lower()
    return bool(expected_login and expected_server and expected_mode in ("demo", "live")
                and str(identity.get("login") or "").strip() == expected_login
                and str(identity.get("server") or "").strip().casefold() == expected_server.casefold()
                and str(identity.get("mode") or "").strip().lower() == expected_mode)


def validate_account_identity(account, credentials, expected_mode):
    """Fail closed unless MT5 reports the exact assigned DEMO/LIVE account and permissions."""
    expected_mode = str(expected_mode or "").strip().lower()
    if expected_mode not in ("demo", "live"):
        raise FatalMismatch("only explicitly selected DEMO or LIVE accounts may trade")
    login_ok = str(account.get("login", "")).strip() == str(credentials.get("login", "")).strip()
    server_ok = str(account.get("server", "")).strip().casefold() == str(credentials.get("server", "")).strip().casefold()
    mode_ok = str(account.get("mode", "")).strip().lower() == expected_mode
    connected_ok = bool(account.get("connected"))
    if not login_ok or not server_ok or not mode_ok or not connected_ok:
        raise FatalMismatch("MT5 account identity does not match the assigned account (login/server/mode/connection)")
    return True

def _diagnostic_category(exc):
    """Classify the concrete failing subsystem without hiding its original message."""
    msg = _safe_diagnostic(exc).lower()
    if isinstance(exc, FatalMismatch) or any(x in msg for x in ("identity", "trade permission", "demo/live", "account assignment")):
        return "account_identity_or_permissions"
    if any(x in msg for x in ("initialize failed", "terminal", "mt5", "no account info", "account_info", "terminal_info")):
        return "mt5_terminal_or_login"
    if any(x in msg for x in ("symbol_info", "symbol", "market watch")):
        return "mt5_symbol_or_market_data"
    if any(x in msg for x in ("timeout", "timed out", "connection", "network", "dns", "unreachable")):
        return "network_or_broker_connection"
    if any(x in msg for x in ("credential", "unauthorized", "forbidden", "401", "403", "password", "login")):
        return "broker_authentication"
    return "account_worker_runtime"


ACCOUNT_CONTROL_COMMAND_TYPES = frozenset({"START", "STOP", "EMERGENCY_STOP", "RESET", "CLOSE_ALL"})


def account_directory_component(account_id):
    """Return a stable, collision-resistant directory component for an account ID."""
    raw = str(account_id)
    if not raw or len(raw) > 512:
        raise ValueError("account identity is empty or too long")
    if re.fullmatch(r"[A-Za-z0-9_-]{1,80}", raw):
        return raw
    prefix = re.sub(r"[^A-Za-z0-9_-]", "_", raw)[:56] or "account"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]
    return prefix + "_" + digest


def validate_account_worker_directory(account_id, root_dir, account_dir):
    """Ensure a worker cannot attach its database and files to another account."""
    if not isinstance(account_id, str) or not account_id:
        raise ValueError("account worker requires a non-empty account identity")
    expected = os.path.realpath(os.path.join(root_dir, "accounts", account_directory_component(account_id)))
    supplied = os.path.realpath(account_dir)
    if os.path.normcase(supplied) != os.path.normcase(expected):
        raise ValueError("account worker data directory does not match its assigned account")
    return expected


def validate_account_assignment_identity(assignment, expected_account_id=None):
    """Bind an assignment to exactly one account before it reaches a worker."""
    if not isinstance(assignment, dict):
        raise ValueError("account assignment must be an object")
    aid = assignment.get("account_id")
    if (not isinstance(aid, str) or not aid or len(aid) > 200
            or not re.fullmatch(r"[A-Za-z0-9_-]+", aid)):
        raise ValueError("account assignment identity is invalid")
    if expected_account_id is not None and aid != str(expected_account_id):
        raise ValueError("account assignment belongs to a different account")
    return aid


def validate_broker_assignment_identity(assignment):
    """Fail closed on incomplete or malformed broker identity before worker launch."""
    if not isinstance(assignment, dict):
        raise ValueError("broker account assignment must be an object")
    login = assignment.get("login")
    server = assignment.get("server")
    mode = assignment.get("mode")
    if not isinstance(login, (str, int)) or isinstance(login, bool):
        raise ValueError("broker account login must be a numeric identifier")
    login_text = str(login).strip()
    if not re.fullmatch(r"[0-9]{1,20}", login_text):
        raise ValueError("broker account login must contain 1 to 20 digits")
    if not isinstance(server, str):
        raise ValueError("broker server identity must be text")
    server_text = server.strip()
    if (not server_text or len(server_text) > 128
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in server_text)):
        raise ValueError("broker server identity is empty, too long, or contains control characters")
    if mode not in ("demo", "live"):
        raise ValueError("broker account mode must be exactly demo or live")
    return {"login": login_text, "server": server_text, "mode": mode}


def validate_account_assignment_batch(assignments):
    """Reject malformed or duplicate account assignments as one atomic batch."""
    if not isinstance(assignments, list):
        raise ValueError("account assignments must be a list")
    normalized = {}
    for assignment in assignments:
        aid = validate_account_assignment_identity(assignment)
        if aid in normalized:
            raise ValueError("duplicate account assignment identity")
        normalized[aid] = assignment
    return normalized


def validate_account_control_command(command, expected_account_id=None, now_ts=None):
    """Validate one account-scoped control command before it enters a worker queue.

    This is a transport/dispatch fence only. It does not decide whether a trading
    action is safe; the engine and broker-side checks remain authoritative.
    """
    if not isinstance(command, dict):
        raise ValueError("control command must be an object")
    required = {"command_id", "account_id", "type", "expires_at"}
    if set(command) != required:
        raise ValueError("control command must contain exactly the required fields")
    cid = command.get("command_id")
    if not isinstance(cid, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", cid):
        raise ValueError("control command ID is invalid")
    aid = command.get("account_id")
    if not isinstance(aid, str) or not aid or len(aid) > 200 or not re.fullmatch(r"[A-Za-z0-9_-]+", aid):
        raise ValueError("control command account identity is invalid")
    if expected_account_id is not None and aid != str(expected_account_id):
        raise ValueError("control command belongs to a different account")
    ctype = command.get("type")
    if not isinstance(ctype, str) or ctype not in ACCOUNT_CONTROL_COMMAND_TYPES:
        raise ValueError("unsupported account control command")
    expiry = command.get("expires_at")
    if isinstance(expiry, bool) or not isinstance(expiry, (int, float)) or not math.isfinite(float(expiry)) or expiry <= 0:
        raise ValueError("control command expiry is invalid")
    if now_ts is not None:
        if isinstance(now_ts, bool) or not isinstance(now_ts, (int, float)) or not math.isfinite(float(now_ts)):
            raise ValueError("control command reference time is invalid")
        if float(expiry) <= float(now_ts):
            raise ValueError("control command has expired")
    return {"command_id": cid, "account_id": aid, "type": ctype, "expires_at": float(expiry)}


def dispatch_account_control_command(engine, command_type):
    """Single allowlisted dispatch point for account-control commands."""
    if not isinstance(command_type, str) or command_type not in ACCOUNT_CONTROL_COMMAND_TYPES:
        return "rejected", {"error": "unsupported account control command"}
    handler = getattr(engine, "handle_command", None)
    if not callable(handler):
        return "failed", {"error": "account command handler is unavailable"}
    return handler(command_type)


def validate_worker_command_ack(response, command_id):
    """Require the server to acknowledge this exact command before dispatch."""
    if not isinstance(response, dict):
        raise RuntimeError("BOT command acknowledgement is not an object")
    if str(response.get("command_id") or "") != str(command_id):
        raise RuntimeError("BOT command acknowledgement identifies a different command")
    if str(response.get("status") or "") != "acknowledged":
        raise RuntimeError("BOT command acknowledgement is missing acknowledged status")
    try:
        expiry = float(response.get("expires_at"))
    except (TypeError, ValueError, OverflowError):
        raise RuntimeError("BOT command acknowledgement has invalid expiry")
    if not math.isfinite(expiry) or expiry <= 0:
        raise RuntimeError("BOT command acknowledgement has invalid expiry")
    if not isinstance(response.get("idempotent"), bool):
        raise RuntimeError("BOT command acknowledgement is missing idempotency metadata")
    return response


def validate_worker_command_result_ack(response, command_id, expected_status):
    """Do not clear a durable result until BOT confirms its exact terminal state."""
    if not isinstance(response, dict):
        raise RuntimeError("BOT command result acknowledgement is not an object")
    if str(response.get("command_id") or "") != str(command_id):
        raise RuntimeError("BOT command result acknowledgement identifies a different command")
    if str(response.get("status") or "") != str(expected_status):
        raise RuntimeError("BOT command result acknowledgement status does not match the stored result")
    if not isinstance(response.get("idempotent"), bool):
        raise RuntimeError("BOT command result acknowledgement is missing idempotency metadata")
    return response



def validate_bridge_action_result_ack(response, action_id, expected_status):
    """Require an exact BOT acknowledgement before treating a result report as delivered.

    The connector keeps its durable journal until the server echoes the same action
    identity and state. An HTTP 200 with a stale, malformed, or mismatched body is
    not proof that the corresponding action result was committed.
    """
    if not isinstance(response, dict):
        raise RuntimeError("BOT bridge action result acknowledgement is not an object")
    returned_action_id = response.get("action_id")
    returned_status = response.get("status")
    if not isinstance(action_id, str) or not action_id.strip():
        raise RuntimeError("expected bridge action identity is invalid")
    if not isinstance(expected_status, str) or not expected_status.strip():
        raise RuntimeError("expected bridge action status is invalid")
    if not isinstance(returned_action_id, str) or returned_action_id != action_id:
        raise RuntimeError("BOT bridge action result acknowledgement identifies a different action")
    if not isinstance(returned_status, str) or returned_status.lower() != expected_status.lower():
        raise RuntimeError("BOT bridge action result acknowledgement status does not match the reported result")
    if not isinstance(response.get("idempotent"), bool):
        raise RuntimeError("BOT bridge action result acknowledgement is missing idempotency metadata")
    return response


def validate_saved_position_reconciliation_context(context):
    """Validate BOT saved-state reconciliation telemetry; it grants no execution authority."""
    if not isinstance(context, dict):
        return {"valid": False, "status": "UNKNOWN"}
    status = context.get("status")
    if status not in ("MATCHED", "LEGACY_UNVERIFIED", "QUARANTINED", "BROKER_RECOVERED"):
        return {"valid": False, "status": "UNKNOWN"}
    for field in ("broker_snapshot_complete", "historical_state_inferred"):
        if not isinstance(context.get(field), bool):
            return {"valid": False, "status": "UNKNOWN"}
    count = context.get("count", 0)
    if isinstance(count, bool) or not isinstance(count, int) or count < 0 or count > 1000:
        return {"valid": False, "status": "UNKNOWN"}
    if context.get("historical_state_inferred") is True:
        return {"valid": False, "status": "UNKNOWN"}
    if status in ("QUARANTINED", "BROKER_RECOVERED") and context.get("broker_snapshot_complete") is not True:
        return {"valid": False, "status": "UNKNOWN"}
    if context.get("execution_authorization") is not False:
        return {"valid": False, "status": "UNKNOWN"}
    return {"valid": True, "status": status, "count": count,
            "broker_snapshot_complete": context["broker_snapshot_complete"],
            "historical_state_inferred": False, "execution_authorization": False}


def validate_tick_acceleration_intelligence_context(context):
    """Validate descriptive acceleration telemetry; it grants no execution authority."""
    if not isinstance(context, dict):
        return {"valid": False, "state": "UNKNOWN"}
    allowed = {"ACCELERATING", "DECELERATING", "STEADY", "DIRECTION_REVERSAL", "INSUFFICIENT"}
    if context.get("state") not in allowed:
        return {"valid": False, "state": "UNKNOWN"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid": False, "state": "UNKNOWN"}
    if context.get("entry_authorization") is not False or context.get("execution_authorization") is not False:
        return {"valid": False, "state": "UNKNOWN"}
    count = context.get("sample_count")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0 or count > 10000:
        return {"valid": False, "state": "UNKNOWN"}
    for field in ("prior_mean_delta", "recent_mean_delta", "magnitude_change"):
        value = context.get(field)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            return {"valid": False, "state": "UNKNOWN"}
    if context["state"] != "INSUFFICIENT" and count < 4:
        return {"valid": False, "state": "UNKNOWN"}
    return {"valid": True, "state": context["state"], "sample_count": count,
            "tick_momentum_primary": True, "descriptive_only": True,
            "entry_authorization": False, "execution_authorization": False}


def validate_tick_momentum_persistence_context(context):
    """Validate descriptive tick persistence telemetry; grants no trading authority."""
    if not isinstance(context, dict):
        return {"valid":False,"state":"UNKNOWN"}
    allowed = {"STRONG_PERSISTENT","MODERATE_PERSISTENT","WEAK_PERSISTENCE","FRAGMENTED","INSUFFICIENT"}
    if context.get("state") not in allowed:
        return {"valid":False,"state":"UNKNOWN"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid":False,"state":"UNKNOWN"}
    if context.get("entry_authorization") is not False or context.get("execution_authorization") is not False:
        return {"valid":False,"state":"UNKNOWN"}
    count = context.get("sample_count")
    if isinstance(count,bool) or not isinstance(count,int) or not 0 <= count <= 10000:
        return {"valid":False,"state":"UNKNOWN"}
    if context.get("direction") not in ("FAVOURABLE","ADVERSE","NEUTRAL","UNKNOWN"):
        return {"valid":False,"state":"UNKNOWN"}
    for field, low, high in (("consistency",0.0,1.0),("directional_efficiency",0.0,1.0)):
        value=context.get(field)
        if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(float(value)) or not low <= value <= high:
            return {"valid":False,"state":"UNKNOWN"}
    for field in ("longest_run","current_run"):
        value=context.get(field)
        if isinstance(value,bool) or not isinstance(value,int) or not 0 <= value <= count:
            return {"valid":False,"state":"UNKNOWN"}
    for field in ("net_delta","path_delta"):
        value=context.get(field)
        if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(float(value)):
            return {"valid":False,"state":"UNKNOWN"}
    if context["state"] != "INSUFFICIENT" and count < 4:
        return {"valid":False,"state":"UNKNOWN"}
    return {"valid":True,"state":context["state"],"sample_count":count,
            "tick_momentum_primary":True,"descriptive_only":True,
            "entry_authorization":False,"execution_authorization":False}



def validate_tick_reversal_continuation_context(context):
    """Validate descriptive reversal/continuation telemetry; grants no authority."""
    if not isinstance(context, dict):
        return {"valid":False,"state":"UNKNOWN"}
    allowed = {"CONTINUATION","PULLBACK","REVERSAL_CANDIDATE","REVERSAL_CONFIRMED","MIXED","INSUFFICIENT"}
    if context.get("state") not in allowed:
        return {"valid":False,"state":"UNKNOWN"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid":False,"state":"UNKNOWN"}
    if context.get("entry_authorization") is not False or context.get("execution_authorization") is not False:
        return {"valid":False,"state":"UNKNOWN"}
    count=context.get("sample_count")
    if isinstance(count,bool) or not isinstance(count,int) or not 0 <= count <= 10000:
        return {"valid":False,"state":"UNKNOWN"}
    if context.get("prior_direction") not in ("FAVOURABLE","ADVERSE","NEUTRAL","UNKNOWN") or context.get("recent_direction") not in ("FAVOURABLE","ADVERSE","NEUTRAL","UNKNOWN"):
        return {"valid":False,"state":"UNKNOWN"}
    for field in ("prior_net","recent_net","opposing_ratio"):
        value=context.get(field)
        if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(float(value)):
            return {"valid":False,"state":"UNKNOWN"}
    if not 0.0 <= context["opposing_ratio"] <= 1.0:
        return {"valid":False,"state":"UNKNOWN"}
    run=context.get("recent_run")
    if isinstance(run,bool) or not isinstance(run,int) or not 0 <= run <= count:
        return {"valid":False,"state":"UNKNOWN"}
    if context["state"] != "INSUFFICIENT" and count < 8:
        return {"valid":False,"state":"UNKNOWN"}
    return {"valid":True,"state":context["state"],"sample_count":count,
            "tick_momentum_primary":True,"descriptive_only":True,
            "entry_authorization":False,"execution_authorization":False}


def validate_adaptive_tick_momentum_context(context):
    """Validate descriptive adaptive tick telemetry; grants no trading authority."""
    if not isinstance(context, dict):
        return {"valid": False, "state": "UNKNOWN"}
    allowed = {"HIGH_COHERENCE", "CHANGING_CONDITIONS", "REVERSAL_ADAPTATION", "NORMAL", "INSUFFICIENT", "UNKNOWN"}
    if context.get("state") not in allowed:
        return {"valid": False, "state": "UNKNOWN"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid": False, "state": "UNKNOWN"}
    if context.get("entry_authorization") is not False or context.get("execution_authorization") is not False or context.get("position_action_authorization") is not False:
        return {"valid": False, "state": "UNKNOWN"}
    count = context.get("sample_count")
    if isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= 10000:
        return {"valid": False, "state": "UNKNOWN"}
    window = context.get("recommended_observation_window")
    if isinstance(window, bool) or not isinstance(window, int) or not 3 <= window <= 30:
        return {"valid": False, "state": "UNKNOWN"}
    sensitivity = context.get("interpretation_sensitivity")
    if isinstance(sensitivity, bool) or not isinstance(sensitivity, (int, float)) or not math.isfinite(float(sensitivity)) or not 0.5 <= sensitivity <= 1.5:
        return {"valid": False, "state": "UNKNOWN"}
    if not isinstance(context.get("mode"), str) or not context["mode"] or len(context["mode"]) > 80:
        return {"valid": False, "state": "UNKNOWN"}
    return {"valid": True, "state": context["state"], "sample_count": count,
            "tick_momentum_primary": True, "descriptive_only": True,
            "entry_authorization": False, "execution_authorization": False}


def validate_tick_position_management_integration(context):
    """Validate integrated position-manager tick telemetry; never grants action authority."""
    if not isinstance(context, dict):
        return {"valid":False,"state":"UNKNOWN"}
    reversal_states = {"CONTINUATION","PULLBACK","REVERSAL_CANDIDATE","REVERSAL_CONFIRMED","MIXED","INSUFFICIENT"}
    adaptive_states = {"HIGH_COHERENCE","CHANGING_CONDITIONS","REVERSAL_ADAPTATION","NORMAL","INSUFFICIENT","UNKNOWN"}
    count = context.get("sample_count")
    if context.get("reversal_state") not in reversal_states or context.get("adaptive_state") not in adaptive_states:
        return {"valid":False,"state":"UNKNOWN"}
    if isinstance(count,bool) or not isinstance(count,int) or not 0 <= count <= 10000:
        return {"valid":False,"state":"UNKNOWN"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid":False,"state":"UNKNOWN"}
    if context.get("entry_authorization") is not False or context.get("execution_authorization") is not False or context.get("position_action_authorization") is not False:
        return {"valid":False,"state":"UNKNOWN"}
    return {"valid":True,"state":"VALID","sample_count":count,"tick_momentum_primary":True,
            "entry_authorization":False,"execution_authorization":False,"position_action_authorization":False}


def validate_multi_horizon_tick_momentum_context(context):
    """Validate descriptive multi-horizon tick telemetry; never grants authority."""
    if not isinstance(context, dict):
        return {"valid": False, "state": "UNKNOWN"}
    allowed = {"ALIGNED_FAVOURABLE", "ALIGNED_ADVERSE", "MICRO_DIVERGENCE", "MICRO_FADE", "MIXED", "INSUFFICIENT"}
    if context.get("state") not in allowed:
        return {"valid": False, "state": "UNKNOWN"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid": False, "state": "UNKNOWN"}
    if context.get("entry_authorization") is not False or context.get("execution_authorization") is not False:
        return {"valid": False, "state": "UNKNOWN"}
    count = context.get("sample_count")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0 or count > 10000:
        return {"valid": False, "state": "UNKNOWN"}
    for horizon_name in ("micro", "short", "broad"):
        horizon = context.get(horizon_name)
        if not isinstance(horizon, dict):
            return {"valid": False, "state": "UNKNOWN"}
        n, pressure = horizon.get("samples"), horizon.get("pressure")
        if isinstance(n, bool) or not isinstance(n, int) or n < 0 or n > 10000:
            return {"valid": False, "state": "UNKNOWN"}
        if isinstance(pressure, bool) or not isinstance(pressure, (int, float)) or not math.isfinite(float(pressure)) or not -1.0 <= pressure <= 1.0:
            return {"valid": False, "state": "UNKNOWN"}
    return {"valid": True, "state": context["state"], "sample_count": count,
            "tick_momentum_primary": True, "descriptive_only": True,
            "entry_authorization": False, "execution_authorization": False}


def validate_tick_momentum_uncertainty_context(context):
    """Validate uncertainty telemetry without granting strategy/execution authority."""
    if not isinstance(context, dict):
        return {"valid": False, "state": "UNKNOWN"}
    state = context.get("state")
    allowed = {"CLEAR", "MIXED", "INSUFFICIENT", "UNKNOWN"}
    samples = context.get("samples")
    if state not in allowed or isinstance(samples, bool) or not isinstance(samples, int) or samples < 0:
        return {"valid": False, "state": "UNKNOWN"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid": False, "state": "UNKNOWN"}
    if context.get("entry_authorization") is not False or context.get("execution_authorization") is not False:
        return {"valid": False, "state": "UNKNOWN"}
    if state == "CLEAR" and samples < 3:
        return {"valid": False, "state": "UNKNOWN"}
    return {"valid": True, "state": state, "samples": samples,
            "tick_momentum_primary": True, "descriptive_only": True,
            "entry_authorization": False, "execution_authorization": False}


def validate_tick_momentum_recovery_context(context):
    """Validate restart telemetry; missing tick history stays unknown, never guessed."""
    if not isinstance(context, dict):
        return {"valid": False, "status": "unknown", "tick_history_available": False}
    status = context.get("status")
    available = context.get("tick_history_available")
    required, observed = context.get("samples_required"), context.get("samples_observed", 0)
    inferred = context.get("historical_momentum_inferred")
    if status not in ("awaiting_fresh_ticks", "ready", "unknown"):
        return {"valid": False, "status": "unknown", "tick_history_available": False}
    if not isinstance(available, bool) or not isinstance(inferred, bool) or inferred:
        return {"valid": False, "status": "unknown", "tick_history_available": False}
    if isinstance(required, bool) or not isinstance(required, int) or not 2 <= required <= 100:
        return {"valid": False, "status": "unknown", "tick_history_available": False}
    if isinstance(observed, bool) or not isinstance(observed, int) or not 0 <= observed <= required:
        return {"valid": False, "status": "unknown", "tick_history_available": False}
    if status == "awaiting_fresh_ticks" and (available or observed >= required):
        return {"valid": False, "status": "unknown", "tick_history_available": False}
    if context.get("descriptive_only") is not True or context.get("entry_authorization") is not False:
        return {"valid": False, "status": "unknown", "tick_history_available": False}
    return {"valid": True, "status": status, "tick_history_available": available,
            "samples_required": required, "samples_observed": observed,
            "historical_momentum_inferred": False, "descriptive_only": True,
            "entry_authorization": False}


def validate_market_phase_context(context):
    """Validate descriptive phase telemetry; never authorize or block entries."""
    if not isinstance(context, dict):
        return {"valid": False, "phase": "unknown", "confidence": 0.0}
    allowed = {"unknown", "compression", "emergence", "trending", "acceleration",
               "maturity", "exhaustion", "unstable"}
    phase = str(context.get("phase") or "unknown").strip().lower()
    confidence = context.get("phase_confidence", 0.0)
    if phase not in allowed or isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        return {"valid": False, "phase": "unknown", "confidence": 0.0}
    if not math.isfinite(float(confidence)) or not 0.0 <= float(confidence) <= 1.0:
        return {"valid": False, "phase": "unknown", "confidence": 0.0}
    return {"valid": True, "phase": phase, "confidence": round(float(confidence), 3),
            "descriptive_only": True, "entry_authorization": False}


def validate_multi_timeframe_context(context):
    """Validate M1/M5/M15 telemetry without treating it as entry permission."""
    if not isinstance(context, dict):
        return {"valid": False, "status": "unknown", "timeframes": {}}
    frames = context.get("timeframes")
    if not isinstance(frames, dict) or set(frames) != {"M1", "M5", "M15"}:
        return {"valid": False, "status": "unknown", "timeframes": {}}
    clean = {}
    for tf in ("M1", "M5", "M15"):
        value = frames.get(tf)
        if isinstance(value, bool) or not isinstance(value, int) or value not in (-1, 0, 1):
            return {"valid": False, "status": "unknown", "timeframes": {}}
        clean[tf] = value
    available, agreement, status = context.get("available_count"), context.get("agreement"), context.get("status")
    if isinstance(available, bool) or not isinstance(available, int) or available != sum(v != 0 for v in clean.values()):
        return {"valid": False, "status": "unknown", "timeframes": {}}
    if isinstance(agreement, bool) or not isinstance(agreement, (int, float)) or not math.isfinite(float(agreement)) or not -1 <= float(agreement) <= 1:
        return {"valid": False, "status": "unknown", "timeframes": {}}
    if status not in ("incomplete", "aligned_bullish", "aligned_bearish", "mixed", "conflicted"):
        return {"valid": False, "status": "unknown", "timeframes": {}}
    if context.get("descriptive_only") is not True or context.get("entry_authorization") is not False:
        return {"valid": False, "status": "unknown", "timeframes": {}}
    return {"valid": True, "status": status, "timeframes": clean, "available_count": available,
            "agreement": round(float(agreement), 3), "descriptive_only": True, "entry_authorization": False}


def validate_market_data_quality_context(context):
    """Validate BOT market-data quality telemetry; it is never an entry gate."""
    if not isinstance(context, dict):
        return {"valid": False, "status": "unknown", "issues": ["invalid_context"]}
    status, quality, count, issues = (context.get("status"), context.get("quality"),
                                      context.get("sample_count"), context.get("issues"))
    if status not in ("healthy", "degraded", "unknown"):
        return {"valid": False, "status": "unknown", "issues": ["invalid_status"]}
    if isinstance(quality, bool) or not isinstance(quality, (int, float)) or not math.isfinite(float(quality)) or not 0 <= quality <= 1:
        return {"valid": False, "status": "unknown", "issues": ["invalid_quality"]}
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        return {"valid": False, "status": "unknown", "issues": ["invalid_sample_count"]}
    allowed = {"insufficient_samples", "invalid_row", "missing_or_non_numeric_quote", "invalid_quote_values",
               "duplicate_timestamp", "out_of_order_timestamp", "future_timestamp", "stale_timestamp",
               "insufficient_valid_samples"}
    if not isinstance(issues, list) or any(not isinstance(x, str) or x not in allowed for x in issues):
        return {"valid": False, "status": "unknown", "issues": ["invalid_issue_list"]}
    if context.get("descriptive_only") is not True or context.get("entry_authorization") is not False:
        return {"valid": False, "status": "unknown", "issues": ["entry_authorization_forbidden"]}
    if status == "healthy" and issues:
        return {"valid": False, "status": "unknown", "issues": ["healthy_status_has_issues"]}
    return {"valid": True, "status": status, "quality": round(float(quality), 3),
            "sample_count": count, "issues": list(issues), "descriptive_only": True,
            "entry_authorization": False}


def validate_broker_position_snapshot(positions):
    """Validate a complete account-wide MT5 position observation before publishing.

    An invalid row must make the whole observation UNKNOWN; silently dropping or
    nulling a field could make central recovery mistake incomplete evidence for
    a broker-confirmed flat/changed position set.
    """
    if not isinstance(positions, (list, tuple)) or len(positions) > 1000:
        raise ValueError("broker position observation is not a complete bounded list")
    seen_tickets, seen_identifiers = set(), set()
    numeric_positive = ("volume", "price_open", "price_current", "time")
    numeric_nonnegative = ("sl", "tp")
    numeric_finite = ("profit", "swap")
    for row in positions:
        if not isinstance(row, dict):
            raise ValueError("broker position row is not an object")
        ticket, identifier = str(row.get("ticket") or ""), str(row.get("identifier") or "")
        symbol = str(row.get("symbol") or "")
        if not ticket.isdigit() or int(ticket) <= 0 or not identifier.isdigit() or int(identifier) <= 0:
            raise ValueError("broker position has missing or invalid ticket/identifier")
        if ticket in seen_tickets or identifier in seen_identifiers:
            raise ValueError("broker position ticket/identifier is duplicated")
        seen_tickets.add(ticket); seen_identifiers.add(identifier)
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", symbol):
            raise ValueError("broker position symbol is missing or invalid")
        if str(row.get("side") or "").upper() not in ("BUY", "SELL"):
            raise ValueError("broker position side is invalid")
        magic = row.get("magic")
        if isinstance(magic, bool) or not isinstance(magic, int) or magic < 0:
            raise ValueError("broker position magic number is invalid")
        for key in numeric_positive + numeric_nonnegative + numeric_finite:
            value = row.get(key)
            if isinstance(value, bool):
                raise ValueError("broker position %s is invalid" % key)
            try: number = float(value)
            except (TypeError, ValueError, OverflowError):
                raise ValueError("broker position %s is missing or invalid" % key)
            if not math.isfinite(number):
                raise ValueError("broker position %s is non-finite" % key)
            if key in numeric_positive and number <= 0:
                raise ValueError("broker position %s must be positive" % key)
            if key in numeric_nonnegative and number < 0:
                raise ValueError("broker position %s cannot be negative" % key)
    return True


def validate_broker_deal_snapshot(history):
    """Validate complete, bounded deal evidence; never interpret missing as no trades."""
    if not isinstance(history, dict) or history.get("scope") != "account_trade_deals" or history.get("complete") is not True:
        raise ValueError("broker deal history is not explicitly complete")
    deals = history.get("deals")
    if not isinstance(deals, list) or len(deals) > 2000 or history.get("count") != len(deals):
        raise ValueError("broker deal history count or bounds are inconsistent")
    def finite(value, name, positive=False):
        if isinstance(value, bool): raise ValueError("broker deal %s is invalid" % name)
        try: number=float(value)
        except (TypeError, ValueError, OverflowError): raise ValueError("broker deal %s is missing or invalid" % name)
        if not math.isfinite(number) or (positive and number <= 0):
            raise ValueError("broker deal %s is non-finite or non-positive" % name)
        return number
    start=finite(history.get("window_start"), "window_start", True)
    end=finite(history.get("window_end"), "window_end", True)
    finite(history.get("observed_at"), "observed_at", True)
    if end <= start:
        raise ValueError("broker deal history window is invalid")
    seen=set()
    for deal in deals:
        if not isinstance(deal, dict): raise ValueError("broker deal row is not an object")
        ticket=str(deal.get("deal_ticket") or "")
        order=str(deal.get("order_ticket") or "")
        position=str(deal.get("position_id") or "")
        symbol=str(deal.get("symbol") or "")
        if not ticket.isdigit() or int(ticket)<=0 or ticket in seen:
            raise ValueError("broker deal ticket is missing, invalid or duplicated")
        seen.add(ticket)
        if not order.isdigit() or int(order)<=0 or not position.isdigit() or int(position)<=0:
            raise ValueError("broker deal order/position identity is missing or invalid")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", symbol):
            raise ValueError("broker deal symbol is missing or invalid")
        if deal.get("type") not in (0,1):
            raise ValueError("broker deal side/type is invalid")
        finite(deal.get("volume"), "volume", True)
        finite(deal.get("price"), "price", True)
        stamp=finite(deal.get("time"), "time", True)
        if stamp < start-5 or stamp > end+5:
            raise ValueError("broker deal timestamp is outside the declared window")
        for key in ("profit", "commission", "swap"):
            finite(deal.get(key), key)
        magic=deal.get("magic")
        if isinstance(magic,bool) or not isinstance(magic,int) or magic<0:
            raise ValueError("broker deal magic number is invalid")
    return True

def reconcile_central_action_against_deals(action, execution_result, deal_snapshot, *, expected_magic=MAGIC):
    """Match a saved broker submission to a complete independent deal snapshot.

    Only exact broker order/deal identifiers plus symbol and magic can confirm a
    fill. Missing matches remain UNKNOWN; they are never treated as rejection or
    permission to resend. This routine is evidence classification only.
    """
    if not isinstance(action, dict) or not isinstance(execution_result, dict):
        raise ValueError("action and saved execution result must be objects")
    validate_broker_deal_snapshot(deal_snapshot)
    if not isinstance(expected_magic, int) or isinstance(expected_magic, bool) or expected_magic < 0:
        raise ValueError("expected broker magic is invalid")
    broker = execution_result.get("broker_result")
    if not isinstance(broker, dict):
        return {"state":"NO_MATCH_UNKNOWN","reason":"saved result has no broker identifiers",
                "matched_deal_tickets":[],"filled_volume":0.0,"observed_at":deal_snapshot["observed_at"]}
    order = str(broker.get("order") or "")
    deal = str(broker.get("deal") or "")
    symbol = str((action.get("payload") or {}).get("symbol") or "")
    if not symbol or not (order.isdigit() and int(order)>0 or deal.isdigit() and int(deal)>0):
        return {"state":"NO_MATCH_UNKNOWN","reason":"saved result lacks exact order/deal identity",
                "matched_deal_tickets":[],"filled_volume":0.0,"observed_at":deal_snapshot["observed_at"]}
    matches=[]
    for row in deal_snapshot["deals"]:
        if row.get("symbol") != symbol or row.get("magic") != expected_magic:
            continue
        if (order.isdigit() and str(row.get("order_ticket")) == order) or (deal.isdigit() and str(row.get("deal_ticket")) == deal):
            matches.append(row)
    if not matches:
        return {"state":"NO_MATCH_UNKNOWN","reason":"complete snapshot contains no exact broker identifier match; no retry permitted",
                "matched_deal_tickets":[],"filled_volume":0.0,"observed_at":deal_snapshot["observed_at"]}
    tickets=sorted(str(x["deal_ticket"]) for x in matches)
    volume=sum(float(x["volume"]) for x in matches)
    requested=None
    try: requested=float((action.get("payload") or {}).get("volume"))
    except (TypeError,ValueError,OverflowError): pass
    if requested is None or not math.isfinite(requested) or requested <= 0:
        fill_state="CONFIRMED_PARTIAL"
        reason="matching broker deals found; requested volume unavailable, conservatively classified partial"
    elif volume > requested + max(1e-8, requested*1e-6):
        return {"state":"EVIDENCE_INVALID",
                "reason":"matched broker deal volume exceeds the requested volume; manual broker review required",
                "matched_deal_tickets":tickets,"filled_volume":volume,
                "requested_volume":requested,"order_ticket":order if order.isdigit() else None,
                "deal_ticket":deal if deal.isdigit() else None,"symbol":symbol,
                "magic":expected_magic,"observed_at":deal_snapshot["observed_at"]}
    elif volume + max(1e-8, requested*1e-6) >= requested:
        fill_state="CONFIRMED_FULL"; reason="exact broker order/deal identity and complete deal evidence match"
    else:
        fill_state="CONFIRMED_PARTIAL"; reason="exact broker order/deal identity confirms a partial fill"
    return {"state":fill_state,"reason":reason,"matched_deal_tickets":tickets,
            "filled_volume":volume,"requested_volume":requested,
            "order_ticket":order if order.isdigit() else None,
            "deal_ticket":deal if deal.isdigit() else None,
            "symbol":symbol,"magic":expected_magic,"observed_at":deal_snapshot["observed_at"]}


class AccountRunner(threading.Thread):
    def __init__(self, conn, assignment):
        super().__init__(daemon=False, name="runner-" + assignment["account_id"][:6])
        self.conn, self.a = conn, assignment
        self.engine, self.stop_evt, self.state = None, threading.Event(), "starting"
        self.broker_readiness = {"status": "WAITING", "ready_for_new_entries": False,
                                 "blockers": ["broker_login_not_yet_verified"]}
        self.broker_identity = {"verified": False, "status": "WAITING"}
        self.broker_specification = None
        self.cmds = queue.Queue()
        self.pending_command_ids = set()
        self.pending_command_lock = threading.Lock()
        # Restore accepted-but-not-yet-terminal commands before polling the file
        # handoff. This closes the crash window between durable acceptance and
        # removal of commands.json.
        try:
            for _saved_command in self.conn.store.pending_account_control_commands(self.a.get("account_id")):
                _saved_id = _saved_command["command_id"]
                self.pending_command_ids.add(_saved_id)
                self.cmds.put((_saved_id,_saved_command["type"],_saved_command["expires_at"]))
        except Exception as _restore_exc:
            log.error("could not restore durable account commands for %s: %s",
                      self.a.get("account_id"),_safe_diagnostic(_restore_exc))
            raise RuntimeError("durable account command recovery failed; refusing worker startup") from _restore_exc
        self.server_time_offset = None
        self.issue = None
        self.last_successful_connection_at = None
        self.progress_ts = time.time()
        self.bridge = None
        self.bridge_last_sent = {"account_snapshot": 0.0, "market_snapshot": 0.0,
                                 "position_snapshot": 0.0, "trade_history_snapshot": 0.0,
                                 "pending_order_snapshot": 0.0, "deal_history_snapshot": 0.0,
                                 "history_order_snapshot": 0.0,
                                 "strategy_state_snapshot": 0.0, "connector_health": 0.0}
        self.bridge_last_error = None
        self.bridge_position_snapshot_state = "UNKNOWN"
        self.bridge_position_snapshot_error = "no_successful_position_snapshot_yet"
        self.bridge_position_snapshot_observed_at = None
        self.bridge_sent_counts = collections.Counter()
        self.bridge_action_stager = None
        self.bridge_action_preflight_executor = None
        self.active_broker = None
        self.bridge_last_action_execution = 0.0
        self.tick_publisher = None
        self.bridge_last_action_poll = 0.0
        self.bridge_last_margin_poll = 0.0
        self.bridge_last_recovery_report = 0.0
        self.bridge_handoff_recovery_checked = False
        try:
            worker_id = (self.conn.cfg or {}).get("worker_id")
            self.bridge = CentralBridgeTransport(self.conn.client, worker_id, self.conn.store)
            self.bridge_action_stager = CentralBridgeActionStager(
                self.bridge, self.a.get("account_id"), self.a.get("lease_id"))
            self.bridge_action_preflight_executor = CentralBridgeActionExecutor(
                None, self.a.get("account_id"), self.a.get("lease_id"), worker_id,
                authorization_validator=verify_central_bridge_authorization,
                entries_allowed=self.a.get("entries_allowed") is True,
                authority_validator=lambda: require_connector_execution_authority(
                    getattr(self.conn.client, "expected_wave", None)))
        except Exception as bridge_exc:
            # The local trading loop remains operational in this staged release.
            # Central telemetry is marked unavailable and retried; it never gates entries.
            log.warning("central snapshot transport unavailable for account %s: %s",
                        self.a.get("account_id"), _safe_diagnostic(bridge_exc))
    def mark_progress(self):
        self.progress_ts = time.time()
    def apply(self, a, server_time):
        # Fence the previously issued executor before publishing a replacement
        # assignment. This matters when a lease is superseded while an older
        # executor reference is still held by an in-flight dispatch path: that
        # reference must not remain authorized merely because its old deadline
        # has not elapsed yet.
        previous_lease = str((self.a or {}).get("lease_id") or "")
        incoming_lease = str((a or {}).get("lease_id") or "")
        if previous_lease and incoming_lease and previous_lease != incoming_lease:
            old_executor = self.bridge_action_preflight_executor
            if old_executor is not None:
                old_executor.entries_allowed = False
                old_executor.lease_deadline = 0.0
            log.info("account %s lease superseded; prior central execution authorization fenced before renewal",
                     str((self.a or {}).get("account_id") or "")[:80])
        # A lease renewal may keep the same authenticated broker session. A
        # reassignment to another login/server/mode must not reuse that session:
        # terminate this isolated worker so the coordinator starts a fresh one
        # and MT5 is initialized with the newly assigned credentials.
        if (self.active_broker is not None and self.broker_identity.get("verified") is True
                and not broker_identity_matches_assignment(self.broker_identity, a)):
            log.critical("account %s assignment identity changed while its MT5 session was active; stopping the old worker before reconnecting",
                         str((self.a or {}).get("account_id") or "")[:80])
            self.stop_evt.set()
            return False
        self.a = a
        if self.broker_identity.get("verified") is True:
            self.broker_identity["worker_id"] = str((self.conn.cfg or {}).get("worker_id") or "")
            self.broker_identity["lease_id"] = str(a.get("lease_id") or "")
            self.broker_identity["account_id"] = str(a.get("account_id") or "")
        if self.bridge:
            self.bridge_action_stager = CentralBridgeActionStager(
                self.bridge, a.get("account_id"), a.get("lease_id"))
            self.bridge_action_preflight_executor = CentralBridgeActionExecutor(
                self.active_broker, a.get("account_id"), a.get("lease_id"),
                (self.conn.cfg or {}).get("worker_id"),
                authorization_validator=verify_central_bridge_authorization,
                entries_allowed=a.get("entries_allowed") is True,
                authority_validator=lambda: require_connector_execution_authority(
                    getattr(self.conn.client, "expected_wave", None)))
            self.bridge_handoff_recovery_checked = False
        e = self.engine
        if self.bridge_action_preflight_executor:
            self.bridge_action_preflight_executor.entries_allowed = a.get("entries_allowed") is True
        if e:
            e.entries_allowed, e.server_reason = bool(a["entries_allowed"]), a.get("entries_reason")
            e.licence_key = a.get("licence_key")
            e.lease_deadline = time.monotonic() + (a["lease_expires_at"] - server_time) - 5
        if self.bridge_action_preflight_executor:
            self.bridge_action_preflight_executor.lease_deadline = (
                e.lease_deadline if e else time.monotonic() + (a["lease_expires_at"] - server_time) - 5)
    def stop(self):
        self.stop_evt.set()
    def queue_command(self, command_id, command_type, expires_at=None):
        command = {"command_id": command_id, "account_id": str((self.a or {}).get("account_id") or ""),
                   "type": command_type, "expires_at": expires_at}
        try:
            normalized = validate_account_control_command(command, expected_account_id=(self.a or {}).get("account_id"))
        except (TypeError, ValueError) as exc:
            log.error("refusing invalid command before account queueing: %s", _safe_diagnostic(exc))
            return False
        cid = normalized["command_id"]
        try:
            durable_state = self.conn.store.enqueue_account_control_command(normalized)
        except Exception as exc:
            log.error("command %s was not accepted because durable queue persistence failed: %s",
                      cid,_safe_diagnostic(exc))
            return False
        if durable_state != "queued":
            # Exact replay of a terminal or already-progressed command is safe;
            # never enqueue it again merely because its transport copy reappeared.
            return True
        with self.pending_command_lock:
            if cid in self.pending_command_ids:
                return True
            self.pending_command_ids.add(cid)
            self.cmds.put((cid, normalized["type"], normalized["expires_at"]))
            return True
    def run(self):
        backoff = 2
        while not self.stop_evt.is_set():
            broker = None
            eng = None
            connected_at = None
            registered_password = None
            creds = None
            try:
                self.broker_identity = {"verified": False, "status": "VERIFYING",
                                        "account_id": str(self.a.get("account_id") or ""),
                                        "worker_id": str((self.conn.cfg or {}).get("worker_id") or ""),
                                        "lease_id": str(self.a.get("lease_id") or "")}
                self.broker_specification = None
                self.mark_progress()
                creds = self.conn.client.call("POST", "/api/v1/workers/accounts/%s/credentials" % self.a["account_id"], {})
                self.mark_progress()
                if not isinstance(creds, dict):
                    raise ValueError("credential service returned an invalid response")
                required_credential_fields = ("login", "password", "server")
                if any(not isinstance(creds.get(k), str) or not creds.get(k).strip()
                       for k in required_credential_fields):
                    raise ValueError("credential service returned incomplete account credentials")
                registered_password = creds["password"]
                Redactor.add_secret(registered_password)
                broker = make_broker()
                self.state = "connecting"
                self.mark_progress()
                broker.connect(creds["login"], registered_password, creds["server"], self.a["mode"])
                # The password is no longer needed after initialize/login. Keep
                # login and server only for the subsequent account-identity check.
                password_for_redaction = registered_password
                creds["password"] = None
                Redactor.remove_secret(password_for_redaction)
                registered_password = None
                connected_at = time.monotonic()
                self.mark_progress()
                acct = broker.account()
                validate_account_identity(acct, creds, self.a["mode"])
                self.broker_identity = {
                    "verified": True, "status": "VERIFIED",
                    "account_id": str(self.a.get("account_id") or ""),
                    "worker_id": str((self.conn.cfg or {}).get("worker_id") or ""),
                    "lease_id": str(self.a.get("lease_id") or ""),
                    "login": str(acct.get("login") or ""),
                    "server": str(acct.get("server") or ""),
                    "mode": str(acct.get("mode") or "").lower(),
                    "company": str(acct.get("company") or "")[:120],
                    "verified_at": time.time(),
                }
                self.broker_readiness = dict(acct.get("broker_readiness") or {})
                self.broker_readiness["status"] = ("READY" if self.broker_readiness.get("ready_for_new_entries") else "CONNECTED_TRADING_DISABLED")
                # A broker-connected account with trading disabled may still have
                # existing positions that require supervision. Do not kill its
                # manager; the BOT's existing entry_block_reason() prevents entries.
                if isinstance(self.issue, dict) and self.issue.get("status") == "ACTIVE":
                    self.issue.update(status="RESOLVED", resolved_at=time.time())
                self.last_successful_connection_at = time.time()
                cfg = (self.conn.engine_cfg or {}).get("supervisor")
                eng = AccountEngine(broker, self.conn.store, self.a["account_id"], self.a["mode"], self.a.get("licence_key"), cfg, self.a.get("symbol_hint"))
                eng.central_execution_mode = bool(
                    str(os.environ.get("GS_CENTRAL_EXECUTION_ENABLED", "false")).strip().lower()
                    in ("1", "true", "yes", "on"))
                # When central execution is enabled, the connector must not run
                # the local Supervisor. Render's central Position Manager creates
                # the signed management intents; this engine only observes MT5,
                # reconciles broker state and publishes fresh ticks/snapshots.
                eng.central_management_mode = bool(
                    eng.central_execution_mode and self.bridge and self.a.get("lease_id"))
                if eng.central_execution_mode and (not self.bridge or not self.a.get("lease_id")):
                    log.error("central execution is enabled but the authenticated bridge/lease is unavailable; local entries remain disabled")
                eng.start()
                symbol_check = broker.symbol_readiness(eng.symbol)
                self.broker_readiness["symbol"] = symbol_check
                self.broker_specification = dict(symbol_check.get("specification") or {})
                if not symbol_check.get("ready_for_new_entries"):
                    self.broker_readiness.setdefault("blockers", []).extend(symbol_check.get("blockers", []))
                self.broker_readiness["ready_for_new_entries"] = bool(
                    self.broker_readiness.get("ready_for_new_entries") and symbol_check.get("ready_for_new_entries"))
                self.broker_readiness["status"] = ("READY" if self.broker_readiness["ready_for_new_entries"]
                                                     else "CONNECTED_NOT_TRADE_READY")
                self.engine, self.state, backoff = eng, "running", 2
                # This exact broker object belongs to the credentials and account
                # identity just authenticated above. No executor is broker-enabled
                # before this assignment.
                self.active_broker = broker
                if self.bridge and self.a.get("lease_id"):
                    try:
                        self.tick_publisher = CentralTickPublisher(self.bridge, self.conn.store,
                            self.a["account_id"], self.a["lease_id"], eng.symbol)
                        self.tick_publisher.start()
                    except Exception as tick_exc:
                        self.tick_publisher = None
                        log.warning("central tick publisher unavailable for account %s: %s",
                                    self.a.get("account_id"), _safe_diagnostic(tick_exc))
                self.apply(self.a, self.conn.server_time or time.time())
                last_mt5_health_check = 0.0
                while not self.stop_evt.is_set():
                    self._drain_commands()
                    now_health = time.monotonic()
                    if now_health - last_mt5_health_check >= 5.0:
                        health = broker.check_connection_health()
                        self.broker_readiness["last_health_check"] = health
                        last_mt5_health_check = now_health
                    self.mark_progress()
                    eng.step()
                    # Persist the exact quote observation consumed by the local engine.
                    # Capture is local-only; the publisher performs network I/O on its own thread.
                    if self.tick_publisher:
                        self.tick_publisher.capture(eng)
                    # Publish broker-observed state to Render independently of the
                    # local strategy loop. Snapshot failures are telemetry failures
                    # only: they never approve, block, delay, or alter an entry.
                    self._publish_central_snapshots(broker, eng)
                    self._process_central_margin_requests(broker)
                    self._report_central_recovery()
                    if self.active_broker and self.bridge:
                        now_recon = time.monotonic()
                        if now_recon - getattr(self, "bridge_last_reconciliation", 0.0) >= 15.0:
                            self.bridge_last_reconciliation = now_recon
                            try:
                                recon_results = self._reconcile_pending_central_action_evidence()
                                self._deliver_saved_central_reconciliation_reports()
                                if recon_results:
                                    log.info("central broker reconciliation saved for account %s: %s",
                                             self.a.get("account_id"), recon_results[:20])
                            except Exception as recon_exc:
                                log.warning("central broker reconciliation remains UNKNOWN for account %s: %s",
                                            self.a.get("account_id"), _safe_diagnostic(recon_exc))
                    self._poll_and_stage_central_actions()
                    self.mark_progress()
                    if connected_at is not None and time.monotonic() - connected_at >= 30.0:
                        # Reset the retry ramp only after a sustained healthy broker session.
                        backoff = 2
                        connected_at = None
                    self.stop_evt.wait(POLL_DELAY)
            except FatalMismatch as e:
                self.state = "blocked_account_mismatch"
                self.broker_readiness = {"status": "IDENTITY_MISMATCH", "ready_for_new_entries": False,
                                         "blockers": ["assigned_account_identity_not_verified"], "checked_at": time.time()}
                self.issue = {"status": "ACTIVE", "category": _diagnostic_category(e), "message": _safe_diagnostic(e), "occurred_at": time.time(), "account_id": self.a.get("account_id"), "account_login": str(self.a.get("login") or ""), "broker_server": str(self.a.get("server") or "")}
                self.mark_progress()
                log.error("%s", _safe_diagnostic(e))
                self.engine = None
                self.broker_identity = {"verified": False, "status": "IDENTITY_MISMATCH"}
                self.broker_specification = None
                self.stop_evt.wait(30)
            except Exception as e:
                self.state = "reconnecting"
                self.broker_readiness = {"status": "CONNECTION_FAILED", "ready_for_new_entries": False,
                                         "blockers": [_diagnostic_category(e)], "last_error": _safe_diagnostic(e),
                                         "checked_at": time.time()}
                self.issue = {"status": "ACTIVE", "category": _diagnostic_category(e), "message": _safe_diagnostic(e), "occurred_at": time.time(), "account_id": self.a.get("account_id"), "account_login": str(self.a.get("login") or ""), "broker_server": str(self.a.get("server") or "")}
                self.mark_progress()
                log.warning("runner error: %s", _safe_diagnostic(e))
                if self.engine:
                    try: self.engine.acct = dict(self.engine.acct or {}, connected=False)
                    except Exception: pass
                self.engine = None
                self.broker_identity = {"verified": False, "status": "CONNECTION_FAILED"}
                self.broker_specification = None
                if connected_at is not None and time.monotonic() - connected_at >= 30.0:
                    backoff = 2
                retry_delay = account_reconnect_delay(backoff)
                log.info("account %s broker reconnect scheduled in %.1fs", self.a.get("account_id"), retry_delay)
                self.stop_evt.wait(retry_delay)
                backoff = min(60, backoff * 2)
            finally:
                # Remove this worker's password from the process-wide redactor
                # on every exit path, including failed authentication/reconnect.
                if registered_password:
                    Redactor.remove_secret(registered_password)
                    registered_password = None
                if isinstance(creds, dict):
                    creds["password"] = None
                if self.tick_publisher:
                    try:
                        self.tick_publisher.stop()
                        self.tick_publisher.join(timeout=1.0)
                    except Exception:
                        log.exception("tick publisher shutdown deferred for account %s", self.a.get("account_id"))
                    self.tick_publisher = None
                engine_stopped = True
                if eng:
                    try:
                        # Never disconnect MT5 while the independent position
                        # manager may still be verifying a broker-side action.
                        engine_stopped = (eng.stop() is not False)
                    except Exception:
                        engine_stopped = False
                        log.exception("could not stop account position-manager worker cleanly")
                if broker and engine_stopped:
                    try:
                        broker.shutdown()
                    except Exception:
                        pass
                elif broker and not engine_stopped:
                    # End this isolated account-worker process. Process exit is
                    # the final boundary that tears down the stuck daemon thread;
                    # the coordinator will reconcile before starting a replacement.
                    log.critical("deferring MT5 shutdown because position management is still active; terminating account worker for safe process-level cleanup")
                    self.stop_evt.set()
                self.active_broker = None
    def _report_central_recovery(self):
        """Periodically report durable action-journal identities after restart/lease renewal."""
        if not self.bridge:
            return
        now_mono = time.monotonic()
        if now_mono - self.bridge_last_recovery_report < 30.0:
            return
        self.bridge_last_recovery_report = now_mono
        try:
            current_lease = str(self.a.get("lease_id") or "")
            records = self.conn.store.central_action_recovery_records(
                self.a.get("account_id"), current_lease, 100)
            if records:
                response = self.bridge.report_recovery(self.a.get("account_id"), current_lease, records)
                saved = self.conn.store.mark_central_recovery_acknowledged(current_lease, records, response)
                log.info("central action recovery journal acknowledged for account %s: accepted=%s rejected=%s saved=%s",
                         self.a.get("account_id"), response.get("accepted_count"), response.get("rejected_count"), saved)
        except Exception as recovery_exc:
            log.warning("central action recovery report deferred for account %s: %s",
                        self.a.get("account_id"), _safe_diagnostic(recovery_exc))

    def _deliver_saved_central_action_results(self):
        """Retry BOT result delivery from durable evidence; never repeat broker calls."""
        if not self.bridge:
            return
        rows = self.conn.store.pending_central_action_execution_reports(
            self.a.get("account_id"), self.a.get("lease_id"), limit=20)
        for row in rows:
            aid = row["action_id"]
            status, payload = CentralBridgeActionExecutor.bridge_report_status(row["execution_result"])
            acknowledgement = self.bridge.report_action_result(
                self.a.get("account_id"), self.a.get("lease_id"), aid, status, payload)
            self.conn.store.record_central_action_submission_ack(aid, acknowledgement)
            log.info("central action result acknowledgement saved for account %s action %s status=%s",
                     self.a.get("account_id"), aid, status)

    def _deliver_saved_central_reconciliation_reports(self):
        """Retry report transport from SQLite; never repeat MT5 execution or reconciliation calls."""
        if not self.bridge:
            return 0
        account_id=str(self.a.get("account_id") or "")
        lease_id=str(self.a.get("lease_id") or "")
        if not account_id or not lease_id:
            return 0
        # Lease-bound evidence from a previous assignment must remain local and
        # visible for manual/central recovery. Never re-sign it with the new lease.
        held = self.conn.store.hold_superseded_central_reconciliation_reports(account_id, lease_id)
        if held:
            log.warning("held %s unacknowledged reconciliation reports from superseded leases for account %s", held, account_id)
        rows=self.conn.store.get_pending_central_reconciliation_reports(20,account_id,lease_id)
        delivered=0
        for row in rows:
            aid=row["action_id"]
            digest=row["evidence_hash"]
            try:
                self.conn.store.mark_central_reconciliation_report_attempt(aid,digest)
                ack=self.bridge.report_reconciliation(account_id,lease_id,row["payload"])
                self.conn.store.acknowledge_central_reconciliation_report(aid,digest,ack)
                delivered+=1
                log.info("central reconciliation evidence acknowledged for account %s action %s",account_id,aid)
            except Exception as exc:
                log.warning("central reconciliation report deferred for action %s: %s",aid,_safe_diagnostic(exc))
        return delivered

    def _reconcile_pending_central_action_evidence(self):
        """Reconcile saved one-shot outcomes against fresh MT5 evidence; never resubmit."""
        broker = self.active_broker
        if not broker or not self.bridge:
            return []
        account_id = str(self.a.get("account_id") or "")
        lease_id = str(self.a.get("lease_id") or "")
        worker_id = str((self.conn.cfg or {}).get("worker_id") or "")
        if not account_id or not lease_id or not worker_id:
            return []
        # Both calls must succeed. An MT5 API error is UNKNOWN, never an empty account.
        positions = broker.positions_all()
        snapshot = broker.trade_deals(86400)
        validate_broker_deal_snapshot(snapshot)
        store = self.conn.store
        with store.lock:
            rows = store.c.execute(
                "SELECT j.action_id,j.fingerprint,j.account_id,j.lease_id,j.origin_worker_id,"
                "j.execution_result_json,h.envelope_json,h.worker_id "
                "FROM central_action_journal j JOIN central_action_handoff h ON h.action_id=j.action_id "
                "WHERE j.account_id=? AND j.lease_id=? AND j.state='recovery_required' "
                "AND j.execution_result_json<>'' ORDER BY j.updated_at,j.action_id LIMIT 50",
                (account_id, lease_id)).fetchall()
        reconciled=[]
        for aid, fp, acc, lease, origin_worker, result_raw, envelope_raw, handoff_worker in rows:
            if acc != account_id or lease != lease_id or origin_worker != worker_id or handoff_worker != worker_id:
                log.warning("central reconciliation assignment mismatch; action remains UNKNOWN: %s", aid)
                continue
            try:
                envelope=json.loads(envelope_raw)
                action=envelope.get("action") if isinstance(envelope,dict) else None
                execution_result=json.loads(result_raw)
                if not isinstance(action,dict) or not isinstance(execution_result,dict):
                    raise ValueError("saved action or execution result is malformed")
                existing=store.get_central_action_reconciliation(aid)
                if existing and existing.get("state") in ("CONFIRMED_FULL","CONFIRMED_PARTIAL"):
                    continue
                evidence=reconcile_central_action_against_deals(action, execution_result, snapshot)
                evidence["observed_open_positions_count"]=len(positions)
                evidence["account_id"]=account_id
                evidence["lease_id"]=lease_id
                if store.record_central_action_reconciliation(aid,fp,account_id,lease_id,evidence):
                    reconciled.append({"action_id":aid,"state":evidence["state"]})
            except Exception as exc:
                # Preserve the one-shot execution lock. Never translate missing or
                # malformed broker evidence into rejection or retry permission.
                log.warning("central broker reconciliation deferred for action %s: %s", aid, _safe_diagnostic(exc))
        return reconciled

    def _execute_one_journaled_central_action(self):
        """Execute at most one journaled action on the authenticated assigned broker."""
        if not self.bridge or not self.active_broker or not self.bridge_action_preflight_executor:
            return None
        now = time.monotonic()
        if now - self.bridge_last_action_execution < 1.0:
            return None
        self.bridge_last_action_execution = now
        # First deliver any already-saved outcomes. A reporting timeout must never
        # cause another broker request; the one-shot claim remains consumed.
        try:
            self._deliver_saved_central_action_results()
        except Exception as report_exc:
            log.warning("saved central execution-result delivery deferred: %s", _safe_diagnostic(report_exc))
        worker_id = str((self.conn.cfg or {}).get("worker_id") or "")
        rows = self.conn.store.pending_central_action_handoffs(
            self.a.get("account_id"), self.a.get("lease_id"), worker_id, limit=50)
        for row in rows:
            if row.get("handoff_state") != "journaled":
                continue
            aid = str(row.get("action_id") or "")
            try:
                require_connector_execution_authority(
                    getattr(self.conn.client, "expected_wave", None))
            except Exception as authority_exc:
                log.warning("central action %s held: shared provider authority is not current: %s",
                            aid, _safe_diagnostic(authority_exc))
                return {"status": "rejected", "action_id": aid,
                        "execution_attempted": False, "retry_allowed": False,
                        "reason": "shared provider authority is not verified; no MT5 request sent"}
            result = self.bridge_action_preflight_executor.execute_journaled_handoff(aid, self.conn.store)
            if not isinstance(result, dict):
                result = {"status":"unknown","action_id":aid,"execution_attempted":True,
                          "retry_allowed":False,"reason":"executor returned malformed result"}
            # A definitive pre-claim rejection has not touched the broker. Report
            # and terminally block it so an expired/invalid signature is not looped.
            if result.get("status") == "rejected" and result.get("execution_attempted") is False:
                try:
                    ack = self.bridge.report_action_result(
                        self.a.get("account_id"), self.a.get("lease_id"), aid, "rejected", result)
                    self.conn.store.mark_central_action_reported(aid, ack)
                    self.conn.store.block_central_action_handoff(
                        aid, row.get("fingerprint"), self.a.get("account_id"),
                        self.a.get("lease_id"), worker_id)
                except Exception as report_exc:
                    log.warning("pre-claim rejection report deferred for action %s: %s",
                                aid, _safe_diagnostic(report_exc))
                return result
            if result.get("status") == "already_claimed":
                # This is recovery-required, not permission to resend. Saved-result
                # delivery/reconciliation owns the next step.
                return result
            status, payload = CentralBridgeActionExecutor.bridge_report_status(result)
            try:
                ack = self.bridge.report_action_result(
                    self.a.get("account_id"), self.a.get("lease_id"), aid, status, payload)
                self.conn.store.record_central_action_submission_ack(aid, ack)
            except Exception as report_exc:
                # Durable local result remains pending for report-only retry.
                log.warning("central execution result report deferred for action %s: %s",
                            aid, _safe_diagnostic(report_exc))
            return result
        return None

    def _process_central_margin_requests(self, broker):
        """Calculate and durably report exact central margin requests; never trades."""
        if not self.bridge or broker is None:
            return
        now_mono = time.monotonic()
        margin_poll_interval = (0.5 if bool(getattr(getattr(self, "engine", None), "central_execution_mode", False)) else 2.0)
        if now_mono - self.bridge_last_margin_poll < margin_poll_interval:
            return
        self.bridge_last_margin_poll = now_mono
        account_id = str(self.a.get("account_id") or "")
        lease_id = str(self.a.get("lease_id") or "")
        if not account_id or not lease_id:
            return
        try:
            requests, server_time = self.bridge.poll_margin_requests(account_id, lease_id)
            for request in requests:
                rid = request["request_id"]
                digest = request["request_sha256"]
                key = "central_margin_result:%s:%s" % (account_id, rid)
                saved = self.conn.store.kv_get(key)
                if saved is not None:
                    if (not isinstance(saved, dict) or saved.get("request_sha256") != digest
                            or saved.get("account_id") != account_id or saved.get("lease_id") != lease_id):
                        raise RuntimeError("persisted margin request identity conflicts with the current lease response")
                    evidence = saved.get("evidence")
                    if not isinstance(evidence, dict):
                        raise RuntimeError("persisted margin evidence record is malformed")
                else:
                    # Reject a request that expired while waiting locally. Use the
                    # BOT's timestamp to avoid trusting an unsynchronised PC clock.
                    if float(request["expires_at"]) <= server_time:
                        continue
                    evidence = build_broker_margin_evidence(
                        broker, request["symbol"], request["side"], request["price"],
                        request["candidate_volumes"], observed_at=time.time())
                    saved = {"request_sha256": digest, "account_id": account_id,
                             "worker_id": self.bridge.worker_id, "lease_id": lease_id,
                             "evidence": evidence, "saved_at": time.time()}
                    # Persist the exact response before network submission. A
                    # restart retries the same evidence rather than recalculating.
                    self.conn.store.kv_set(key, saved)
                ack = self.bridge.submit_margin_result(account_id, lease_id, rid, digest, evidence)
                self.conn.store.kv_set(key, dict(saved, submitted=True, acknowledgement=ack,
                                                 acknowledged_at=time.time()))
        except Exception as margin_exc:
            # Evidence transport is observational only and must never affect
            # original entry calculations or the existing position manager.
            log.warning("central broker-margin evidence deferred for account %s: %s",
                        account_id, _safe_diagnostic(margin_exc))

    def _poll_and_stage_central_actions(self):
        """Poll and validate centrally queued actions, then hand off to one-shot execution.

        Staging itself never calls MT5. After durable staging and exact BOT
        acknowledgement, the worker separately invokes the broker executor.
        """
        if not self.bridge_action_stager:
            return
        now_mono = time.monotonic()
        if now_mono - self.bridge_last_action_poll < 2.0:
            return
        self.bridge_last_action_poll = now_mono
        try:
            if not self.bridge_handoff_recovery_checked:
                recovery = self.bridge_action_stager.recover_pending_handoffs(
                    self.bridge_action_preflight_executor, limit=50)
                self.bridge_handoff_recovery_checked = True
                if recovery:
                    log.info("central durable handoff recovery check for account %s: %s",
                             self.a.get("account_id"), recovery[:20])
            results = self.bridge_action_stager.poll_and_stage(self.bridge_action_preflight_executor)
            if results:
                log.info("central broker actions staged for account %s: %s",
                         self.a.get("account_id"), results[:20])
            execution_result = self._execute_one_journaled_central_action()
            if execution_result:
                log.info("central broker action outcome for account %s: %s",
                         self.a.get("account_id"), execution_result)
        except Exception as bridge_exc:
            log.warning("central action poll deferred for account %s: %s",
                        self.a.get("account_id"), _safe_diagnostic(bridge_exc))

    @staticmethod
    def _bridge_number(value):
        try:
            number = float(value)
            return number if math.isfinite(number) else None
        except (TypeError, ValueError, OverflowError):
            return None

    def _publish_central_snapshots(self, broker, engine):
        """Publish fresh, credential-free MT5 facts under this exact account lease.

        Cadence is deliberately bounded and independent of local signal calculation.
        The central BOT consumes only fresh, lease-matched observations; failed or
        stale publication cannot authorize an entry or position-management action.
        """
        if not self.bridge:
            return
        lease_id = str(self.a.get("lease_id") or "")
        account_id = str(self.a.get("account_id") or "")
        if not lease_id or not account_id:
            self.bridge_last_error = "central bridge requires an assigned account lease"
            return
        now_mono = time.monotonic()
        try:
            # Account and permission facts: every 5 seconds. Do not include login,
            # server credentials, passwords, tokens, or raw terminal configuration.
            _closing_all = bool(getattr(engine, "closing_all", False))
            _closing_transition = (_closing_all != getattr(self, "bridge_last_closing_all", None))
            if now_mono - self.bridge_last_sent["account_snapshot"] >= 5.0 or _closing_transition:
                a = broker.account()
                readiness = a.get("broker_readiness") if isinstance(a.get("broker_readiness"), dict) else {}
                payload = {
                    "balance": self._bridge_number(a.get("balance")),
                    "equity": self._bridge_number(a.get("equity")),
                    "margin_free": self._bridge_number(a.get("margin_free")),
                    "margin_level": self._bridge_number(a.get("margin_level")),
                    "floating_profit": self._bridge_number(a.get("profit")),
                    "currency": str(a.get("currency") or "")[:12],
                    "mode": str(getattr(engine, "mode", a.get("mode") or "")).lower(),
                    "broker_identity": {
                        "verified": bool(self.broker_identity.get("verified")),
                        "login": str(self.broker_identity.get("login") or ""),
                        "server": str(self.broker_identity.get("server") or ""),
                        "mode": str(self.broker_identity.get("mode") or "").lower(),
                        "company": str(self.broker_identity.get("company") or "")[:120],
                        "verified_at": self._bridge_number(self.broker_identity.get("verified_at")),
                    },
                    "connected": bool(a.get("connected")),
                    "trade_allowed": bool(a.get("trade_allowed")),
                    "trade_expert": bool(a.get("trade_expert")),
                    "terminal_trade_allowed": bool(a.get("terminal_trade_allowed")),
                    "terminal_api_disabled": bool(a.get("terminal_tradeapi_disabled", True)),
                    "central_execution_enabled": bool(getattr(engine, "central_execution_mode", False)),
                    "closing_all": _closing_all,
                    "entry_block": str(getattr(engine, "entry_block", "unknown"))[:200],
                    "broker_readiness": {
                        "ready_for_new_entries": bool(readiness.get("ready_for_new_entries")),
                        "blockers": [str(x)[:100] for x in readiness.get("blockers", [])[:20]]
                                      if isinstance(readiness.get("blockers", []), list) else [],
                    },
                    "observed_at": time.time(),
                }
                self.bridge.send_snapshot(account_id, lease_id, "account_snapshot", payload)
                self.bridge_last_sent["account_snapshot"] = now_mono
                self.bridge_last_closing_all = _closing_all
                self.bridge_sent_counts["account_snapshot"] += 1

            # Original-entry state: publish only the engine's actual persisted/in-memory
            # state. This is observational synchronization, not a strategy decision.
            if now_mono - self.bridge_last_sent["strategy_state_snapshot"] >= 5.0:
                _last_entry_ts = self._bridge_number(getattr(engine, "last_entry_ts", None))
                _last_entry_bar = getattr(engine, "last_entry_bar", None)
                if (_last_entry_ts is None or isinstance(_last_entry_bar, bool) or
                        not isinstance(_last_entry_bar, int) or _last_entry_bar < 0):
                    raise RuntimeError("local original-entry state is incomplete; refusing central state publication")
                _last_entry_price = self._bridge_number(getattr(engine, "last_entry_price", None))
                # Publish the exact in-memory anchor used by AccountEngine.try_entry.
                # Never reconstruct it from a tick batch: unknown remains explicit.
                _entry_minute_raw = getattr(engine, "_entry_minute_utc", None)
                _entry_open_raw = getattr(engine, "entry_candle_open", None)
                _entry_minute = (_entry_minute_raw if isinstance(_entry_minute_raw, int)
                                 and not isinstance(_entry_minute_raw, bool) and _entry_minute_raw >= 0 else None)
                _entry_open = self._bridge_number(_entry_open_raw)
                if (_entry_minute is None) != (_entry_open is None):
                    _entry_minute, _entry_open = None, None
                _observed_at = time.time()
                if _entry_minute is not None and _entry_minute != int(_observed_at // 60):
                    _entry_minute, _entry_open = None, None
                payload = {
                    "schema": "gold_scalper_strategy_state_v1",
                    "observed_at": _observed_at,
                    "last_entry_ts": _last_entry_ts,
                    "last_entry_bar": _last_entry_bar,
                    "last_entry_price": _last_entry_price,
                    "entry_candle_open": _entry_open,
                    "entry_minute_utc": _entry_minute,
                    "restart_entry_block": bool(getattr(engine, "restart_entry_block", False)),
                }
                self.bridge.send_snapshot(account_id, lease_id, "strategy_state_snapshot", payload)
                self.bridge_last_sent["strategy_state_snapshot"] = now_mono
                self.bridge_sent_counts["strategy_state_snapshot"] = self.bridge_sent_counts.get("strategy_state_snapshot", 0) + 1

            # Tick and broker specification: 1 second. These observations feed
            # central BOT entry planning and post-entry management; this connector
            # only reports broker facts and never decides a trade in central mode.
            if now_mono - self.bridge_last_sent["market_snapshot"] >= 1.0:
                symbol = str(getattr(engine, "symbol", "") or "")
                if symbol:
                    q = broker.tick(symbol)
                    spec = broker.spec(symbol)
                    management_context = {}
                    # M1/M5/M15 and market phase are published as descriptive
                    # post-entry context only. They never gate original tick entries.
                    try:
                        market_reader = getattr(engine, "market", None)
                        if market_reader:
                            for side in ("BUY", "SELL"):
                                context = market_reader.assess(side)
                                if isinstance(context, dict):
                                    management_context[side] = {
                                        key: (str(context.get(key) or "unknown") if key == "phase"
                                              else self._bridge_number(context.get(key)))
                                        for key in ("pressure", "phase", "m1", "m5", "m15", "quality")}
                    except Exception:
                        # Analytics publication is optional and cannot affect the
                        # broker quote, local tick path, or management availability.
                        management_context = {}
                    payload = {
                        "symbol": symbol[:32],
                        "tick": {"ts": self._bridge_number(q.get("ts")),
                                 "bid": self._bridge_number(q.get("bid")),
                                 "ask": self._bridge_number(q.get("ask"))},
                        "spec": {
                            **{k: self._bridge_number(spec.get(k)) for k in
                               ("digits", "point", "tick_size", "tick_value", "tick_value_profit",
                                "tick_value_loss", "contract_size", "volume_min", "volume_max",
                                "volume_step", "stops_level", "freeze_level", "filling", "trade_mode",
                                "order_mode", "calculation_mode", "execution_mode", "expiration_mode", "spread")},
                            "spread_float": bool(spec.get("spread_float")),
                            "currency_base": str(spec.get("currency_base") or "")[:16],
                            "currency_profit": str(spec.get("currency_profit") or "")[:16],
                            "currency_margin": str(spec.get("currency_margin") or "")[:16],
                        },
                        "management_context": management_context,
                        "observed_at": time.time(),
                    }
                    if payload["tick"]["ts"] is None or payload["tick"]["bid"] is None or payload["tick"]["ask"] is None:
                        raise RuntimeError("broker returned an incomplete quote for central snapshot")
                    self.bridge.send_snapshot(account_id, lease_id, "market_snapshot", payload)
                    self.bridge_last_sent["market_snapshot"] = now_mono
                    self.bridge_sent_counts["market_snapshot"] += 1

            # Positions are authoritative broker observations, not local engine
            # memory. Unknown/error responses are never converted into an empty list.
            if now_mono - self.bridge_last_sent["position_snapshot"] >= 2.0:
                symbol = str(getattr(engine, "symbol", "") or "")
                if not callable(getattr(broker, "positions_all", None)):
                    raise RuntimeError("broker adapter lacks complete account-wide position observation support")
                try:
                    positions = broker.positions_all()
                    validate_broker_position_snapshot(positions)
                except Exception as position_read_error:
                    self.bridge_position_snapshot_state = "UNKNOWN"
                    self.bridge_position_snapshot_error = _safe_diagnostic(position_read_error)
                    raise
                safe_positions = []
                seen_position_ids=set()
                seen_position_tickets=set()
                for p in positions[:1000]:
                    _pid=str(p.get("identifier", ""))[:40]
                    _pticket=str(p.get("ticket", ""))[:40]
                    if not _pid or not _pticket or _pid in seen_position_ids or _pticket in seen_position_tickets:
                        raise RuntimeError("MT5 returned a position without a unique ticket/identifier; refusing reconciliation snapshot")
                    seen_position_ids.add(_pid); seen_position_tickets.add(_pticket)
                    if str(p.get("side", "")).upper() not in ("BUY", "SELL"):
                        raise RuntimeError("MT5 returned an invalid position side; refusing reconciliation snapshot")
                    safe_positions.append({
                        "ticket": str(p.get("ticket", ""))[:40],
                        "identifier": str(p.get("identifier", ""))[:40],
                        "magic": int(p.get("magic", 0)),
                        "symbol": str(p.get("symbol", symbol))[:32],
                        "side": str(p.get("side", ""))[:8],
                        "volume": self._bridge_number(p.get("volume")),
                        "price_open": self._bridge_number(p.get("price_open")),
                        "price_current": self._bridge_number(p.get("price_current")),
                        "sl": self._bridge_number(p.get("sl")),
                        "tp": self._bridge_number(p.get("tp")),
                        "profit": self._bridge_number(p.get("profit")),
                        "swap": self._bridge_number(p.get("swap")),
                        "opened_at": self._bridge_number(p.get("time")),
                    })
                payload = {"scope": "entire_mt5_account", "complete": len(positions) <= 1000,
                           "positions": safe_positions, "count": len(safe_positions),
                           "observed_at": time.time()}
                if not payload["complete"]:
                    raise RuntimeError("MT5 account has more than 1000 positions; refusing a truncated observation")
                try:
                    self.bridge.send_snapshot(account_id, lease_id, "position_snapshot", payload)
                except Exception as position_publish_error:
                    self.bridge_position_snapshot_state = "UNKNOWN"
                    self.bridge_position_snapshot_error = _safe_diagnostic(position_publish_error)
                    raise
                self.bridge_last_sent["position_snapshot"] = now_mono
                self.bridge_sent_counts["position_snapshot"] += 1
                self.bridge_position_snapshot_state = "KNOWN"
                self.bridge_position_snapshot_error = None
                self.bridge_position_snapshot_observed_at = payload["observed_at"]

            # Deal history is supporting evidence only; it never independently
            # confirms an intent. Publish a bounded rolling window once per minute.
            if now_mono - self.bridge_last_sent["trade_history_snapshot"] >= 60.0:
                if not callable(getattr(broker, "trade_deals", None)):
                    raise RuntimeError("broker adapter lacks MT5 deal-history evidence support")
                history = broker.trade_deals(86400)
                validate_broker_deal_snapshot(history)
                self.bridge.send_snapshot(account_id, lease_id, "trade_history_snapshot", history)
                self.bridge_last_sent["trade_history_snapshot"] = now_mono
                self.bridge_sent_counts["trade_history_snapshot"] += 1

            # Provider-handover companion state. These are separate, complete
            # account-wide snapshots; API errors are UNKNOWN, never empty lists.
            if now_mono - self.bridge_last_sent["pending_order_snapshot"] >= 5.0:
                if not callable(getattr(broker, "pending_orders_all", None)):
                    raise RuntimeError("broker adapter lacks complete pending-order observation support")
                pending = broker.pending_orders_all()
                if (not isinstance(pending, dict) or pending.get("complete") is not True
                        or pending.get("scope") != "entire_mt5_account"
                        or not isinstance(pending.get("records"), list)
                        or pending.get("count") != len(pending["records"]) or len(pending["records"]) > 2000):
                    raise RuntimeError("broker pending-order snapshot is incomplete or malformed")
                self.bridge.send_snapshot(account_id, lease_id, "pending_order_snapshot", pending)
                self.bridge_last_sent["pending_order_snapshot"] = now_mono
                self.bridge_sent_counts["pending_order_snapshot"] = self.bridge_sent_counts.get("pending_order_snapshot", 0) + 1

            if now_mono - self.bridge_last_sent["deal_history_snapshot"] >= 60.0:
                # Preserve exact MT5 deal IDs and order/position linkage while
                # publishing the lifecycle contract expected by the BOT.
                if not isinstance(history, dict) or history.get("complete") is not True:
                    history = broker.trade_deals(86400)
                deal_records = []
                for deal in history.get("deals", []):
                    deal_records.append({"id":str(deal.get("deal_ticket") or ""),
                        "deal_ticket":str(deal.get("deal_ticket") or ""),
                        "order_ticket":str(deal.get("order_ticket") or ""),
                        "positionId":str(deal.get("position_id") or ""),
                        "orderId":str(deal.get("order_ticket") or ""),
                        "symbol":str(deal.get("symbol") or "")[:32],
                        "type":int(deal.get("type",-1)),"entryType":str(deal.get("entry",-1)),
                        "volume":float(deal.get("volume",0)),"price":float(deal.get("price",0)),
                        "profit":float(deal.get("profit",0)),"commission":float(deal.get("commission",0)),
                        "swap":float(deal.get("swap",0)),"time":float(deal.get("time",0)),
                        "magic":int(deal.get("magic",0))})
                deal_snapshot={"scope":"account_trade_deals","complete":True,
                    "window_start":history["window_start"],"window_end":history["window_end"],
                    "observed_at":time.time(),"records":deal_records,"count":len(deal_records)}
                self.bridge.send_snapshot(account_id, lease_id, "deal_history_snapshot", deal_snapshot)
                self.bridge_last_sent["deal_history_snapshot"] = now_mono
                self.bridge_sent_counts["deal_history_snapshot"] = self.bridge_sent_counts.get("deal_history_snapshot", 0) + 1

            if now_mono - self.bridge_last_sent["history_order_snapshot"] >= 60.0:
                if not callable(getattr(broker, "historical_orders_all", None)):
                    raise RuntimeError("broker adapter lacks historical-order evidence support")
                historical = broker.historical_orders_all(86400)
                if (not isinstance(historical, dict) or historical.get("complete") is not True
                        or historical.get("scope") != "account_historical_orders"
                        or not isinstance(historical.get("records"), list)
                        or historical.get("count") != len(historical["records"]) or len(historical["records"]) > 2000):
                    raise RuntimeError("broker historical-order snapshot is incomplete or malformed")
                self.bridge.send_snapshot(account_id, lease_id, "history_order_snapshot", historical)
                self.bridge_last_sent["history_order_snapshot"] = now_mono
                self.bridge_sent_counts["history_order_snapshot"] = self.bridge_sent_counts.get("history_order_snapshot", 0) + 1

            if now_mono - self.bridge_last_sent["connector_health"] >= 10.0:
                payload = {"state": str(self.state)[:40],
                           "broker_connected": True,
                           "broker_ready_for_new_entries": bool(self.broker_readiness.get("ready_for_new_entries")),
                           "last_successful_connection_at": self._bridge_number(self.last_successful_connection_at),
                           "snapshot_counts": dict(self.bridge_sent_counts),
                           "position_snapshot_state": self.bridge_position_snapshot_state,
                           "position_snapshot_error": self.bridge_position_snapshot_error,
                           "position_snapshot_observed_at": self.bridge_position_snapshot_observed_at,
                           "tick_stream": self.tick_publisher.health_snapshot() if self.tick_publisher else None,
                           "observed_at": time.time()}
                self.bridge.send_snapshot(account_id, lease_id, "connector_health", payload)
                self.bridge_last_sent["connector_health"] = now_mono
                self.bridge_sent_counts["connector_health"] += 1
            self.bridge_last_error = None
        except Exception as bridge_exc:
            self.bridge_last_error = _safe_diagnostic(bridge_exc)
            # A failed read or publish invalidates central-observation freshness;
            # the previous successful snapshot remains historical evidence only.
            if now_mono - self.bridge_last_sent.get("position_snapshot", 0.0) >= 2.0:
                self.bridge_position_snapshot_state = "UNKNOWN"
                self.bridge_position_snapshot_error = self.bridge_last_error
            log.warning("central snapshot publish deferred for account %s: %s",
                        account_id, self.bridge_last_error)
            # Best-effort health publication makes UNKNOWN visible centrally even
            # when the position read itself failed. It does not overwrite the last
            # successful position observation or imply that the account is flat.
            try:
                self.bridge.send_snapshot(account_id, lease_id, "connector_health", {
                    "state": str(self.state)[:40],
                    "broker_connected": bool(getattr(broker, "mt5", None) is not None),
                    "position_snapshot_state": self.bridge_position_snapshot_state,
                    "position_snapshot_error": self.bridge_position_snapshot_error,
                    "position_snapshot_observed_at": self.bridge_position_snapshot_observed_at,
                    "observed_at": time.time(),
                })
            except Exception as health_publish_error:
                log.warning("central UNKNOWN health publication also deferred: %s",
                            _safe_diagnostic(health_publish_error))

    def _drain_commands(self):
        while True:
            try:
                item = self.cmds.get_nowait()
                cid, ctype = item[0], item[1]
                expires_at = item[2] if len(item) > 2 else None
            except queue.Empty:
                return
            try:
                if expires_at is not None and float(expires_at) <= float(self.conn.server_time or time.time()):
                    self.conn.store.mark_account_control_command(cid, "expired")
                    with self.pending_command_lock:
                        self.pending_command_ids.discard(str(cid))
                    continue  # Render will expire it; never execute an expired command
                if not self.engine or time.monotonic() > self.engine.lease_deadline:
                    self.cmds.put((cid, ctype, expires_at))
                    return  # do not ACK or execute a command after the lease fence
                # ACK transport and identity validation are a hard execution fence.
                # A timeout, network error, malformed response or mismatched ACK is
                # NOT an execution result: retain the same durable command and retry
                # on a later drain cycle. In particular, never call finish_command()
                # or discard pending_command_ids on this path.
                try:
                    ack = self.conn.client.call("POST", "/api/v1/workers/commands/%s/ack" % cid, {})
                    validate_worker_command_ack(ack, cid)
                except Exception as ack_error:
                    self.cmds.put((cid, ctype, expires_at))
                    log.warning("command ACK not confirmed for %s; retained for retry: %s",
                                str(cid)[:80], _safe_diagnostic(ack_error))
                    return
                # The server re-checks expiry and lease ownership at ACK time.
                # No command handler runs without that exact acknowledgement.
                # Publish the account-wide close fence before a user-directed
                # CLOSE_ALL starts. The central Position Manager pauses while this
                # flag is true, preventing it from racing the explicit close batch.
                if ctype == "CLOSE_ALL" and self.engine and self.active_broker and self.bridge:
                    try:
                        with self.engine.lock:
                            self.engine.closing_all = True
                        self._publish_central_snapshots(self.active_broker, self.engine)
                    except Exception as close_fence_error:
                        log.warning("CLOSE_ALL central pause snapshot deferred: %s",
                                    _safe_diagnostic(close_fence_error))
                # All account-control command types pass through one allowlisted
                # dispatch point before reaching the engine.
                status, detail = dispatch_account_control_command(self.engine, ctype)
            except UnknownOutcome as e:
                status, detail = "failed", {"error": "unknown_outcome: %s" % e}
            except Exception as e:
                status, detail = "failed", {"error": str(e)}
            try:
                self.conn.finish_command(cid, status, detail)
            finally:
                with self.pending_command_lock:
                    self.pending_command_ids.discard(str(cid))

def process_is_running(pid):
    try: pid = int(pid)
    except (TypeError, ValueError): return False
    if pid <= 0: return False
    if platform.system() == "Windows":
        try:
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle: return False
            try:
                code = ctypes.c_ulong()
                return bool(ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)
        except Exception: return False
    try:
        os.kill(pid, 0); return True
    except PermissionError: return True
    except OSError: return False

class Connector:
    def __init__(self):
        self.dir = data_dir()
        self.cfg_path = os.path.join(self.dir, "config.json")
        if os.path.exists(self.cfg_path):
            secure_local_path(self.cfg_path, is_dir=False)
            with open(self.cfg_path, "r", encoding="utf-8") as f:
                self.cfg = json.load(f)
        else:
            self.cfg = {}
        self.secrets = SecretStore(os.path.join(self.dir, "secrets.bin"))
        # Cache only the opaque machine identifier for bounded heartbeat metadata.
        # No hardware serials, credentials, or secret-store contents are exposed.
        try:
            _identity_record = self.secrets.load() or {}
            self.machine_id = str(_identity_record.get("machine_id") or "")
        except Exception:
            self.machine_id = ""
        self.store = StateStore(os.path.join(self.dir, "state.db"))
        self.client, self.runner, self.engine_cfg = None, None, None
        self.runners = {}
        self.server_time, self.missing, self.stop_evt = None, 0, threading.Event()
        self.process_started_at = time.time()
        self.handled = set(self.store.kv_get("handled_commands", []))
        self.runtime_lock = threading.RLock()
        _saved_connection = self.store.kv_get("connection_diagnostics", {})
        if not isinstance(_saved_connection, dict):
            _saved_connection = {}
        _restart_count = max(0, int(_saved_connection.get("restart_count", 0) or 0)) + 1
        _saved_last_heartbeat = _saved_connection.get("last_heartbeat")
        try:
            _saved_last_heartbeat = float(_saved_last_heartbeat) if _saved_last_heartbeat is not None else None
            if _saved_last_heartbeat is not None and (not math.isfinite(_saved_last_heartbeat) or _saved_last_heartbeat <= 0):
                _saved_last_heartbeat = None
        except (TypeError, ValueError, OverflowError):
            _saved_last_heartbeat = None
        _saved_heartbeat_latency = _saved_connection.get("last_heartbeat_latency_ms")
        try:
            _saved_failure_streak = max(0, min(1000000, int(_saved_connection.get("heartbeat_failure_streak", 0) or 0)))
        except (TypeError, ValueError, OverflowError):
            _saved_failure_streak = 0
        try:
            _saved_heartbeat_latency = float(_saved_heartbeat_latency) if _saved_heartbeat_latency is not None else None
            if _saved_heartbeat_latency is not None and (not math.isfinite(_saved_heartbeat_latency) or _saved_heartbeat_latency < 0):
                _saved_heartbeat_latency = None
        except (TypeError, ValueError, OverflowError):
            _saved_heartbeat_latency = None
        self.runtime = {"stage": "created", "stage_detail": "Connector process created", "last_heartbeat": _saved_last_heartbeat,
                        "last_error": None, "last_heartbeat_latency_ms": _saved_heartbeat_latency,
                        "heartbeat_failure_streak": _saved_failure_streak,
                        "heartbeat_latency_status": classify_heartbeat_latency(_saved_heartbeat_latency).get("status"),
                        "mt5_terminal_count": 0, "mt5_api_ready": None,
                        "assigned_accounts": 0, "queued_accounts": None, "scheduler": None,
                        "previous_stage": str(_saved_connection.get("stage") or "unknown")[:64],
                        "previous_stage_at": _saved_connection.get("stage_changed_at"),
                        "restart_count": _restart_count,
                        "last_connection_transition_at": _saved_connection.get("stage_changed_at"),
                        "last_connection_error_at": _saved_connection.get("last_error_at")}
        self.store.kv_set("connection_diagnostics", dict(_saved_connection,
            restart_count=_restart_count, process_started_at=self.process_started_at,
            recovered_previous_stage=self.runtime["previous_stage"], recovered_at=time.time()))
        self.runner_started_at = {}
        self.runner_restart_attempts = {}
        self.runner_restart_after = {}
        self._log_upload_lock = threading.Lock()
        self._heartbeat_sequence_lock = threading.Lock()
    def set_runtime(self, **values):
        persist_transition = False
        persist_heartbeat = "last_heartbeat" in values
        with self.runtime_lock:
            previous_stage = self.runtime.get("stage", "unknown")
            self.runtime.update(values)
            now = time.time()
            if "last_heartbeat" in values:
                self.runtime["heartbeat_failure_streak"] = 0
                self.runtime["heartbeat_latency_status"] = classify_heartbeat_latency(
                    values.get("last_heartbeat_latency_ms")).get("status", "UNKNOWN")
            elif values.get("last_error"):
                try:
                    prior_failures = int(self.runtime.get("heartbeat_failure_streak", 0) or 0)
                except (TypeError, ValueError, OverflowError):
                    prior_failures = 0
                self.runtime["heartbeat_failure_streak"] = min(1000000, max(0, prior_failures) + 1)
            self.runtime["updated_at"] = now
            current_stage = self.runtime.get("stage", "unknown")
            if current_stage != previous_stage:
                self.runtime["last_connection_transition_at"] = now
                self.runtime["previous_stage"] = previous_stage
                persist_transition = True
            if values.get("last_error"):
                self.runtime["last_connection_error_at"] = now
                persist_transition = True
            snapshot = dict(self.runtime)
        if persist_transition or persist_heartbeat:
            # Persist every validated heartbeat, not only stage transitions. This
            # survives process restarts and keeps the dashboard's last-success time
            # tied to an acknowledgement that passed validate_heartbeat_ack().
            try:
                previous_record = self.store.kv_get("connection_diagnostics", {})
                if not isinstance(previous_record, dict):
                    previous_record = {}
            except Exception:
                previous_record = {}
            record = dict(previous_record, **{
                "stage": str(snapshot.get("stage", "unknown"))[:64],
                "stage_detail": _safe_diagnostic(snapshot.get("stage_detail", ""), limit=500),
                "stage_changed_at": float(snapshot.get("last_connection_transition_at") or now),
                "last_error": _safe_diagnostic(snapshot.get("last_error", ""), limit=500),
                "last_error_at": snapshot.get("last_connection_error_at"),
                "last_heartbeat": snapshot.get("last_heartbeat"),
                "last_heartbeat_latency_ms": snapshot.get("last_heartbeat_latency_ms"),
                "heartbeat_latency_status": str(snapshot.get("heartbeat_latency_status", "UNKNOWN"))[:16],
                "heartbeat_failure_streak": max(0, min(1000000, int(snapshot.get("heartbeat_failure_streak", 0) or 0))),
                "restart_count": int(snapshot.get("restart_count", 1) or 1),
                "recovered_previous_stage": str(snapshot.get("previous_stage", "unknown"))[:64],
                "recovered_at": time.time(),
            })
            try:
                self.store.kv_set("connection_diagnostics", record)
            except Exception as exc:
                log.warning("could not persist connector connection diagnostics: %s", _safe_diagnostic(exc))
    def runtime_snapshot(self):
        with self.runtime_lock:
            return dict(self.runtime)
    def refresh_heartbeat_runtime_state(self, now=None):
        """Apply heartbeat freshness to coordinator runtime state; never touches trading decisions."""
        current = time.time() if now is None else now
        with self.runtime_lock:
            last_success = self.runtime.get("last_heartbeat")
            current_stage = self.runtime.get("stage", "unknown")
        freshness = classify_heartbeat_freshness(last_success, now=current)
        if freshness["status"] == "STALE":
            age = freshness.get("age_seconds")
            detail = ("BOT heartbeat is stale; waiting for a newly validated acknowledgement"
                      if age is None else
                      "BOT heartbeat is stale (%.1f seconds old); waiting for a newly validated acknowledgement" % age)
            if current_stage in ("online", "heartbeat_pending"):
                self.set_runtime(stage="reconnecting", stage_detail=detail,
                                 heartbeat_freshness="STALE", heartbeat_age_seconds=age)
            else:
                # Freshness describes the last validated server acknowledgement,
                # independently of the broader connection/error stage. Do not
                # erase a known outage as UNKNOWN merely because the main loop
                # has already moved to reconnecting/backend_error.
                with self.runtime_lock:
                    self.runtime["heartbeat_freshness"] = "STALE"
                    self.runtime["heartbeat_age_seconds"] = age
                    self.runtime["updated_at"] = current
        elif freshness["status"] == "FRESH":
            with self.runtime_lock:
                self.runtime["heartbeat_freshness"] = "FRESH"
                self.runtime["heartbeat_age_seconds"] = freshness.get("age_seconds")
                self.runtime["updated_at"] = current
        else:
            with self.runtime_lock:
                self.runtime["heartbeat_freshness"] = "UNKNOWN"
                self.runtime["heartbeat_age_seconds"] = None
        return freshness
    def _heartbeat_watchdog(self):
        """Independently expire stale BOT connectivity while network calls are blocked or retrying."""
        poll_seconds = max(0.5, min(2.0, HEARTBEAT_SECONDS / 2.0))
        while not self.stop_evt.wait(poll_seconds):
            try:
                self.refresh_heartbeat_runtime_state()
            except Exception as exc:
                log.warning("heartbeat watchdog check deferred: %s", _safe_diagnostic(exc))
    def enroll(self, url=None, expected_wave=None, authority_epoch=None):
        """Idempotent enrollment against the automatically discovered active BOT pair."""
        saved = self.secrets.load() or {}
        iid = self.cfg.get("installation_id") or saved.get("installation_id") or uuid.uuid4().hex
        worker_token = saved.get("worker_token") or secrets.token_urlsafe(48)
        # Opaque, stable per-installation machine identity; never derived from hardware serials.
        machine_id = saved.get("machine_id") or uuid.uuid4().hex
        if not re.fullmatch(r"[0-9a-f]{32}", str(machine_id)):
            raise RuntimeError("Protected connector machine identity is invalid; explicit recovery is required")
        # Save identity and client-generated token BEFORE contacting Render. If the
        # server commits registration but the response is lost, the next attempt
        # presents the same pair and the server can return the same worker record.
        enrollment_key = str(saved.get("enrollment_key") or os.environ.get("WORKER_ENROLL_KEY", "") or os.environ.get("GS_WORKER_ENROLL_KEY", "")).strip()
        if len(enrollment_key) < 32:
            raise RuntimeError("Owner-issued worker enrollment key is missing or invalid")
        self.secrets.save({"installation_id": iid, "machine_id": machine_id, "worker_token": worker_token,
                           "enrollment_key": enrollment_key})
        self.machine_id = machine_id
        authority = discover_wave_authority(force_refresh=True)
        if authority.get("state") != "ACTIVE" or authority.get("routing_allowed") is not True:
            raise RuntimeError("shared wave authority is BLOCKED; enrollment is paused")
        wave_id = int(authority["active_wave"])
        if expected_wave is not None and int(expected_wave) != wave_id:
            raise RuntimeError("wave authority changed during enrollment; retrying discovery")
        if authority_epoch is not None and int(authority_epoch) != int(authority["epoch"]):
            raise RuntimeError("wave authority epoch changed during enrollment; retrying discovery")
        backend_urls = connector_backend_urls(self.cfg, allow_authority_change=True)
        if url is not None:
            supplied = normalize_backend_urls(url)
            if supplied != backend_urls:
                raise RuntimeError("manual BOT URL does not match the automatically discovered active wave")
        if len(backend_urls) != 1:
            raise RuntimeError("connector enrollment requires exactly one automatically paired BOT endpoint")
        partial_cfg = dict(url=backend_urls[0], urls=backend_urls, wave_id=wave_id,
                           wave_epoch=int(authority["epoch"]), installation_id=iid)
        atomic_write(self.cfg_path, json.dumps(partial_cfg, separators=(",", ":")).encode())
        secure_local_path(self.cfg_path, is_dir=False)
        self.cfg = partial_cfg
        c = BackendClient(backend_urls, expected_wave=wave_id)
        c._verify_wave_identity()
        capacity = max(0, int(resource_report(self.dir, 0).get("effective_capacity", 0)))
        r = c.call("POST", "/api/v1/workers/register", dict(
            installation_id=iid, worker_token=worker_token, enrollment_key=enrollment_key,
            version=VERSION, hostname=socket.gethostname(), machine_id=machine_id, capacity=capacity))
        returned_token = r.get("worker_token")
        worker_id = r.get("worker_id")
        if not worker_id or not returned_token:
            raise RuntimeError("Render worker registration returned an invalid worker identity/token")
        # New BOT releases echo the client token for retry-safe idempotent enrollment.
        # Older compatible BOT releases issue their own token; accept and persist that
        # authoritative server token so first-time enrollment remains backward compatible.
        new_cfg = dict(url=c.url, urls=list(c.urls), wave_id=wave_id,
                       wave_epoch=int(authority["epoch"]), installation_id=iid, worker_id=worker_id,
                       capacity=r.get("capacity", capacity))
        self.secrets.save({"installation_id": iid, "machine_id": machine_id, "worker_token": str(returned_token),
                           "enrollment_key": enrollment_key})
        self.machine_id = machine_id
        atomic_write(self.cfg_path, json.dumps(new_cfg, separators=(",", ":")).encode())
        secure_local_path(self.cfg_path, is_dir=False)
        self.cfg = new_cfg
        print("enrolled as worker", worker_id)
    def finish_command(self, cid, status, detail):
        # Persist the result and terminalize the durable queue record atomically.
        # The retry thread delivers it without blocking the trading/management loop.
        self.store.finish_account_control_command(cid,
            {"status": status, "detail": detail, "created_at": time.time()})
    def _deliver_command_result(self, cid):
        item = self.store.kv_get("command_result:" + str(cid))
        if not item:
            return False
        try:
            response = self.client.call("POST", "/api/v1/workers/commands/%s/result" % cid, item)
            validate_worker_command_result_ack(response, cid, item.get("status"))
            # Persist completion before clearing the durable result. A crash between
            # these writes still leaves either a handled ID or a retryable result.
            self.handled.add(cid)
            self.store.kv_set("handled_commands", sorted(self.handled)[-2000:])
            self.store.kv_set("command_result:" + str(cid), None)
            self.store.mark_account_control_command(cid, "completed")
            return True
        except Exception as e:
            log.warning("command result %s queued for retry: %s", cid, e)
            return False
    def retry_command_results(self):
        with self.store.lock:
            rows = list(self.store.c.execute("SELECT k FROM kv WHERE k LIKE 'command_result:%'"))
        for (key,) in rows:
            self._deliver_command_result(key.split(":", 1)[1])
    def _account_dirs(self):
        root = os.path.join(self.dir, "accounts")
        os.makedirs(root, exist_ok=True)
        return root
    def _account_dir(self, account_id):
        # Preserve legacy paths for normal server-issued UUID/slug IDs. For IDs
        # requiring sanitization, append a digest so distinct raw IDs never collide.
        safe = account_directory_component(account_id)
        d = os.path.join(self._account_dirs(), safe)
        os.makedirs(d, exist_ok=True)
        return d
    def _status_path(self, account_id):
        return os.path.join(self._account_dir(account_id), "status.json")
    def _read_status(self, account_id):
        try:
            with open(self._status_path(account_id), "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None
    def _set_account_recovery_state(self, account_id, state, reason=None, **details):
        """Persist bounded, non-secret per-account worker health transitions."""
        allowed = {"HEALTHY", "STARTING", "RECOVERING", "EXITED", "BLOCKED"}
        state = str(state or "UNKNOWN").upper()
        if state not in allowed:
            state, reason = "BLOCKED", "invalid_recovery_state"
        key = "account_recovery_state:" + str(account_id)
        previous = self.store.kv_get(key)
        now = time.time()
        record = dict(previous) if isinstance(previous, dict) else {}
        changed = record.get("state") != state or record.get("reason") != (str(reason)[:96] if reason else None)
        record.update({"account_id": str(account_id)[:128], "state": state,
                       "reason": str(reason)[:96] if reason else None,
                       "updated_at": now})
        if changed or not record.get("entered_at"):
            record["entered_at"] = now
        for name in ("worker_pid", "restart_attempt", "status_age_seconds", "progress_age_seconds"):
            if name in details:
                value = details[name]
                if name in ("worker_pid", "restart_attempt"):
                    try:
                        value = max(0, min(int(value), 2147483647))
                    except (TypeError, ValueError, OverflowError):
                        value = None
                else:
                    try:
                        value = float(value)
                        if not math.isfinite(value): value = None
                        elif value < 0: value = None
                        else: value = min(value, 86400.0)
                    except (TypeError, ValueError, OverflowError):
                        value = None
                record[name] = value
        # Avoid a database write on every healthy heartbeat; persist only state
        # transitions or meaningful recovery metadata changes.
        if changed or any(record.get(k) != (previous.get(k) if isinstance(previous, dict) else None)
                          for k in ("worker_pid", "restart_attempt")):
            self.store.kv_set(key, record)
        return record
    def _prepare_account_terminal(self, account_id):
        """Create an isolated portable terminal copy for this account worker."""
        if platform.system() != "Windows":
            return os.environ.get("MT5_PATH") or (find_terminals() or [None])[0]
        base = os.environ.get("MT5_PATH") or ((find_terminals() or [None])[0])
        if not base:
            return None
        slot = os.path.join(self._account_dir(account_id), "terminal")
        target = os.path.join(slot, os.path.basename(base))
        marker = os.path.join(slot, ".gs_terminal_copy_complete.json")
        # A crash during copytree can leave terminal64.exe present while DLLs or
        # other required files are missing. Never accept an executable-only test
        # as proof that the account's isolated terminal copy is complete.
        try:
            if os.path.isfile(target) and os.path.isfile(marker):
                with open(marker, "r", encoding="utf-8") as f:
                    manifest = json.load(f)
                if (manifest.get("source_executable") == os.path.basename(base)
                        and int(manifest.get("executable_size", 0)) == os.path.getsize(target)
                        and os.path.getsize(target) > 0):
                    return target
        except Exception:
            pass
        # Existing installs from older connector releases have no completion
        # manifest. If their account-specific terminal is still running, never
        # delete its directory underneath the live process during an upgrade.
        # Adopt it in place, record its verified executable footprint, and let the
        # broker IPC readiness checks decide whether it is usable.
        if os.path.isfile(target):
            try:
                psutil_module = ensure_package("psutil", "psutil")
                wanted = os.path.normcase(os.path.abspath(target))
                running = False
                for proc in psutil_module.process_iter(["exe"]):
                    try:
                        exe = proc.info.get("exe")
                        if exe and os.path.normcase(os.path.abspath(exe)) == wanted:
                            running = True
                            break
                    except Exception:
                        continue
                if running:
                    manifest = {"source_executable": os.path.basename(base),
                                "executable_size": os.path.getsize(target),
                                "prepared_at": time.time(), "copy_format": 1,
                                "adopted_existing_running_terminal": True}
                    atomic_write(marker, json.dumps(manifest, separators=(",", ":")).encode("utf-8"))
                    log.info("adopted existing running account-isolated MT5 terminal for account %s", account_id)
                    return target
            except Exception as exc:
                log.warning("could not safely inspect an existing MT5 terminal copy: %s", _safe_diagnostic(exc))
        srcdir = os.path.dirname(base)
        staging = slot + ".staging-" + uuid.uuid4().hex
        try:
            def ignore(directory, names):
                skip = {"logs", "bases", "tester", "profiles", "cache", "config"}
                return [n for n in names if n.lower() in {x.lower() for x in skip}]
            shutil.copytree(srcdir, staging, ignore=ignore)
            staged_target = os.path.join(staging, os.path.basename(base))
            if not os.path.isfile(staged_target) or os.path.getsize(staged_target) <= 0:
                raise FileNotFoundError(staged_target)
            manifest = {"source_executable": os.path.basename(base),
                        "executable_size": os.path.getsize(staged_target),
                        "prepared_at": time.time(), "copy_format": 1}
            with open(os.path.join(staging, ".gs_terminal_copy_complete.json"), "w", encoding="utf-8") as f:
                json.dump(manifest, f, separators=(",", ":"))
                f.flush(); os.fsync(f.fileno())
            # Replace only after the full copy and marker are durable. If a prior
            # interrupted copy exists, remove it and rebuild rather than reusing it.
            if os.path.isdir(slot):
                shutil.rmtree(slot)
            os.rename(staging, slot)
            log.info("isolated MT5 terminal prepared and verified for account %s", account_id)
            return target
        except Exception as e:
            try:
                if os.path.isdir(staging):
                    shutil.rmtree(staging, ignore_errors=True)
            except Exception:
                pass
            log.error("cannot create account-isolated MT5 terminal for %s: %s", account_id, _safe_diagnostic(e))
            raise RuntimeError("account-isolated MT5 terminal could not be prepared; refusing shared-terminal login")
    def _persist_engine_config(self):
        """Publish the already-validated BOT config for local account workers.

        Account subprocesses must not independently call Render during startup;
        a transient Render/TLS timeout must not prevent them from publishing liveness.
        """
        if not isinstance(self.engine_cfg, dict):
            return
        path = os.path.join(self.dir, "engine_config.json")
        atomic_write(path, json.dumps(self.engine_cfg, separators=(",", ":")).encode("utf-8"))

    def _start_log_replication(self):
        """Run log upload outside the lease-renewal/heartbeat critical path."""
        if not self._log_upload_lock.acquire(False):
            return
        def run_upload():
            try:
                self._replicate_connector_logs()
            except Exception as exc:
                log.warning("background log replication deferred: %s", _safe_diagnostic(exc))
            finally:
                self._log_upload_lock.release()
        threading.Thread(target=run_upload, name="GS-LogUpload", daemon=True).start()

    def _next_heartbeat_sequence(self):
        """Persist a strictly increasing heartbeat number before any network send."""
        with self._heartbeat_sequence_lock:
            raw = self.store.kv_get("worker_heartbeat_sequence", 0)
            if isinstance(raw, bool):
                raise RuntimeError("persisted heartbeat sequence is corrupt")
            try:
                current = int(raw or 0)
            except (TypeError, ValueError, OverflowError):
                raise RuntimeError("persisted heartbeat sequence is corrupt")
            if current < 0 or current >= 9223372036854775807:
                raise RuntimeError("persisted heartbeat sequence is outside safe bounds")
            wall_floor = int(time.time() * 1000000)
            sequence = max(current + 1, wall_floor)
            self.store.kv_set("worker_heartbeat_sequence", sequence)
            return sequence

    def _heartbeat(self, diagnostic_only=False):
        # Child account workers each run in a separate OS process because the MT5
        # package has process-global terminal state. Never renew a lease from a dead,
        # stale, or PID-mismatched status file.
        accounts, holding, events = [], [], []
        holding_leases = {}
        event_ids = {}
        now_local = time.time()
        account_ids = list(self.runners)
        try: event_cursor = int(self.store.kv_get("heartbeat_event_cursor", 0) or 0) % max(1, len(account_ids))
        except Exception: event_cursor = 0
        if account_ids:
            account_ids = account_ids[event_cursor:] + account_ids[:event_cursor]
        for aid in account_ids:
            proc = self.runners[aid]
            alive = proc.poll() is None
            st = self._read_status(aid)
            fresh = False
            pid_matches = False
            if alive and st:
                try:
                    status_ts = float(st.get("connector_status_ts", 0))
                    status_pid = int(st.get("worker_pid", 0))
                    pid_matches = status_pid == int(proc.pid)
                    fresh = (pid_matches and 0 <= now_local - status_ts <= 30 and status_ts <= now_local + 5)
                except (TypeError, ValueError):
                    fresh = False
                    pid_matches = False
            # Lease liveness and broker-snapshot freshness are deliberately separate.
            # A live child with a matching PID continues to hold its lease while its
            # MT5 snapshot is stale; stale telemetry is never uploaded. This prevents
            # a slow IPC call or a delayed status write from causing an unsafe lease
            # handover and a 403 on the still-running account worker. _spawn_account()
            # independently restarts a genuinely stalled child and refuses duplicates
            # if the old process cannot be stopped.
            startup_age = time.time() - float(self.runner_started_at.get(aid, now_local))
            assignment = {}
            try:
                with open(os.path.join(self._account_dir(aid), "assignment.json"), "r", encoding="utf-8") as af:
                    assignment = json.load(af) or {}
            except Exception:
                assignment = {}
            lease_id = str((st or {}).get("lease_id") or assignment.get("lease_id") or "")
            if _lease_hold_eligible(alive, pid_matches, not bool(st), startup_age) and lease_id:
                holding.append(aid)
                holding_leases[aid] = lease_id
            if fresh and lease_id:
                snap = dict(st)
                snap["lease_id"] = lease_id
                accounts.append(snap)
            elif alive:
                log.warning("account worker %s is alive but its broker snapshot is stale; lease retained, telemetry skipped", aid)

            # Drain only events belonging to a live account worker with a fresh status.
            # Do not mark them sent until the Render heartbeat request succeeds.
            db = os.path.join(self._account_dir(aid), "state.db")
            if fresh and len(events) < 500 and os.path.exists(db):
                try:
                    es = StateStore(db)
                    pending = es.pending_events(100)
                    selected = pending[:100]
                    if selected and lease_id:
                        events.extend([dict(e, lease_id=lease_id) for e in selected])
                        event_ids[aid] = [e["event_id"] for e in selected]
                    es.c.close()
                except Exception as e:
                    log.warning("could not collect events for account %s: %s", aid, e)

        wi = self.worker_info()
        # Log upload must never delay the account-lease heartbeat.
        self._start_log_replication()
        heartbeat_started = time.monotonic()
        heartbeat_sequence = self._next_heartbeat_sequence()
        r = self.client.call("POST", "/api/v1/workers/heartbeat", dict(version=VERSION, heartbeat_sequence=heartbeat_sequence, holding=holding,
                        holding_leases=holding_leases, accounts=accounts, events=events,
                        worker_info=wi, draining=wi.get("draining", False)), timeout=30)
        heartbeat_latency_ms = round((time.monotonic() - heartbeat_started) * 1000.0, 1)
        acknowledged_server_time = validate_heartbeat_ack(r, self.cfg.get("worker_id"), heartbeat_sequence)
        self.server_time = acknowledged_server_time
        if diagnostic_only:
            self.set_runtime(last_heartbeat=time.time(), last_heartbeat_latency_ms=heartbeat_latency_ms)
        else:
            self.set_runtime(last_heartbeat=time.time(), last_heartbeat_latency_ms=heartbeat_latency_ms,
                             stage="online", stage_detail="BOT/Render acknowledged this computer's heartbeat",
                             last_error=None, queued_accounts=r.get("queued_accounts"), scheduler=r.get("scheduler"),
                             assigned_accounts=len(r.get("assignments") or []))
        if account_ids:
            try: self.store.kv_set("heartbeat_event_cursor", (event_cursor + min(5, len(account_ids))) % len(account_ids))
            except Exception: pass
        # Mark only event IDs explicitly accepted under the current account lease.
        # Stale-generation events remain durable and can be re-enveloped after a
        # valid assignment refresh instead of being silently discarded.
        accepted_event_ids = set(str(x) for x in (r.get("accepted_event_ids") or []))
        for aid, ids in event_ids.items():
            accepted_ids = [event_id for event_id in ids if event_id in accepted_event_ids]
            if not accepted_ids:
                continue
            db = os.path.join(self._account_dir(aid), "state.db")
            try:
                es = StateStore(db)
                es.mark_sent(accepted_ids)
                es.c.close()
            except Exception as e:
                log.warning("could not acknowledge delivered events for account %s: %s", aid, e)
        if not diagnostic_only and (self.engine_cfg is None or r.get("config_hash") != (self.engine_cfg or {}).get("hash")):
            refreshed_config = self.client.call("GET", "/api/v1/engine/config")
            validate_backend_contract(refreshed_config)
            self.engine_cfg = refreshed_config
            self._persist_engine_config()
        return r
    def auto_enroll(self):
        saved_secrets = self.secrets.load() or {}
        has_token = bool(saved_secrets.get("worker_token"))
        has_worker_id = bool(self.cfg.get("worker_id"))
        authority = discover_wave_authority(force_refresh=True)
        if authority.get("state") != "ACTIVE" or authority.get("routing_allowed") is not True:
            raise RuntimeError("shared wave authority is BLOCKED; automatic BOT registration is paused")
        wave_id = int(authority["active_wave"])
        urls = connector_backend_urls(self.cfg, allow_authority_change=True)
        selected_url = urls[0]
        same_pair = (self.cfg.get("url", "").rstrip("/") == selected_url
                     and not isinstance(self.cfg.get("wave_id"), bool)
                     and self.cfg.get("wave_id") in (None, "", wave_id, str(wave_id)))
        if self.cfg.get("url") and has_token and has_worker_id and same_pair:
            # Upgrade legacy local config without asking the owner to set variables.
            # The authority and BOT endpoint are rediscovered from the embedded WEB map.
            self.cfg.update(url=selected_url, urls=urls, wave_id=wave_id,
                            wave_epoch=int(authority["epoch"]))
            atomic_write(self.cfg_path, json.dumps(self.cfg, separators=(",", ":")).encode())
            secure_local_path(self.cfg_path, is_dir=False)
        else:
            # When the shared authority selects another wave, register this same
            # protected installation identity with that wave's paired BOT. The
            # existing installation token is reused for idempotent registration.
            self.enroll(urls, expected_wave=wave_id, authority_epoch=int(authority["epoch"]))
        if platform.system() == "Windows":
            try:
                startup(True)
            except Exception as e:
                log.warning("could not register startup task: %s", e)

    def _active_account_count(self):
        active_ids = set()
        now_local = time.time()
        try:
            names = set(os.listdir(self._account_dirs()))
        except Exception:
            names = set()
        names.update(self.runners)
        for aid in names:
            st = self._read_status(aid) or {}
            proc = self.runners.get(aid)
            alive = (proc.poll() is None) if proc is not None else process_is_running(st.get("worker_pid"))
            try:
                fresh = (alive and int(st.get("worker_pid", 0)) > 0
                         and 0 <= now_local - float(st.get("connector_status_ts", 0)) <= 30)
            except (TypeError, ValueError):
                fresh = False
            if fresh:
                active_ids.add(aid)
        return len(active_ids)

    def _replicate_connector_logs(self):
        """Spool logs durably; remove unique archives only after their EOF offset commits."""
        sources = [(connector_log_path() or os.path.join(self.dir, "connector.log"), os.path.dirname(connector_log_path() or self.dir))]
        try:
            for aid in os.listdir(self._account_dirs()):
                folder = self._account_dir(aid)
                sources.append((os.path.join(folder, "connector.log"), folder))
        except Exception as exc:
            log.warning("log replication enumeration failed: %s", _safe_diagnostic(exc))
        candidates = []
        for base, folder in sources:
            candidates.append((base, base, False))
            try:
                for name in os.listdir(folder):
                    if name.startswith("connector.log.archive-"):
                        candidates.append((os.path.join(folder, name), base, True))
                    elif re.fullmatch(r"connector\.log\.[1-9][0-9]*", name):
                        candidates.append((os.path.join(folder, name), base, False))
            except OSError as exc:
                log.warning("log archive enumeration failed: %s", _safe_diagnostic(exc))
        # Process renamed archives before the replacement active file so an inode's
        # prior offset can be migrated before the active-path row is refreshed.
        candidates.sort(key=lambda item: (not item[2], item[0]))
        db = self.store.c
        for path, base, is_archive in candidates:
            try:
                with _coordinated_log_lock(base):
                    if not os.path.isfile(path):
                        continue
                    st = os.stat(path)
                    inode = str(getattr(st, "st_ino", 0) or (str(st.st_ctime_ns) if hasattr(st, "st_ctime_ns") else int(st.st_ctime)))
                    with self.store.lock:
                        row = db.execute("SELECT inode,offset FROM log_offsets WHERE path=?", (path,)).fetchone()
                        prior_path_row = None
                        if not (row and row[0] == inode):
                            prior_path_row = db.execute("SELECT path,offset FROM log_offsets WHERE inode=? ORDER BY rowid DESC LIMIT 1", (inode,)).fetchone()
                    offset = int(row[1]) if row and row[0] == inode else (int(prior_path_row[1]) if prior_path_row else 0)
                    if offset > st.st_size:
                        offset = 0
                    with open(path, "rb") as stream:
                        stream.seek(offset); consumed = 0; count = 0
                        while count < 500 and consumed < 2_000_000:
                            line_start = stream.tell(); raw = stream.readline(12001)
                            if not raw:
                                break
                            if not raw.endswith(b"\n") and len(raw) >= 12001:
                                stream.seek(line_start); break
                            line_end = stream.tell(); consumed += line_end-line_start; count += 1
                            content = _safe_diagnostic(raw.decode("utf-8", "replace").rstrip("\r\n"), limit=12000)
                            if not content:
                                continue
                            source = "connector" if os.path.dirname(path) == self.dir else "account:" + os.path.basename(os.path.dirname(path))[:48]
                            seq = "%s:%s:%s:%s" % (source, os.path.basename(path), inode, line_start)
                            event_id = hashlib.sha256((str(self.cfg.get("installation_id", ""))+"\0"+seq).encode()).hexdigest()
                            with self.store.lock:
                                db.execute("INSERT OR IGNORE INTO log_outbox(event_id,source,seq,content,ts,sent) VALUES(?,?,?,?,?,0)",
                                           (event_id, source, seq, content, st.st_mtime))
                                db.commit()
                        new_offset = stream.tell()
                    with self.store.lock:
                        db.execute("INSERT OR REPLACE INTO log_offsets(path,inode,offset) VALUES(?,?,?)", (path,inode,new_offset))
                        if prior_path_row and prior_path_row[0] != path:
                            db.execute("DELETE FROM log_offsets WHERE path=? AND inode=?", (prior_path_row[0],inode))
                        db.commit()
                        committed = db.execute("SELECT inode,offset FROM log_offsets WHERE path=?", (path,)).fetchone()
                    # The outbox insert(s) and EOF offset are durable before archive deletion.
                    # BOT acknowledgement is not required: the SQLite outbox now owns delivery.
                    if is_archive and committed and committed[0] == inode and int(committed[1]) >= st.st_size:
                        current = os.stat(path)
                        if current.st_size == st.st_size:
                            os.unlink(path)
                            with self.store.lock:
                                db.execute("DELETE FROM log_offsets WHERE path=? AND inode=?", (path,inode))
                                db.commit()
            except Exception as exc:
                log.warning("log spool failed for %s: %s", os.path.basename(path), _safe_diagnostic(exc))
        try:
            with self.store.lock:
                rows = db.execute("SELECT event_id,source,seq,content,ts FROM log_outbox WHERE sent=0 ORDER BY rowid LIMIT 60").fetchall()
            if rows:
                payload = {"events": [{"event_id":r[0],"source":r[1],"seq":r[2],"content":r[3],"ts":r[4]} for r in rows]}
                saved = self.secrets.load() or {}
                client = BackendClient(connector_backend_urls(self.cfg), saved.get("worker_token"), expected_wave=connector_wave_id(self.cfg))
                result = client.call("POST", "/api/v1/workers/logs/batch", payload, timeout=(4, 6))
                acknowledged = set(result.get("accepted_event_ids", []))
                if acknowledged:
                    with self.store.lock:
                        db.executemany("DELETE FROM log_outbox WHERE event_id=?", [(event_id,) for event_id in acknowledged]); db.commit()
        except Exception as exc:
            log.warning("connector log batch remains queued for retry: %s", _safe_diagnostic(exc))

    def _collect_connector_logs(self, max_lines=400, max_chars=90000):
        """Return a bounded redacted tail; never load an unbounded log file into RAM."""
        candidates = []
        central = connector_log_path() or os.path.join(self.dir, "connector.log")
        if os.path.isfile(central):
            candidates.append((os.path.getmtime(central), "connector", central))
        try:
            for aid in os.listdir(self._account_dirs()):
                path = os.path.join(self._account_dir(aid), "connector.log")
                if os.path.isfile(path):
                    candidates.append((os.path.getmtime(path), "account:" + str(aid)[:48], path))
        except Exception as exc:
            log.warning("could not enumerate account logs: %s", _safe_diagnostic(exc))
        candidates.sort(key=lambda item: item[0])
        per_file = max(20, int(max_lines / max(1, len(candidates))))
        entries, used = [], 0
        for _mtime, source, path in candidates:
            try:
                with open(path, "rb") as stream:
                    stream.seek(0, os.SEEK_END)
                    size = stream.tell()
                    stream.seek(max(0, size - 512 * 1024), os.SEEK_SET)
                    raw = stream.read(512 * 1024)
                lines = raw.decode("utf-8", "replace").splitlines()[-per_file:]
                for raw_line in lines:
                    line = _safe_diagnostic(raw_line, limit=3000)
                    if not line:
                        continue
                    rendered = "[%s] %s" % (source, line)
                    cost = len(rendered)
                    if used + cost > max_chars:
                        continue
                    entries.append(rendered)
                    used += cost
            except Exception as exc:
                rendered = "[%s] log read failed: %s" % (source, _safe_diagnostic(exc, limit=300))
                if used + len(rendered) <= max_chars:
                    entries.append(rendered); used += len(rendered)
        return entries[-max_lines:]

    def worker_info(self):
        active = self._active_account_count()
        account_issues = []
        try:
            for aid in os.listdir(self._account_dirs()):
                st = self._read_status(aid)
                if not st:
                    continue
                issue = st.get("connector_issue")
                if isinstance(issue, dict):
                    account_issues.append(issue)
        except Exception as exc:
            log.warning("could not collect account diagnostics: %s", _safe_diagnostic(exc))
        terminals = find_terminals()
        api_ready = os.environ.get("GS_MT5_API_READY") == "1"
        if platform.system() != "Windows":
            api_ready = os.environ.get("GS_MT5_API_READY") == "1"
        report = resource_report(self.dir, active)
        runtime = self.runtime_snapshot()
        if self.engine_cfg is None:
            report["draining"] = True
        report.update(dict(os=platform.platform(), os_release=platform.release(), architecture=platform.machine(),
                           python=sys.version.split()[0], hostname=socket.gethostname(), machine_id=self.machine_id,
                           installation_id=self.cfg.get("installation_id"), worker_id=self.cfg.get("worker_id"),
                           connector_uptime_seconds=max(0, int(time.time() - self.process_started_at)),
                           last_successful_heartbeat_at=runtime.get("last_heartbeat"),
                           last_heartbeat_latency_ms=runtime.get("last_heartbeat_latency_ms"),
                           heartbeat_latency_status=runtime.get("heartbeat_latency_status", "UNKNOWN"),
                           heartbeat_failure_streak=max(0, min(1000000, int(runtime.get("heartbeat_failure_streak", 0) or 0))),
                           heartbeat_freshness=classify_heartbeat_freshness(runtime.get("last_heartbeat"))["status"],
                           connector_recovery_state=("RECOVERING" if runtime.get("stage") in ("reconnecting", "backend_error") else "DEGRADED" if int(runtime.get("heartbeat_failure_streak", 0) or 0) > 0 or runtime.get("heartbeat_latency_status") in ("ELEVATED", "SLOW") else "HEALTHY" if runtime.get("last_heartbeat") else "UNKNOWN"),
                           connector_stage=runtime.get("stage", "unknown"),
                           connector_stage_detail=runtime.get("stage_detail", "No connector status detail reported"),
                           connector_last_error=runtime.get("last_error"),
                           runtime_updated_at=runtime.get("updated_at"),
                           connection_restart_count=runtime.get("restart_count", 1),
                           previous_connector_stage=runtime.get("previous_stage", "unknown"),
                           last_connection_transition_at=runtime.get("last_connection_transition_at"),
                           last_connection_error_at=runtime.get("last_connection_error_at"),
                           mt5_terminals=terminals, mt5_terminal_count=len(terminals), mt5_ready=bool(terminals) and api_ready,
                           mt5_api_ready=api_ready, active_account_workers=active, strategy_gaps=strategy_gaps(), connector_version=VERSION,
                           account_issues=account_issues, connector_issue=self.store.kv_get("connector_issue"),
                           computer_capacity_state=("FULL" if report.get("draining") else "AVAILABLE"),
                           connector_logs=self._collect_connector_logs(),
                           connector_logs_generated_at=time.time()))
        return report

    @staticmethod
    def _broker_identity(server, login):
        try:
            login = str(int(str(login).strip()))
        except (TypeError, ValueError):
            login = str(login or "").strip()
        return (str(server or "").strip().casefold(), login)

    def _identity_owned_by_other_local_worker(self, aid, assignment):
        identity = self._broker_identity(assignment.get("server"), assignment.get("login"))
        if not all(identity):
            return False
        # Defense in depth: Render's durable identity lock is authoritative, while
        # this local check prevents two account subprocesses on one PC from opening
        # the same MT5 login if a stale/incorrect assignment is ever delivered.
        for other_id, proc in list(self.runners.items()):
            if str(other_id) == str(aid) or proc.poll() is not None:
                continue
            status = self._read_status(other_id) or {}
            if not status:
                try:
                    path = os.path.join(self._account_dir(other_id), "assignment.json")
                    if os.path.isfile(path):
                        with open(path, encoding="utf-8") as f:
                            status = json.load(f)
                except Exception:
                    status = {}
            other_identity = self._broker_identity(status.get("server"), status.get("login"))
            if not all(other_identity):
                try:
                    path = os.path.join(self._account_dir(other_id), "assignment.json")
                    if os.path.isfile(path):
                        with open(path, encoding="utf-8") as f:
                            saved_assignment = json.load(f)
                        other_identity = self._broker_identity(saved_assignment.get("server"), saved_assignment.get("login"))
                except Exception:
                    pass
            if other_identity == identity:
                log.error("refusing account %s: MT5 identity is already held locally by account %s", aid, other_id)
                return True
        return False

    def _reconcile_account_assignments(self, assigned):
        """Supervise each account independently; one bad worker must not starve peers.

        A newly started worker still ends this pass to stagger MT5 startup on
        resource-constrained PCs. A failed start/recovery is recorded per account
        and the remaining assignments are still considered in this heartbeat.
        """
        if not isinstance(assigned, dict):
            raise TypeError("assigned accounts must be a validated mapping")
        for aid, assignment in assigned.items():
            try:
                before = self.runners.get(aid)
                before_pid = before.pid if before is not None and before.poll() is None else None
                self._spawn_account(assignment)
                after = self.runners.get(aid)
                after_pid = after.pid if after is not None and after.poll() is None else None
                issue_key = "account_supervision_issue:" + str(aid)
                if after_pid is not None:
                    prior_issue = self.store.kv_get(issue_key)
                    if isinstance(prior_issue, dict) and prior_issue.get("status") == "ACTIVE":
                        prior_issue.update(status="RESOLVED", resolved_at=time.time())
                        self.store.kv_set(issue_key, prior_issue)
                if after_pid is not None and after_pid != before_pid:
                    # Stagger terminal startup so several MT5 IPC sessions are not
                    # launched simultaneously on a memory-constrained Windows PC.
                    break
            except Exception as exc:
                message = _safe_diagnostic(exc, limit=500)
                log.exception("account %s supervision failed; continuing with other assigned accounts", aid)
                try:
                    self.store.kv_set("account_supervision_issue:" + str(aid), {
                        "status": "ACTIVE", "category": "account_worker_supervision",
                        "account_id": str(aid), "message": message,
                        "occurred_at": time.time(),
                    })
                except Exception as record_exc:
                    log.error("could not persist account %s supervision diagnostic: %s",
                              aid, _safe_diagnostic(record_exc, limit=300))
                continue

    def _stop_unassigned_accounts(self, known, assigned):
        """Stop removed assignments independently without blocking peer cleanup."""
        for aid in known:
            if aid in assigned:
                continue
            try:
                stopped = self._stop_account(aid)
                issue_key = "account_supervision_issue:" + str(aid)
                prior_issue = self.store.kv_get(issue_key)
                if stopped and isinstance(prior_issue, dict) and prior_issue.get("status") == "ACTIVE":
                    prior_issue.update(status="RESOLVED", resolved_at=time.time())
                    self.store.kv_set(issue_key, prior_issue)
                elif not stopped:
                    self.store.kv_set(issue_key, {
                        "status": "ACTIVE", "category": "account_worker_shutdown",
                        "account_id": str(aid),
                        "message": "Graceful shutdown is still pending; worker retained to avoid interrupting an uncertain broker action.",
                        "occurred_at": time.time(),
                    })
            except Exception as exc:
                message = _safe_diagnostic(exc, limit=500)
                log.exception("account %s shutdown failed; continuing cleanup for other accounts", aid)
                try:
                    self.store.kv_set("account_supervision_issue:" + str(aid), {
                        "status": "ACTIVE", "category": "account_worker_shutdown",
                        "account_id": str(aid), "message": message,
                        "occurred_at": time.time(),
                    })
                except Exception as record_exc:
                    log.error("could not persist account %s shutdown diagnostic: %s",
                              aid, _safe_diagnostic(record_exc, limit=300))

    def _worker_restart_guard(self, account_id, now=None):
        """Load a bounded per-account crash-loop guard from durable local state."""
        current = time.time() if now is None else float(now)
        raw = self.store.kv_get("account_restart_guard:" + str(account_id))
        if not isinstance(raw, dict):
            return {"window_started_at": current, "attempts": 0, "blocked_until": 0.0}
        try:
            window_started = float(raw.get("window_started_at", current))
            attempts = int(raw.get("attempts", 0))
            blocked_until = float(raw.get("blocked_until", 0.0))
            next_retry_at = float(raw.get("next_retry_at", 0.0))
            if (not all(math.isfinite(v) for v in (window_started, blocked_until, next_retry_at))
                    or attempts < 0 or attempts > 1000000):
                raise ValueError("invalid restart guard")
            if window_started > current + 300:
                window_started = current
            if blocked_until < 0 or blocked_until > current + 86400:
                blocked_until = 0.0
            if next_retry_at < 0 or next_retry_at > current + 600:
                next_retry_at = 0.0
            if current - window_started >= 600 or current < window_started:
                return {"window_started_at": current, "attempts": 0,
                        "blocked_until": 0.0, "next_retry_at": 0.0}
            return {"window_started_at": window_started, "attempts": attempts,
                    "blocked_until": blocked_until, "next_retry_at": next_retry_at}
        except (TypeError, ValueError, OverflowError):
            return {"window_started_at": current, "attempts": 0,
                    "blocked_until": 0.0, "next_retry_at": 0.0}

    def _record_worker_restart_attempt(self, account_id, now=None):
        """Persist restart attempts and apply a cooldown after repeated failures."""
        current = time.time() if now is None else float(now)
        state = self._worker_restart_guard(account_id, current)
        limit = int(_bounded_env_number("GS_WORKER_RESTART_BURST_LIMIT", 5, 2, 12))
        cooldown = _bounded_env_number("GS_WORKER_RESTART_COOLDOWN", 900.0, 60.0, 3600.0)
        attempts = min(1000000, int(state["attempts"]) + 1)
        blocked_until = current + cooldown if attempts >= limit else 0.0
        retry_delay = account_process_restart_delay(attempts, 1.0)
        next_retry_at = current + retry_delay
        updated = {"window_started_at": state["window_started_at"],
                   "attempts": attempts, "blocked_until": blocked_until,
                   "next_retry_at": next_retry_at, "updated_at": current}
        self.store.kv_set("account_restart_guard:" + str(account_id), updated)
        self.runner_restart_attempts[account_id] = attempts
        return updated

    def _clear_worker_restart_guard(self, account_id):
        """Clear crash-loop history only after the account worker is healthy."""
        now = time.time()
        self.runner_restart_attempts[account_id] = 0
        self.runner_restart_after.pop(account_id, None)
        self.store.kv_set("account_restart_guard:" + str(account_id), {
            "window_started_at": now, "attempts": 0,
            "blocked_until": 0.0, "next_retry_at": 0.0, "updated_at": now,
        })

    def _spawn_account(self, assignment):
        aid = validate_account_assignment_identity(assignment)
        validate_broker_assignment_identity(assignment)
        if self._identity_owned_by_other_local_worker(aid, assignment):
            return
        guard = self._worker_restart_guard(aid)
        existing_proc = self.runners.get(aid)
        now_guard = time.time()
        if (existing_proc is None or existing_proc.poll() is not None) and now_guard < float(guard.get("next_retry_at", 0.0)):
            return
        if now_guard < float(guard.get("blocked_until", 0.0)):
            self._set_account_recovery_state(
                aid, "BLOCKED", "worker_crash_loop_cooldown",
                restart_attempt=int(guard.get("attempts", 0)))
            log.error("account worker %s is in crash-loop cooldown; refusing automatic restart until %.0f",
                      aid, float(guard.get("blocked_until", 0.0)))
            return
        if existing_proc is not None and existing_proc.poll() is not None:
            now_ts = time.time()
            if now_ts < float(self.runner_restart_after.get(aid, 0)):
                return
            guard = self._record_worker_restart_attempt(aid, now_ts)
            attempts = int(guard["attempts"])
            if float(guard.get("blocked_until", 0.0)) > now_ts:
                self._set_account_recovery_state(
                    aid, "BLOCKED", "worker_crash_loop_cooldown",
                    worker_pid=getattr(existing_proc, "pid", None), restart_attempt=attempts)
                log.error("account worker %s reached restart burst limit; automatic restart paused", aid)
                self.runners.pop(aid, None)
                self.runner_started_at.pop(aid, None)
                return
            self._set_account_recovery_state(aid, "EXITED", "worker_process_exited",
                                             worker_pid=getattr(existing_proc, "pid", None),
                                             restart_attempt=attempts)
            delay = int(math.ceil(account_process_restart_delay(attempts)))
            self.runner_restart_after[aid] = now_ts + delay
            log.warning("account worker %s exited with code %s; controlled restart attempt %s (next retry in %ss)",
                        aid, existing_proc.returncode, attempts, delay)
            self.runners.pop(aid, None)
            self.runner_started_at.pop(aid, None)
        if aid in self.runners and self.runners[aid].poll() is None:
            st = self._read_status(aid) or {}
            proc = self.runners[aid]
            now_ts = time.time()
            stalled = False
            status_age = -1.0
            progress_age = -1.0
            try:
                status_age = now_ts - float(st.get("connector_status_ts", 0))
                fresh = (int(st.get("worker_pid", 0)) == int(proc.pid)
                         and 0 <= status_age <= 45)
                progress_ts = float(st.get("runner_progress_ts", st.get("connector_status_ts", 0)) or 0)
                progress_age = now_ts - progress_ts if progress_ts > 0 else status_age
            except (TypeError, ValueError):
                fresh, progress_age, stalled = False, 1e9, True
            age = now_ts - float(self.runner_started_at.get(aid, now_ts))
            # Invalid operator overrides must never break the supervision loop.
            # Keep the watchdog threshold bounded for predictable recovery.
            progress_timeout = _bounded_env_number(
                "GS_WORKER_PROGRESS_TIMEOUT", 210.0, 30.0, 900.0)
            stalled = stalled or progress_age > progress_timeout
            if (fresh and not stalled) or (not st and age < WORKER_STARTUP_GRACE_SECONDS):
                self._clear_worker_restart_guard(aid)
                self._set_account_recovery_state(aid, "HEALTHY", None,
                                                 worker_pid=proc.pid, restart_attempt=0,
                                                 status_age_seconds=max(0.0, status_age),
                                                 progress_age_seconds=max(0.0, progress_age))
                self._write_assignment(aid, assignment)
                return
            now_ts = time.time()
            if now_ts < float(self.runner_restart_after.get(aid, 0)):
                return
            guard = self._record_worker_restart_attempt(aid, now_ts)
            attempts = int(guard["attempts"])
            if float(guard.get("blocked_until", 0.0)) > now_ts:
                self._set_account_recovery_state(
                    aid, "BLOCKED", "worker_crash_loop_cooldown",
                    worker_pid=getattr(proc, "pid", None), restart_attempt=attempts)
                log.error("account worker %s reached restart burst limit; automatic restart paused", aid)
                return
            recovery_reason = "worker_progress_stalled" if stalled else "worker_status_stale_or_missing"
            self._set_account_recovery_state(aid, "RECOVERING", recovery_reason,
                                             worker_pid=proc.pid, restart_attempt=attempts,
                                             status_age_seconds=status_age,
                                             progress_age_seconds=progress_age)
            delay = int(math.ceil(account_process_restart_delay(attempts)))
            self.runner_restart_after[aid] = now_ts + delay
            log.warning("account worker %s is %s (status_age=%.1fs, progress_age=%.1fs); controlled restart attempt %s (next retry in %ss)",
                        aid, "stalled" if stalled else "stale/missing", status_age if "status_age" in locals() else -1,
                        progress_age if "progress_age" in locals() else -1, attempts, delay)
            old_proc = proc
            self._stop_account(aid)
            if old_proc.poll() is None:
                self.runners[aid] = old_proc
                log.error("account worker %s did not stop; refusing duplicate process", aid)
                return
        adir = self._account_dir(aid)
        # If the coordinator restarted and an account child survived, stop it cleanly
        # before measuring free capacity. Otherwise the orphan's fresh status file can
        # count itself as an active slot and permanently block its own replacement on
        # a low-RAM host. Never create two MT5 sessions for one account.
        status = self._read_status(aid)
        if status and process_is_running(status.get("worker_pid")):
            self._stop_account(aid)
            status = self._read_status(aid)
            if status and process_is_running(status.get("worker_pid")):
                log.error("account %s old worker did not stop; refusing duplicate worker", aid)
                return
        # Re-admission is subject to the same measured RAM/disk/CPU gate as a first
        # launch. A persisted assignment is not proof that the host still has capacity.
        if aid not in self.runners:
            active_now = self._active_account_count()
            capacity_now = resource_report(self.dir, active_now)
            if not _capacity_allows_new_worker(active_now, int(capacity_now.get("effective_capacity", 0))):
                log.info("account %s remains queued: measured capacity is %s active / %s safe slots",
                         aid, active_now, capacity_now.get("effective_capacity", 0))
                return
        try: os.remove(os.path.join(adir, "stop"))
        except FileNotFoundError: pass
        try:
            terminal = self._prepare_account_terminal(aid)
        except Exception as exc:
            log.error("account %s terminal preparation failed; refusing worker start: %s", aid, exc)
            return
        if platform.system() == "Windows" and not terminal:
            log.error("account %s has no isolated MT5 terminal path; refusing shared-terminal fallback", aid)
            return
        script = os.path.abspath(__file__)
        if getattr(sys, "frozen", False):
            cmd = [sys.executable, "account-worker", "--account", aid, "--root", self.dir, "--dir", adir]
        else:
            cmd = [sys.executable, script, "account-worker", "--account", aid, "--root", self.dir, "--dir", adir]
        if terminal:
            cmd += ["--terminal", terminal]
        env = os.environ.copy()
        env["GS_DATA_DIR"] = adir
        # Every isolated account process must load the same protocol-compatible BOT
        # engine selected by the coordinator; do not make child workers re-download
        # a potentially different main-branch revision.
        env["GS_BOT_ENGINE_PATH"] = _BOT_ENGINE_PATH
        if terminal:
            env["MT5_PATH"] = terminal
            env["GS_MT5_PORTABLE"] = "1"
        env["GS_ROOT_DATA_DIR"] = self.dir
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if platform.system() == "Windows" else 0
        proc = subprocess.Popen(cmd, env=env, creationflags=flags, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.runners[aid] = proc
        started = time.time()
        self.runner_started_at[aid] = started
        self._write_assignment(aid, assignment)
        provisional = {"account_id": aid, "worker_pid": int(proc.pid), "connector_status_ts": started,
                       "connector_version": VERSION, "runner_state": "starting",
                       "snapshot_stale": True, "worker_starting": True}
        try:
            atomic_write(self._status_path(aid), json.dumps(provisional, separators=(",", ":")).encode("utf-8"))
        except Exception as status_exc:
            log.warning("could not publish startup liveness for account %s: %s", aid, _safe_diagnostic(status_exc))
        log.info("started isolated account worker %s (pid=%s)", aid, proc.pid)
    def _write_assignment(self, aid, assignment):
        """Durably publish one validated assignment without exposing partial JSON."""
        validate_account_assignment_identity(assignment, expected_account_id=aid)
        path = os.path.join(self._account_dir(aid), "assignment.json")
        payload = dict(assignment, _server_time=self.server_time or time.time())
        # Use a unique same-directory temporary file, flush it to disk, and then
        # atomically replace the previous assignment. A fixed .tmp name can collide
        # with recovery/overlapping supervisor activity, while a plain write can
        # leave truncated JSON after power loss. atomic_write preserves the last
        # complete assignment until the new validated record is ready.
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        atomic_write(path, raw)
    def _dispatch_command(self, command):
        try:
            normalized = validate_account_control_command(command, now_ts=self.server_time or time.time())
        except (TypeError, ValueError) as exc:
            log.error("refusing malformed or expired account command before routing: %s", _safe_diagnostic(exc))
            return False
        aid, cid = normalized["account_id"], normalized["command_id"]
        if aid not in self.runners or self.runners[aid].poll() is not None:
            log.warning("command %s has no active account worker; it will be redelivered", cid)
            return False
        path = os.path.join(self._account_dir(aid), "commands.json")
        try:
            with open(path, encoding="utf-8") as existing:
                items = json.load(existing) if os.path.exists(path) else []
            if not isinstance(items, list):
                raise ValueError("local command queue is not a list")
        except FileNotFoundError:
            items = []
        except Exception as exc:
            log.error("refusing command dispatch because local queue cannot be validated: %s", _safe_diagnostic(exc))
            return False
        for item in items:
            try:
                prior = validate_account_control_command(item, expected_account_id=aid)
            except (TypeError, ValueError):
                log.error("refusing command dispatch because local queue contains an invalid record")
                return False
            if prior["command_id"] == cid:
                # A command ID is immutable. Treat only an exact redelivery as
                # idempotent; never let a reused ID silently change command type
                # or expiry while an earlier command is still queued locally.
                if prior == normalized:
                    return True
                log.error("refusing conflicting account command replay for command %s", cid)
                return False
        items.append(normalized)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f: json.dump(items, f)
        os.replace(tmp, path)
        return True
    def command_needs_dispatch(self, command_id):
        cid = str(command_id)
        if cid in self.handled:
            return False
        # A non-null result means the command already ran and its result is waiting
        # for delivery. Never execute it a second time while that result is pending.
        return self.store.kv_get("command_result:" + cid) is None

    def _stop_account(self, aid):
        """Request account-worker shutdown; never kill a process mid broker action.

        A worker that exceeds the graceful wait remains tracked so reconciliation
        cannot mistake an uncertain MT5 execution for a clean stop or start a twin.
        """
        proc = self.runners.pop(aid, None)
        started_at = self.runner_started_at.pop(aid, None)
        adir = self._account_dir(aid)
        status = self._read_status(aid) or {}
        pid = status.get("worker_pid")
        try:
            with open(os.path.join(adir, "stop"), "w", encoding="utf-8") as f:
                f.write(str(time.time()))
        except Exception as exc:
            log.warning("could not write graceful stop request for account %s: %s", aid, _safe_diagnostic(exc))
        if proc is not None:
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                if proc.poll() is None:
                    self.runners[aid] = proc
                    if started_at is not None:
                        self.runner_started_at[aid] = started_at
                    log.error("account worker %s did not stop within 30 seconds; leaving it alive and tracked to protect broker-action reconciliation", aid)
                    return False
            return True
        # A child may have survived a coordinator restart, so no Popen handle exists.
        deadline = time.monotonic() + 30
        while pid and process_is_running(pid) and time.monotonic() < deadline:
            time.sleep(0.25)
        if pid and process_is_running(pid):
            log.error("orphan account worker %s (pid=%s) did not stop within 30 seconds; refusing to kill it or launch a duplicate", aid, pid)
            return False
        return True

    def _recover_active_wave(self):
        """Safely re-pair this installation when shared WEB authority changes.

        Account worker processes are stopped gracefully before the connector
        registers against the newly authoritative BOT. No command is replayed
        across waves, and queued local results remain durable in StateStore.
        """
        authority = discover_wave_authority(force_refresh=True)
        if authority.get("state") != "ACTIVE" or authority.get("routing_allowed") is not True:
            raise RuntimeError("shared wave authority is blocked; connector remains paused")
        active_wave = int(authority.get("active_wave") or 0)
        current_wave = self.cfg.get("wave_id")
        current_url = str(self.cfg.get("url") or "").rstrip("/")
        target_url = str(authority.get("bot_base_url") or "").rstrip("/")
        if (active_wave not in (1, 2, 3)
                or authority.get("bot_service_id") != "BOT%d" % active_wave
                or not target_url):
            raise RuntimeError("shared wave authority returned an invalid WEB/BOT pairing")
        if (not isinstance(current_wave, bool)
                and current_wave in (active_wave, str(active_wave))
                and current_url == target_url):
            return False

        self.set_runtime(stage="wave_transition",
                         stage_detail="Shared authority changed; safely stopping account workers before BOT re-pairing")
        for account_id in list(getattr(self, "runners", {})):
            if not self._stop_account(account_id):
                raise RuntimeError("account worker %s has not stopped safely; BOT wave transition is paused" % account_id)

        # Reuse the protected installation identity and worker token. enroll()
        # writes the new paired URL/wave atomically and registers idempotently.
        self.auto_enroll()
        token = (self.secrets.load() or {}).get("worker_token")
        if not token:
            raise RuntimeError("worker token is unavailable after wave re-pairing")
        Redactor.secrets.add(token)
        new_client = BackendClient(
            connector_backend_urls(self.cfg), token,
            expected_wave=connector_wave_id(self.cfg),
        )
        new_config = new_client.call("GET", "/api/v1/engine/config", timeout=15)
        validate_backend_contract(new_config)
        self.client = new_client
        self.engine_cfg = new_config
        self._persist_engine_config()
        self.set_runtime(stage="engine_ready",
                         stage_detail="Re-paired with authoritative BOT%d; account workers will resume from fresh assignments" % active_wave,
                         worker_id=self.cfg.get("worker_id"), bot_url=self.cfg.get("url"),
                         last_error=None)
        log.info("shared wave transition completed safely: WEB authority selected BOT%d", active_wave)
        return True

    def run(self):
        setup_logging()
        self.runners = {}
        self.set_runtime(stage="checking_mt5", stage_detail="Searching for MetaTrader 5 terminal")
        found = provision_mt5()
        if found and not os.environ.get("MT5_PATH"):
            os.environ["MT5_PATH"] = found[0]
        if not os.environ.get("MT5_PATH") and find_terminals():
            os.environ["MT5_PATH"] = find_terminals()[0]
        _mt5_preflight = inspect_mt5_environment()
        _terminal_paths = _mt5_preflight.get("terminal_paths", [])
        if _terminal_paths and not os.environ.get("MT5_PATH"):
            os.environ["MT5_PATH"] = _terminal_paths[0]
        _mt5_api_ready = bool(_mt5_preflight.get("ready_for_account_initialization"))
        os.environ["GS_MT5_API_READY"] = "1" if _mt5_api_ready else "0"
        self.set_runtime(mt5_terminal_count=len(_terminal_paths), mt5_terminal_path=os.environ.get("MT5_PATH"),
                         mt5_api_ready=_mt5_api_ready, mt5_preflight=_mt5_preflight,
                         stage_detail=("MT5 prerequisites verified; account login is checked per assignment"
                                       if _mt5_api_ready else "MT5 prerequisites incomplete: " + ", ".join(_mt5_preflight.get("blockers", []))))
        if not _mt5_api_ready:
            log.warning("MT5 account workers remain disabled until local prerequisites are ready: %s",
                        ", ".join(_mt5_preflight.get("blockers", [])))
        try:
            ensure_package("psutil", "psutil")
        except Exception as e:
            log.warning("CPU load monitor unavailable; using conservative core-based estimate: %s", e)
        # One supervisor covers first enrollment, authentication, initial config
        # validation and heartbeat. Previously the first config request happened
        # outside the retry loop, so a boot without internet killed the core.
        backoff = 2
        while not self.stop_evt.is_set() and self.engine_cfg is None:
            try:
                self.set_runtime(stage="registering", stage_detail="Waiting for BOT/Render connection and worker registration")
                self.auto_enroll()
                tok = (self.secrets.load() or {}).get("worker_token")
                if not tok:
                    raise RuntimeError("worker token missing after enrollment")
                Redactor.secrets.add(tok)
                self.client = BackendClient(connector_backend_urls(self.cfg), tok, expected_wave=connector_wave_id(self.cfg))
                self.set_runtime(stage="connecting", stage_detail="Checking BOT API and engine compatibility",
                                 worker_id=self.cfg.get("worker_id"), bot_url=self.cfg.get("url"))
                cfg = self.client.call("GET", "/api/v1/engine/config", timeout=15)
                validate_backend_contract(cfg)
                self.engine_cfg = cfg
                self._persist_engine_config()
                self.set_runtime(stage="engine_ready", stage_detail="BOT API and engine compatibility verified", last_error=None)
                log.info("BOT API capability contract verified: server BOT %s / protocol %s / schema %s",
                         cfg.get("bot_version"), BOT_ENGINE_PROTOCOL_REQUIRED, BACKEND_CONFIG_SCHEMA_REQUIRED)
                break
            except ApiError as e:
                message = _safe_diagnostic("BOT/Render returned HTTP %s: %s" % (e.status, e))
                category = "backend_authentication" if e.status in (401, 403) else "backend_api"
                self.store.kv_set("connector_issue", {"status":"ACTIVE", "category":category,
                    "message":message, "occurred_at":time.time()})
                self.set_runtime(stage="waiting_for_authorization" if e.status in (401,403) else "reconnecting",
                                 stage_detail=message, last_error=message)
                if self.client is not None:
                    try: self._heartbeat(diagnostic_only=True)
                    except Exception as heartbeat_exc: log.debug("diagnostic heartbeat deferred: %s", _safe_diagnostic(heartbeat_exc))
                log.warning("initial BOT connection not ready; retrying: %s", message)
                self.stop_evt.wait(bounded_reconnect_delay(backoff, e.status))
                backoff = min(30, backoff * 2)
            except Exception as e:
                message = _safe_diagnostic("Initial BOT connection/configuration unavailable: %s" % e)
                self.store.kv_set("connector_issue", {"status":"ACTIVE", "category":"render_connection",
                    "message":message, "occurred_at":time.time()})
                self.set_runtime(stage="waiting_for_internet", stage_detail="Waiting for internet/Render; automatic retry is active",
                                 last_error=message)
                if self.client is not None:
                    try: self._heartbeat(diagnostic_only=True)
                    except Exception as heartbeat_exc: log.debug("diagnostic heartbeat deferred: %s", _safe_diagnostic(heartbeat_exc))
                log.warning("initial BOT connection unavailable; retrying automatically: %s", message)
                self.stop_evt.wait(bounded_reconnect_delay(backoff))
                backoff = min(30, backoff * 2)
        if self.stop_evt.is_set():
            self.set_runtime(stage="stopped", stage_detail="Connector stopped before backend connection")
            return
        log.info("central connector %s starting; resource-managed capacity; strategy checks=%s", VERSION,
                 strategy_gaps() or "none")
        # A separate watchdog keeps connection state honest even while the main
        # heartbeat request is waiting on a slow or unavailable network.
        self._heartbeat_watchdog_thread = threading.Thread(
            target=self._heartbeat_watchdog, name="GS-HeartbeatWatchdog", daemon=True)
        self._heartbeat_watchdog_thread.start()
        backoff = 2
        while not self.stop_evt.is_set():
            delay = HEARTBEAT_SECONDS
            try:
                self.set_runtime(stage="heartbeat_pending", stage_detail="Sending worker heartbeat")
                r = self._heartbeat()
                saved_issue = self.store.kv_get("connector_issue")
                if isinstance(saved_issue, dict) and saved_issue.get("status") == "ACTIVE":
                    saved_issue.update(status="RESOLVED", resolved_at=time.time())
                    self.store.kv_set("connector_issue", saved_issue)
                backoff = 5
                assigned = validate_account_assignment_batch(r.get("assignments") or [])
                self._reconcile_account_assignments(assigned)
                known = set(self.runners)
                try: known.update(os.listdir(self._account_dirs()))
                except Exception: pass
                self._stop_unassigned_accounts(known, assigned)
                for command in r.get("commands", []):
                    self._dispatch_command(command)
                self.store.prune()
            except ApiError as e:
                category = "backend_authentication" if e.status in (401, 403) else "backend_api"
                issue = {"status": "ACTIVE", "category": category,
                         "message": _safe_diagnostic("BOT API returned HTTP %s: %s" % (e.status, e)),
                         "occurred_at": time.time()}
                self.store.kv_set("connector_issue", issue)
                self.set_runtime(stage="backend_error", stage_detail=issue["message"], last_error=issue["message"])
                log.warning("backend rejected request: %s", _safe_diagnostic(e))
                delay = bounded_reconnect_delay(backoff, e.status)
                if e.status in (401, 403): log.error("worker credentials rejected; installation may need administrator recovery")
            except Exception as e:
                # A live wave change is different from an ordinary network
                # outage. Re-discover shared authority, stop account workers
                # safely, and re-enroll against the newly paired BOT before
                # allowing any further connector command traffic.
                try:
                    if self._recover_active_wave():
                        backoff = 2
                        delay = 1
                        continue
                except Exception as transition_exc:
                    log.warning("authoritative BOT wave transition is not yet safe: %s",
                                _safe_diagnostic(transition_exc))
                    e = transition_exc
                message = _safe_diagnostic("Cannot reach BOT/Render heartbeat: %s" % e)
                issue = {"status": "ACTIVE", "category": "render_connection", "message": message,
                         "occurred_at": time.time()}
                self.store.kv_set("connector_issue", issue)
                self.set_runtime(stage="reconnecting", stage_detail=message, last_error=message)
                log.warning("backend unreachable (%s); account workers continue locally under lease limits", _safe_diagnostic(e))
                backoff = min(30, backoff * 2); delay = bounded_reconnect_delay(backoff)
            self.stop_evt.wait(delay)
        self.set_runtime(stage="stopping", stage_detail="Stopping account workers safely")
        for aid in list(self.runners): self._stop_account(aid)
        self.set_runtime(stage="stopped", stage_detail="Connector stopped")


def _account_worker_main_impl(account_id, root_dir, account_dir, terminal=None):
    """Isolated OS process: one customer account, one MT5 terminal, one BOT engine."""
    validate_account_worker_directory(account_id, root_dir, account_dir)
    os.environ["GS_DATA_DIR"] = account_dir
    os.environ["GS_ROOT_DATA_DIR"] = root_dir
    if terminal:
        os.environ["MT5_PATH"] = terminal
        os.environ["GS_MT5_PORTABLE"] = "1"
    setup_logging()
    account_lock = SingleInstance(os.path.join(account_dir, "account-worker.lock"))
    root_cfg_path = os.path.join(root_dir, "config.json")
    root_cfg = json.load(open(root_cfg_path, encoding="utf-8"))
    root_secrets = SecretStore(os.path.join(root_dir, "secrets.bin")).load()
    token = root_secrets.get("worker_token")
    if not token: raise RuntimeError("central connector worker token is unavailable")
    Redactor.secrets.add(token)
    conn = Connector()
    try: conn.store.c.close()
    except Exception: pass
    conn.cfg = root_cfg
    conn.client = BackendClient(connector_backend_urls(root_cfg), token, expected_wave=connector_wave_id(root_cfg))
    engine_config_path = os.path.join(root_dir, "engine_config.json")
    if not os.path.isfile(engine_config_path):
        raise RuntimeError("validated BOT engine_config.json is missing; coordinator must finish backend handshake before assigning workers")
    with open(engine_config_path, "r", encoding="utf-8") as engine_file:
        conn.engine_cfg = strict_json_loads(engine_file.read())
    validate_backend_contract(conn.engine_cfg)
    conn.server_time = time.time()
    conn.store = StateStore(os.path.join(account_dir, "state.db"))
    conn.handled = set(conn.store.kv_get("handled_commands", []))
    assignment_path = os.path.join(account_dir, "assignment.json")
    command_path = os.path.join(account_dir, "commands.json")
    status_path = os.path.join(account_dir, "status.json")
    stop_path = os.path.join(account_dir, "stop")
    runner = None
    retry_stop = threading.Event()
    retry_thread = None
    try:
        assignment = json.load(open(assignment_path, encoding="utf-8"))
        validate_account_assignment_identity(assignment, expected_account_id=account_id)
        runner = AccountRunner(conn, assignment)
        runner.apply(assignment, assignment.get("_server_time", time.time()))
        runner.start()
        def retry_results_loop():
            while not retry_stop.is_set():
                try:
                    conn.retry_command_results()
                except Exception as retry_exc:
                    log.warning("command-result retry deferred: %s", _safe_diagnostic(retry_exc))
                retry_stop.wait(4.0)
        retry_thread = threading.Thread(target=retry_results_loop, name="GS-CommandResultRetry", daemon=False)
        retry_thread.start()
        while True:
            if os.path.exists(stop_path):
                try: os.remove(stop_path)
                except Exception: pass
                break
            if not runner.is_alive():
                log.error("account %s engine thread exited unexpectedly; terminating this account worker for coordinator recovery", account_id)
                break
            try:
                latest = json.load(open(assignment_path, encoding="utf-8"))
                validate_account_assignment_identity(latest, expected_account_id=account_id)
                conn.server_time = latest.get("_server_time", time.time())
                runner.apply(latest, conn.server_time)
            except Exception as assignment_exc:
                log.error("account %s rejected an invalid reassignment; retaining last validated assignment: %s",
                          account_id, _safe_diagnostic(assignment_exc))
            try:
                commands = json.load(open(command_path, encoding="utf-8")) if os.path.exists(command_path) else []
                remaining = []
                for c in commands:
                    try:
                        normalized_command = validate_account_control_command(
                            c, expected_account_id=account_id)
                    except (TypeError, ValueError) as command_exc:
                        # A foreign-account or malformed queue item is never passed
                        # to the engine. Preserve it for diagnosis/recovery rather
                        # than silently converting it into another account's action.
                        remaining.append(c)
                        log.error("account %s rejected an invalid/foreign local command: %s",
                                  account_id, _safe_diagnostic(command_exc))
                        continue
                    if normalized_command["expires_at"] <= float(conn.server_time or time.time()):
                        continue  # Expired commands are discarded without engine execution.
                    cid = normalized_command["command_id"]
                    if not conn.command_needs_dispatch(cid):
                        continue  # already handled or a durable result is waiting for delivery
                    if runner.engine:
                        runner.queue_command(cid, normalized_command["type"], normalized_command["expires_at"])
                    else:
                        remaining.append(normalized_command)
                tmp = command_path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f: json.dump(remaining, f)
                os.replace(tmp, command_path)
            except Exception as e:
                log.warning("account %s command queue error: %s", account_id, e)
            try:
                snap = (runner.engine.snapshot_fast() if runner.engine and hasattr(runner.engine, "snapshot_fast")
                        else runner.engine.snapshot() if runner.engine else {"account_id": account_id, "mt5_connected": False,
                        "entry_block": runner.state, "connector_version": VERSION})
                snap["account_id"] = account_id
                snap["lease_id"] = str((runner.a or {}).get("lease_id") or "")
                snap["connector_version"] = VERSION
                snap["connector_issue"] = runner.issue
                snap["broker_readiness"] = runner.broker_readiness
                snap["broker_identity"] = runner.broker_identity
                snap["broker_specification"] = runner.broker_specification
                snap["runner_state"] = runner.state
                snap["runner_progress_ts"] = runner.progress_ts
                snap["connector_status_ts"] = time.time()
                snap["worker_pid"] = os.getpid()
                tmp = status_path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f: json.dump(snap, f, default=str)
                os.replace(tmp, status_path)
            except Exception as e:
                log.warning("account %s status update failed: %s", account_id, e)
            time.sleep(1)
    finally:
        retry_stop.set()
        if runner is not None:
            runner.stop()
            if runner.is_alive():
                _join_thread_before_resource_close(
                    runner, 15, "account engine/MT5 runner")
        if retry_thread is not None:
            _join_thread_before_resource_close(
                retry_thread, 2, "command-result retry worker")
        # Both threads are now confirmed stopped; only now may their shared
        # account StateStore connection be closed.
        try: conn.store.c.close()
        except Exception: pass


def account_worker_main(account_id, root_dir, account_dir, terminal=None):
    """Log startup failures that occur before the child can publish status.json."""
    os.environ["GS_DATA_DIR"] = account_dir
    os.environ["GS_ROOT_DATA_DIR"] = root_dir
    setup_logging()
    try:
        return _account_worker_main_impl(account_id, root_dir, account_dir, terminal)
    except BaseException:
        log.exception("account worker %s terminated unexpectedly", account_id)
        raise


class SingleInstance:
    """Exclusive process lock; the owning desktop process also exposes local UI IPC."""
    def __init__(self, path):
        self.f = open(path, "a+")
        try:
            if platform.system() == "Windows":
                import msvcrt
                self.f.seek(0); msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.f.close()
            raise SystemExit("another connector instance is already running for this data directory")


def validate_desktop_control_request(raw, expected_token):
    """Accept only a small, exact SHOW request authenticated by the local token."""
    if not isinstance(raw, bytes) or not raw or len(raw) > 2048:
        return False
    try:
        request = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        return False
    if not isinstance(request, dict) or set(request) != {"command", "token"}:
        return False
    supplied = request.get("token")
    if request.get("command") != "SHOW" or not isinstance(supplied, str):
        return False
    if not isinstance(expected_token, str) or len(expected_token) < 32:
        return False
    return hmac.compare_digest(supplied, expected_token)


class DesktopControlServer:
    """Authenticated loopback-only control channel for reopening the existing dashboard.

    The endpoint file is stored in the ACL-protected connector data directory. The
    server accepts only a bounded SHOW command and never accepts trading commands.
    """
    def __init__(self, endpoint_path, on_show):
        self.endpoint_path = endpoint_path
        self.on_show = on_show
        self.token = secrets.token_urlsafe(32)
        self.stop_event = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.sock.settimeout(0.5)
        self.port = int(self.sock.getsockname()[1])
        raw = json.dumps({"host": "127.0.0.1", "port": self.port, "token": self.token},
                         separators=(",", ":"), sort_keys=True).encode("utf-8")
        atomic_write(self.endpoint_path, raw)
        secure_local_path(self.endpoint_path, is_dir=False)
        self.thread = threading.Thread(target=self._serve, name="GoldScalperAI-UI-Control", daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                raw = conn.recv(2049)
                if len(raw) > 2048 or not validate_desktop_control_request(raw, self.token):
                    conn.sendall(b"DENIED")
                else:
                    self.on_show()
                    conn.sendall(b"OK")
            except Exception:
                try: conn.sendall(b"ERROR")
                except OSError: pass
            finally:
                try: conn.close()
                except OSError: pass

    def close(self):
        self.stop_event.set()
        try: self.sock.close()
        except OSError: pass
        try:
            with open(self.endpoint_path, "r", encoding="utf-8") as f:
                current = json.load(f)
            if current.get("token") == self.token:
                os.remove(self.endpoint_path)
        except (OSError, ValueError, TypeError):
            pass
        if self.thread.is_alive():
            self.thread.join(timeout=1.5)


def request_existing_dashboard(endpoint_path, timeout=1.5):
    """Ask the already-running same-user desktop process to reveal its window."""
    try:
        with open(endpoint_path, "r", encoding="utf-8") as f:
            endpoint = json.load(f)
        host, port, token = endpoint.get("host"), endpoint.get("port"), endpoint.get("token")
        if host != "127.0.0.1" or isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            return False
        if not isinstance(token, str) or len(token) < 32:
            return False
        with socket.create_connection((host, port), timeout=timeout) as conn:
            conn.settimeout(timeout)
            conn.sendall(json.dumps({"command": "SHOW", "token": token},
                                    separators=(",", ":")).encode("utf-8"))
            return conn.recv(32) == b"OK"
    except (OSError, ValueError, TypeError, AttributeError):
        return False

def _available_memory_bytes():
    """Best-effort available RAM without requiring an extra dependency."""
    if platform.system() == "Windows":
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        try:
            m = MEMORYSTATUSEX(); m.dwLength = ctypes.sizeof(m)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
                return int(m.ullAvailPhys), int(m.ullTotalPhys)
        except Exception: pass
    try:
        pages = os.sysconf("SC_AVPHYS_PAGES"); page_size = os.sysconf("SC_PAGE_SIZE")
        total = os.sysconf("SC_PHYS_PAGES") * page_size
        return int(pages * page_size), int(total)
    except Exception:
        return None, None

def _directory_size(path):
    total = 0
    if not path or not os.path.isdir(path): return 0
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d.lower() not in ("logs", "bases", "tester", "profiles", "cache")]
        for name in files:
            try: total += os.path.getsize(os.path.join(root, name))
            except OSError: pass
    return total

def _system_resource_metrics(root):
    """Collect machine-level capacity metrics for Render placement and owner visibility."""
    metrics = {}
    try:
        du = shutil.disk_usage(root)
        metrics.update(free_disk_bytes=int(du.free), total_disk_bytes=int(du.total),
                       used_disk_bytes=int(du.total - du.free),
                       disk_free_percent=round((du.free / du.total) * 100.0, 2) if du.total else None)
    except Exception:
        metrics.update(free_disk_bytes=0, total_disk_bytes=0, used_disk_bytes=0, disk_free_percent=None)
    avail_ram, total_ram = _available_memory_bytes()
    metrics.update(available_ram_bytes=avail_ram, total_ram_bytes=total_ram,
                   used_ram_bytes=(max(0, total_ram - avail_ram) if avail_ram is not None and total_ram is not None else None),
                   ram_free_percent=(round(avail_ram / total_ram * 100.0, 2) if avail_ram is not None and total_ram else None))
    metrics.update(cpu_cores=max(1, os.cpu_count() or 1), cpu_percent=None, memory_percent=None)
    try:
        import psutil
        vm = psutil.virtual_memory()
        metrics["memory_percent"] = float(vm.percent)
        metrics["available_ram_bytes"] = int(vm.available)
        metrics["total_ram_bytes"] = int(vm.total)
        metrics["used_ram_bytes"] = int(vm.total - vm.available)
        metrics["ram_free_percent"] = round((vm.available / vm.total) * 100.0, 2) if vm.total else None
        metrics["cpu_percent"] = float(psutil.cpu_percent(interval=0.05))
    except Exception:
        pass
    try:
        metrics["system_drive"] = os.path.splitdrive(os.path.abspath(root))[0] or None
    except Exception:
        metrics["system_drive"] = None
    return metrics


def _lease_hold_eligible(process_alive, pid_matches, status_missing, startup_age_seconds):
    """Keep a live, PID-matched child leased while broker telemetry is temporarily stale."""
    if not process_alive:
        return False
    if pid_matches:
        return True
    return bool(status_missing and 0 <= float(startup_age_seconds) <= WORKER_STARTUP_GRACE_SECONDS)


def _capacity_allows_new_worker(active_workers, effective_capacity):
    """Apply measured admission capacity equally to first starts and restarts."""
    return max(0, int(active_workers)) < max(0, int(effective_capacity))

def _bounded_env_number(name, default, minimum, maximum, integer=False):
    """Read an operator resource setting without letting malformed values stop supervision."""
    raw = os.environ.get(name)
    try:
        value = default if raw is None or str(raw).strip() == "" else float(str(raw).strip())
        if not math.isfinite(float(value)):
            raise ValueError("non-finite setting")
        value = min(float(maximum), max(float(minimum), float(value)))
        return int(value) if integer else value
    except (TypeError, ValueError, OverflowError):
        log.warning("invalid %s setting; using safe default %s", name, default)
        value = min(float(maximum), max(float(minimum), float(default)))
        return int(value) if integer else value


def resource_report(root, active_accounts=0):
    """Calculate a conservative admission ceiling from live host headroom.

    Existing workers are never killed merely because conditions deteriorate:
    effective_capacity is floored at the current active count, while draining
    prevents any additional assignment until measured headroom recovers.
    """
    active_accounts = max(0, int(active_accounts or 0))
    system = _system_resource_metrics(root)
    free_disk = int(system.get("free_disk_bytes") or 0)
    total_disk = int(system.get("total_disk_bytes") or 0)
    avail_ram = system.get("available_ram_bytes")
    total_ram = system.get("total_ram_bytes")
    cores = max(1, int(system.get("cpu_cores") or max(1, os.cpu_count() or 1)))
    reserve_disk_gb = _bounded_env_number("GS_DISK_RESERVE_GB", 1.0, 0.5, 1024.0)
    reserve_disk = int(reserve_disk_gb * (1024 ** 3))
    reserve_ram_gb = _bounded_env_number("GS_RAM_RESERVE_GB", 1.0, 0.5, 1024.0)
    reserve_ram = int(reserve_ram_gb * (1024 ** 3))
    ram_per_account_gb = _bounded_env_number("GS_RAM_PER_ACCOUNT_GB", 0.75, 0.25, 64.0)
    ram_per_account = int(ram_per_account_gb * (1024 ** 3))
    terminal = (find_terminals() or [None])[0]
    terminal_bytes = _directory_size(os.path.dirname(terminal)) if terminal else 0
    disk_per_account_gb = _bounded_env_number("GS_DISK_PER_ACCOUNT_GB", 0.50, 0.10, 256.0)
    per_terminal_disk = max(terminal_bytes, int(disk_per_account_gb * (1024 ** 3)))
    disk_slots = max(0, (free_disk - reserve_disk) // max(per_terminal_disk, 1)) if free_disk > reserve_disk else 0
    ram_slots = max(0, (int(avail_ram) - reserve_ram) // max(ram_per_account, 1)) if avail_ram is not None and int(avail_ram) > reserve_ram else 0
    cpu_reserve_cores = _bounded_env_number("GS_CPU_RESERVE_CORES", 1.0, 0.25, 128.0)
    cpu_per_account_cores = _bounded_env_number("GS_CPU_PER_ACCOUNT_CORES", 0.50, 0.10, 16.0)
    cpu_slots = max(0, int(max(0.0, cores - cpu_reserve_cores) // cpu_per_account_cores))
    cpu_percent = system.get("cpu_percent")
    if cpu_percent is not None and float(cpu_percent) >= 85.0:
        cpu_slots = 0
    ceiling = _bounded_env_number("GS_MAX_ACCOUNTS", 32, 1, 32, integer=True)
    mt5_blocked = platform.system() == "Windows" and (terminal is None or os.environ.get("GS_MT5_API_READY") == "0")
    safe_slots = min(int(ram_slots), int(disk_slots), int(cpu_slots), int(ceiling))
    # Preserve already-running account processes; the scheduler receives zero
    # additional slots whenever the current active count consumes the safe budget.
    effective_capacity = max(active_accounts, safe_slots)
    draining = bool(mt5_blocked or safe_slots <= active_accounts or effective_capacity > ceiling)
    warnings = []
    if free_disk <= reserve_disk:
        warnings.append("LOW_DISK_SPACE")
    if avail_ram is None or int(avail_ram) <= (reserve_ram + ram_per_account):
        warnings.append("LOW_AVAILABLE_RAM")
    if cpu_percent is not None and float(cpu_percent) >= 85.0:
        warnings.append("HIGH_CPU_USAGE")
    if safe_slots <= active_accounts:
        warnings.append("NO_SAFE_ADMISSION_SLOTS")
    resource_gate = {
        "policy_version": 1,
        "admission_allowed": bool(not mt5_blocked and safe_slots > active_accounts),
        "safe_slots": int(safe_slots),
        "ram_slots": int(ram_slots),
        "disk_slots": int(disk_slots),
        "cpu_slots": int(cpu_slots),
        "administrative_ceiling": int(ceiling),
    }
    return {"free_disk_bytes": free_disk, "total_disk_bytes": total_disk,
            "used_disk_bytes": system.get("used_disk_bytes"), "disk_free_percent": system.get("disk_free_percent"),
            "available_ram_bytes": avail_ram, "total_ram_bytes": total_ram,
            "used_ram_bytes": system.get("used_ram_bytes"), "ram_free_percent": system.get("ram_free_percent"),
            "memory_percent": system.get("memory_percent"), "system_drive": system.get("system_drive"),
            "cpu_cores": cores, "cpu_percent": cpu_percent,
            "terminal_directory_bytes": terminal_bytes, "estimated_disk_slots": int(disk_slots),
            "estimated_ram_slots": int(ram_slots), "estimated_cpu_slots": int(cpu_slots),
            "active_account_workers": active_accounts, "effective_capacity": int(effective_capacity),
            "available_account_slots": max(0, int(safe_slots) - active_accounts),
            "draining": bool(draining), "resource_policy": "resource-aware-hard-admission-v5",
            "resource_gate": resource_gate, "resource_warnings": warnings,
            "ram_reserve_bytes": reserve_ram, "ram_per_account_estimate_bytes": ram_per_account,
            "disk_reserve_bytes": reserve_disk, "disk_per_account_estimate_bytes": per_terminal_disk,
            "cpu_reserve_cores": cpu_reserve_cores, "cpu_per_account_estimate_cores": cpu_per_account_cores}


def resource_capacity_blocker(report):
    """Return only genuine MT5 readiness blockers; resource pressure is advisory."""
    if platform.system() == "Windows" and not find_terminals():
        return "No MetaTrader 5 desktop terminal was found. Install a supported MT5 terminal; you do not need to log in manually."
    if platform.system() == "Windows" and os.environ.get("GS_MT5_API_READY") == "0":
        return "The MetaTrader5 Python API is not ready. Repair the connector installation before assigning accounts."
    return None


def _normalize_terminal_candidates(candidates, explicit=None):
    """Return unique, existing MT5 executables with an operator path first.

    Canonical paths prevent duplicate discovery through overlapping Windows roots.
    Remaining installations are sorted for stable selection across restarts.
    """
    preferred = os.path.normcase(os.path.realpath(os.path.abspath(
        os.path.expandvars(str(explicit))))) if explicit else None
    valid = {}
    for candidate in candidates:
        try:
            if not isinstance(candidate, (str, bytes, os.PathLike)):
                continue
            path = os.path.realpath(os.path.abspath(os.path.expandvars(os.fspath(candidate))))
            if os.path.basename(path).lower() not in ("terminal64.exe", "terminal.exe"):
                continue
            if not os.path.isfile(path) or os.path.getsize(path) <= 0:
                continue
            key = os.path.normcase(path)
            valid.setdefault(key, path)
        except (OSError, TypeError, ValueError):
            continue
    ordered = sorted(valid.values(), key=lambda value: (value.casefold(), value))
    if preferred:
        ordered.sort(key=lambda value: 0 if os.path.normcase(value) == preferred else 1)
    return ordered


def find_terminals():
    """Find supported MT5 installs, preferring an explicitly configured terminal."""
    import glob
    candidates = []
    explicit = os.environ.get("MT5_PATH")
    if explicit:
        candidates.append(explicit)
    roots = []
    for env in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA", "APPDATA"):
        value = os.environ.get(env)
        if value and os.path.isdir(value):
            roots.append(value)
    patterns = []
    for base in roots:
        patterns.extend([
            os.path.join(base, "*", "terminal64.exe"),
            os.path.join(base, "*", "*", "terminal64.exe"),
            os.path.join(base, "MetaQuotes", "Terminal", "*", "terminal64.exe"),
            os.path.join(base, "MetaQuotes", "Terminal", "terminal64.exe"),
        ])
    for pattern in patterns:
        try:
            candidates.extend(glob.glob(pattern))
        except OSError:
            continue
    return _normalize_terminal_candidates(candidates, explicit=explicit)

def inspect_mt5_environment(system=None, machine=None, python_bits=None, terminal_paths=None, package_loader=None):
    """Check local prerequisites without logging into an account or claiming broker readiness.

    A discovered terminal is only an installation check. Account authentication,
    broker connectivity, symbol availability and trade permissions are verified
    later by MT5Broker.connect/account/symbol_readiness for each assigned account.
    Parameters are injectable so the Windows checks can be tested on non-Windows CI.
    """
    system = str(system if system is not None else platform.system())
    machine = str(machine if machine is not None else platform.machine()).lower()
    python_bits = int(python_bits if python_bits is not None else (64 if sys.maxsize > 2**32 else 32))
    terminal_paths = list(find_terminals() if terminal_paths is None else terminal_paths)
    package_loader = package_loader or (lambda: ensure_package("MetaTrader5", "MetaTrader5"))
    blockers = []
    if system != "Windows":
        blockers.append("windows_required_for_mt5_python_api")
    if python_bits != 64 or machine not in ("amd64", "x86_64", "x64"):
        blockers.append("64_bit_windows_and_python_required")
    valid_terminals = [os.path.abspath(x) for x in terminal_paths
                       if isinstance(x, str) and os.path.isfile(x) and os.path.getsize(x) > 0
                       and os.path.basename(x).lower() in ("terminal64.exe", "terminal.exe")]
    if not valid_terminals:
        blockers.append("mt5_terminal_not_found")
    package_available = False
    package_error = None
    try:
        package_loader()
        package_available = True
    except Exception as exc:
        package_error = _safe_diagnostic(exc)
        blockers.append("metatrader5_python_package_unavailable")
    return {
        "platform_supported": system == "Windows",
        "architecture_supported": python_bits == 64 and machine in ("amd64", "x86_64", "x64"),
        "terminal_found": bool(valid_terminals),
        "terminal_paths": valid_terminals,
        "python_package_available": package_available,
        "python_package_error": package_error,
        "ready_for_account_initialization": not blockers,
        "blockers": blockers,
        "broker_login_verified": False,
        "broker_trade_ready": False,
    }


def provision_mt5():
    """Find MT5 or install the signed official MetaQuotes desktop terminal.

    The installer is downloaded only over HTTPS from the official MetaQuotes
    download host, Authenticode-verified, and launched hidden in the interactive
    user session. UAC or an installer consent prompt is never bypassed.
    """
    found = find_terminals()
    if found or platform.system() != "Windows" or not AUTO_INSTALL_MT5:
        return found
    part = None
    try:
        import urllib.request
        parsed = urlparse.urlsplit(MT5_SETUP_URL)
        if parsed.scheme != "https" or parsed.hostname not in ("download.mql5.com",):
            raise RuntimeError("MT5 installer URL must use the official MetaQuotes HTTPS download host")
        dest = os.path.join(data_dir(), "mt5setup.exe")
        part = dest + ".download"
        log.info("MetaTrader 5 not found - downloading the official signed installer")
        request = urllib.request.Request(MT5_SETUP_URL, headers={"User-Agent": "GoldScalperAI-Connector/" + VERSION})
        total = 0
        with urllib.request.urlopen(request, timeout=30) as response, open(part, "wb") as out:
            final_url = urlparse.urlsplit(response.geturl())
            if final_url.scheme != "https" or final_url.hostname not in ("download.mql5.com",):
                raise RuntimeError("MetaQuotes installer redirected outside its official HTTPS download host")
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > 150 * 1024 * 1024:
                    raise RuntimeError("MT5 installer download exceeded the 150 MB safety limit")
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        if total < 1024 * 1024:
            raise RuntimeError("MT5 installer download is unexpectedly small")
        os.replace(part, dest)
        part = None
        ps = "(Get-AuthenticodeSignature '%s') | ForEach-Object { $_.Status.ToString() + '|' + $_.SignerCertificate.Subject }" % dest.replace("'", "''")
        result = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60,
                                stdin=subprocess.DEVNULL, **_windows_hidden_subprocess_options())
        sig = (result.stdout or "").strip()
        if result.returncode != 0 or not sig.startswith("Valid") or "metaquotes" not in sig.lower():
            log.error("installer signature check FAILED (%s)", sig or result.stderr)
            return []
        options = _windows_hidden_subprocess_options()
        subprocess.Popen([dest, "/auto"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL, **options)
        for _ in range(120):
            time.sleep(5)
            found = find_terminals()
            if found:
                log.info("MetaTrader 5 installed and discovered: %s", found[0])
                break
    except Exception as e:
        log.error("MT5 auto-install failed: %s", _safe_diagnostic(e))
    finally:
        if part and os.path.exists(part):
            try:
                os.remove(part)
            except OSError:
                pass
    return found

def _startup_command():
    """Build the exact per-user logon command for source and frozen installs."""
    if getattr(sys, "frozen", False):
        argv = [sys.executable, "background"]
    else:
        py = sys.executable
        if py.lower().endswith("python.exe"):
            candidate = py[:-10] + "pythonw.exe"
            if os.path.isfile(candidate):
                py = candidate
        argv = [py, os.path.abspath(__file__), "background"]
    return subprocess.list2cmdline(argv)


def _startup_vbs_contents(command):
    """Return a UTF-16-friendly VBScript launcher for the user's Startup folder."""
    # VBScript doubles embedded quotes inside string literals. The Startup-folder
    # fallback is also per-user and does not require Task Scheduler/admin rights.
    escaped = str(command).replace('"', '""')
    return 'Set gsShell = CreateObject("WScript.Shell")\r\ngsShell.Run "' + escaped + '", 1, False\r\n'


def _startup_folder_script_path():
    appdata = os.environ.get("APPDATA")
    if not appdata:
        appdata = os.path.join(os.path.expanduser("~"), "AppData", "Roaming")
    return os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "GoldScalperAI.vbs")


def startup(install):
    """Register logon startup for the current Windows user without elevation.

    First use HKCU\\Run and read it back to verify the exact command. If registry
    policy/ACLs deny that write, fall back to a per-user Startup-folder VBScript.
    Neither route needs administrator privileges or a Windows service, which is
    important because MT5's Python API must run in the interactive user session.
    """
    if platform.system() != "Windows":
        raise RuntimeError("Windows user startup is available only on Windows")
    import winreg
    run_key = r"Software\Microsoft\Windows\CurrentVersion\Run"
    value_name = "GoldScalperAI"
    startup_script = _startup_folder_script_path()
    registry_error = None
    folder_error = None
    if install:
        command = _startup_command()
        try:
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as key:
                winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, command)
                stored, kind = winreg.QueryValueEx(key, value_name)
                if kind != winreg.REG_SZ or stored != command:
                    raise OSError("Windows did not preserve the startup command exactly")
            # Remove a previous fallback to avoid launching the connector twice.
            try:
                if os.path.exists(startup_script):
                    os.remove(startup_script)
            except OSError as cleanup_error:
                log.warning("could not remove obsolete Startup-folder fallback: %s", _safe_diagnostic(cleanup_error))
            log.info("Windows startup registration verified in the current-user Run key")
            return True
        except Exception as exc:
            registry_error = exc
            log.warning("current-user Run-key startup registration unavailable; trying Startup folder: %s", _safe_diagnostic(exc))
        try:
            os.makedirs(os.path.dirname(startup_script), exist_ok=True)
            payload = _startup_vbs_contents(command).encode("utf-16")
            atomic_write(startup_script, payload)
            with open(startup_script, "r", encoding="utf-16") as check_file:
                verified = check_file.read()
            if verified != _startup_vbs_contents(command):
                raise OSError("Startup-folder launcher verification failed")
            log.warning("Windows startup registered through the current-user Startup folder; Run-key access was unavailable")
            return True
        except Exception as exc:
            folder_error = exc
            raise RuntimeError(
                "Could not register Windows logon startup. Current-user Run key: %s. Startup folder: %s. "
                "No administrator access is required by this connector; check Windows account/profile permissions or security policy."
                % (_safe_diagnostic(registry_error), _safe_diagnostic(folder_error))
            )
    # Uninstall cleanup: attempt both mechanisms independently and report any
    # permission problem instead of silently claiming startup was removed.
    cleanup_errors = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_SET_VALUE) as key:
            try:
                winreg.DeleteValue(key, value_name)
            except FileNotFoundError:
                pass
    except FileNotFoundError:
        pass
    except Exception as exc:
        cleanup_errors.append("Run key: %s" % _safe_diagnostic(exc))
    try:
        if os.path.exists(startup_script):
            os.remove(startup_script)
    except Exception as exc:
        cleanup_errors.append("Startup folder: %s" % _safe_diagnostic(exc))
    # Remove an older scheduled-task registration if present; it is not used for
    # new installs and failure to remove it is diagnostic, not a startup blocker.
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        result = subprocess.run(["schtasks", "/Delete", "/TN", "GoldScalperAI", "/F"],
                                capture_output=True, text=True, timeout=10, creationflags=flags)
        if result.returncode not in (0, 1) and "cannot find" not in (result.stderr or "").lower():
            log.info("legacy scheduled-task cleanup returned: %s", _safe_diagnostic(result.stderr or result.stdout))
    except Exception as exc:
        log.info("legacy scheduled-task cleanup skipped: %s", _safe_diagnostic(exc))
    if cleanup_errors:
        raise RuntimeError("Could not fully remove Windows startup registration: " + "; ".join(cleanup_errors))
    log.info("Windows current-user startup registration removed")
    return True


# =============================================================================
# SECTION 8A - Windows desktop shell (notification-area app; no persistent window)
# =============================================================================
def _first_run_enrollment_dialog(connector):
    """Automatically enroll with Render using securely provisioned credentials.

    No customer-facing enrollment prompt is shown. First-time authorization is
    supplied by the owner through WORKER_ENROLL_KEY/GS_WORKER_ENROLL_KEY (or a
    previously protected local secret). The returned worker token authorizes
    subsequent requests and idempotent registration retries.
    """
    saved = connector.secrets.load() or {}
    env_key = str(os.environ.get("WORKER_ENROLL_KEY", "") or
                  os.environ.get("GS_WORKER_ENROLL_KEY", "")).strip()
    if env_key and not saved.get("enrollment_key"):
        if len(env_key) < 32:
            log.error("automatic Render enrollment is waiting: configured owner enrollment key is invalid")
        else:
            saved["enrollment_key"] = env_key
            connector.secrets.save(saved)

    if (connector.cfg.get("url") and saved.get("worker_token")
            and (saved.get("enrollment_key") or connector.cfg.get("worker_id"))):
        if platform.system() == "Windows":
            try: startup(True)
            except Exception as exc: log.warning("could not repair Windows startup registration: %s", _safe_diagnostic(exc))
        return True

    urls = connector_backend_urls(connector.cfg, allow_authority_change=True)
    try:
        if not saved.get("enrollment_key") and not (saved.get("worker_token") and connector.cfg.get("worker_id")):
            raise RuntimeError("owner enrollment credentials have not been provisioned; automatic registration is waiting for authorization")
        connector.enroll(urls)
        if platform.system() == "Windows":
            try: startup(True)
            except Exception as exc: log.error("registration succeeded but Windows startup registration failed: %s", _safe_diagnostic(exc))
        return True
    except Exception as exc:
        log.warning("automatic Render registration is pending: %s", _safe_diagnostic(exc))
        # Persist stable identity and let Connector.auto_enroll retry. No UI prompt
        # or customer action is needed when the owner-provisioned key is available.
        try:
            connector.cfg = dict(connector.cfg or {}, url=urls[0], urls=urls,
                                 installation_id=(connector.cfg or {}).get("installation_id") or uuid.uuid4().hex)
            atomic_write(connector.cfg_path, json.dumps(connector.cfg, separators=(",", ":")).encode())
            secure_local_path(connector.cfg_path, is_dir=False)
            if platform.system() == "Windows":
                try: startup(True)
                except Exception as startup_exc: log.warning("startup registration pending: %s", _safe_diagnostic(startup_exc))
            connector.set_runtime(stage="waiting_for_authorization",
                stage_detail="Waiting for owner-provisioned Render enrollment authorization; registration retries automatically")
            return True
        except Exception as persist_exc:
            log.exception("could not persist automatic registration state: %s", _safe_diagnostic(persist_exc))
            return False


def _make_brand_icon(pil_image, pil_draw):
    """Render the Gold Scalper AI chart mark used by the WEB PWA icon.

    This is embedded in the connector so the branded tray icon does not depend
    on a separate .ico file being copied beside the Python script.
    """
    image = pil_image.new("RGBA", (256, 256), (16, 17, 22, 255))
    draw = pil_draw.Draw(image)
    draw.rounded_rectangle((24, 24, 232, 232), radius=38,
                           outline=(220, 174, 63, 255), width=9)
    # Three rising gold bars.
    draw.rectangle((65, 135, 95, 175), fill=(234, 188, 77, 255))
    draw.rectangle((110, 105, 140, 175), fill=(234, 188, 77, 255))
    draw.rectangle((155, 75, 185, 175), fill=(234, 188, 77, 255))
    # Rising price trace and terminal dot, matching public/icons/icon.svg.
    draw.line(((60, 117), (107, 85), (142, 95), (195, 52)),
              fill=(255, 224, 154, 255), width=11, joint="curve")
    draw.ellipse((186, 43, 204, 61), fill=(255, 224, 154, 255))
    return image


def desktop_app(start_hidden=False):
    """Single-owner Windows control panel; optionally start hidden behind its tray icon."""
    os.environ["GS_BACKGROUND"] = "1"
    setup_logging()
    root_dir = data_dir()
    try:
        lock = SingleInstance(os.path.join(root_dir, "connector.lock"))
    except SystemExit:
        endpoint = os.path.join(root_dir, "desktop-control.json")
        if request_existing_dashboard(endpoint):
            log.info("requested the existing connector dashboard to open")
            return 0
        log.warning("another connector instance owns the lock but did not accept a dashboard-open request")
        try:
            import tkinter as tk
            from tkinter import messagebox
            _r = tk.Tk(); _r.withdraw()
            messagebox.showwarning("Gold Scalper AI",
                "A connector process is already running, but its dashboard control channel is unavailable. "
                "Do not start another connector or account-worker set. Close the older connector version "
                "once, then launch this updated version.", parent=_r)
            _r.destroy()
        except Exception:
            pass
        return 2

    try:
        import tkinter as tk
        from tkinter import ttk, messagebox
    except Exception as exc:
        log.exception("Windows dashboard requires Tkinter: %s", exc)
        return 2

    c = Connector()
    if not _first_run_enrollment_dialog(c):
        c.set_runtime(stage="waiting_for_internet", stage_detail="Registration pending; connector will retry automatically")

    def run_core():
        # The desktop shell must not remain visibly open while its actual connector
        # supervisor has died. Restart the core in-process with backoff; the Windows
        # scheduled task separately restarts the whole app if the process itself exits.
        restart_delay = 2
        while not c.stop_evt.is_set():
            try:
                c.run()
                if c.stop_evt.is_set():
                    break
                message = "Connector supervisor returned unexpectedly; automatic recovery is restarting it."
                c.set_runtime(stage="recovering", stage_detail=message, last_error=message)
                log.error(message)
            except BaseException as exc:
                message = _safe_diagnostic(exc)
                c.set_runtime(stage="recovering", stage_detail="Connector supervisor crashed; automatic recovery is restarting it.", last_error=message)
                log.exception("connector core terminated unexpectedly; restarting")
            c.stop_evt.wait(restart_delay)
            restart_delay = min(30, restart_delay * 2)

    runner = threading.Thread(target=run_core, name="GoldScalperAI-Core", daemon=False)
    runner.start()

    root = tk.Tk()
    root.title("Gold Scalper AI — Windows Connector")
    root.geometry("1040x760")
    root.minsize(900, 620)
    root.configure(bg="#101319")

    # A second launch sends a narrowly-scoped SHOW request to this process. It
    # never starts a second supervisor or account-worker set. If the local
    # control listener dies, the UI thread recreates it without restarting MT5
    # workers or the connector supervisor.
    ui_requests = queue.Queue()
    control_endpoint = os.path.join(root_dir, "desktop-control.json")
    control_server = None
    control_retry_after = 0.0

    def start_control_server():
        nonlocal control_server
        try:
            replacement = DesktopControlServer(control_endpoint,
                lambda: ui_requests.put("show"))
            control_server = replacement
            log.info("local dashboard control channel is ready")
            return True
        except Exception as exc:
            control_server = None
            log.exception("local dashboard control channel could not start: %s", _safe_diagnostic(exc, 180))
            return False

    start_control_server()

    def process_ui_requests():
        nonlocal control_retry_after
        try:
            if not root.winfo_exists():
                return
        except Exception:
            return
        try:
            while True:
                command = ui_requests.get_nowait()
                if command == "show":
                    try:
                        root.deiconify()
                        root.lift()
                        root.focus_force()
                    except Exception:
                        log.exception("could not restore the connector dashboard")
        except queue.Empty:
            pass
        if control_server is None or not control_server.thread.is_alive():
            now = time.monotonic()
            if now >= control_retry_after:
                if not start_control_server():
                    control_retry_after = now + 5.0
                else:
                    control_retry_after = 0.0
        try:
            root.after(500, process_ui_requests)
        except Exception:
            pass

    root.after(200, process_ui_requests)

    # The dashboard can be hidden without stopping the bridge. The tray icon
    # remains available to reopen the dashboard or exit the connector cleanly.
    # A lightweight UI-thread supervisor restarts a tray thread that exits, but
    # never starts a second tray instance while the previous thread is alive.
    tray = {"icon": None, "thread": None, "ready": False, "error": None,
            "ready_event": threading.Event(), "stopping": False,
            "restart_attempts": 0, "next_restart_at": 0.0,
            "ready_since": 0.0, "loss_notified": False}

    def show_dashboard():
        try:
            root.after(0, lambda: (root.deiconify(), root.lift(), root.focus_force()))
        except Exception:
            pass

    def request_exit_from_tray(icon=None, item=None):
        try:
            root.after(0, stop_app)
        except Exception:
            pass

    def start_tray():
        try:
            pystray = ensure_package("pystray", "pystray")
            pil_image = ensure_package("PIL.Image", "Pillow")
            pil_draw = ensure_package("PIL.ImageDraw", "Pillow")
            tray_image = _make_brand_icon(pil_image, pil_draw)
            menu = pystray.Menu(
                pystray.MenuItem("Open Gold Scalper AI", lambda icon, item: show_dashboard(), default=True),
                pystray.MenuItem("Exit connector", request_exit_from_tray),
            )
            icon = pystray.Icon("GoldScalperAIConnector", tray_image, "Gold Scalper AI Connector", menu)
            tray["icon"] = icon

            def tray_setup(ready_icon):
                tray["ready"] = True
                tray["error"] = None
                tray["ready_since"] = time.monotonic()
                tray["ready_event"].set()

            icon.run(setup=tray_setup)
            if not tray.get("stopping"):
                tray["ready"] = False
                tray["error"] = "The notification-area icon stopped unexpectedly."
                log.warning("Windows notification-area icon exited; recovery will be attempted")
            tray["ready_event"].set()
        except Exception as exc:
            tray["ready"] = False
            tray["error"] = _safe_diagnostic(exc, 180)
            tray["ready_event"].set()
            log.exception("Windows notification-area icon could not start")

    def launch_tray():
        if tray.get("stopping"):
            return False
        current = tray.get("thread")
        if current is not None and current.is_alive():
            return False
        tray["ready"] = False
        tray["error"] = None
        thread = threading.Thread(target=start_tray, name="GoldScalperAI-Tray", daemon=True)
        tray["thread"] = thread
        thread.start()
        return True

    def supervise_tray():
        if tray.get("stopping"):
            return
        try:
            if not root.winfo_exists():
                return
        except Exception:
            return

        thread = tray.get("thread")
        if thread is not None and not thread.is_alive():
            tray["ready"] = False
            tray["icon"] = None
            try:
                was_hidden = root.state() == "withdrawn"
                if was_hidden:
                    root.deiconify()
                if was_hidden and not tray.get("loss_notified"):
                    tray["loss_notified"] = True
                    messagebox.showwarning(
                        "Gold Scalper AI notification icon",
                        "The Windows notification-area icon stopped. The connector and account workers are still running. "
                        "The dashboard has been restored so you can monitor and safely stop the connector.",
                        parent=root)
            except Exception:
                log.warning("tray icon was lost; dashboard remains available for recovery")

        if tray.get("ready") and tray.get("ready_since"):
            if time.monotonic() - float(tray["ready_since"]) >= 300.0:
                tray["restart_attempts"] = 0
                tray["loss_notified"] = False

        if not tray.get("ready") and (thread is None or not thread.is_alive()):
            now = time.monotonic()
            if now >= float(tray.get("next_restart_at", 0.0)):
                if launch_tray():
                    attempts = int(tray.get("restart_attempts", 0)) + 1
                    tray["restart_attempts"] = attempts
                    delay = min(60.0, 2.0 ** min(attempts, 6))
                    tray["next_restart_at"] = now + delay
                    log.info("restarting Windows notification-area icon (attempt %d)", attempts)
        try:
            root.after(2500, supervise_tray)
        except Exception:
            pass

    launch_tray()
    root.after(2500, supervise_tray)

    def finish_initial_background_start():
        if not start_hidden or not root.winfo_exists():
            return
        if not tray["ready_event"].is_set():
            root.after(250, finish_initial_background_start)
            return
        if tray.get("ready"):
            root.withdraw()
            log.info("connector started in background; dashboard is available from the tray icon")
        else:
            log.error("background startup cancelled because the tray icon is unavailable: %s",
                      tray.get("error") or "tray component did not become ready")
            root.deiconify()
            tray["loss_notified"] = True
            messagebox.showwarning("Gold Scalper AI",
                "The connector is running, but Windows could not initialize its notification-area icon. "
                "The dashboard will remain visible so you can safely access and stop the connector.",
                parent=root)

    if start_hidden:
        root.after(2500, finish_initial_background_start)

    gold, panel, muted, white = "#e5b94f", "#191f29", "#aeb7c4", "#f3f5f7"
    try:
        icon_path = os.path.join(c.dir, "GoldScalperAI.ico")
        if os.path.isfile(icon_path): root.iconbitmap(icon_path)
    except Exception:
        pass

    style = ttk.Style(root)
    try: style.theme_use("clam")
    except Exception: pass
    style.configure("TFrame", background="#101319")
    style.configure("Panel.TFrame", background=panel)
    style.configure("TLabel", background="#101319", foreground=white, font=("Segoe UI", 10))
    style.configure("Muted.TLabel", background="#101319", foreground=muted, font=("Segoe UI", 9))
    style.configure("Panel.TLabel", background=panel, foreground=white, font=("Segoe UI", 10))
    style.configure("Title.TLabel", background="#101319", foreground=gold, font=("Segoe UI", 19, "bold"))
    style.configure("Status.TLabel", background=panel, foreground=gold, font=("Segoe UI", 12, "bold"))
    style.configure("Treeview", background="#171d26", fieldbackground="#171d26", foreground=white, rowheight=27)
    style.configure("Treeview.Heading", background="#242d3a", foreground=white, font=("Segoe UI", 9, "bold"))
    style.map("Treeview", background=[("selected", "#38485e")])

    outer = ttk.Frame(root, padding=18); outer.pack(fill="both", expand=True)
    header = ttk.Frame(outer); header.pack(fill="x", pady=(0, 12))
    ttk.Label(header, text="GOLD SCALPER AI", style="Title.TLabel").pack(anchor="w")
    ttk.Label(header, text="Windows Connector • MT5 bridge • Live diagnostics", style="Muted.TLabel").pack(anchor="w", pady=(3, 0))

    status_panel = ttk.Frame(outer, style="Panel.TFrame", padding=14); status_panel.pack(fill="x", pady=(0, 10))
    status_var = tk.StringVar(value="Starting connector…")
    detail_var = tk.StringVar(value="Preparing local services")
    ttk.Label(status_panel, textvariable=status_var, style="Status.TLabel").pack(anchor="w")
    ttk.Label(status_panel, textvariable=detail_var, style="Panel.TLabel").pack(anchor="w", pady=(5, 0))

    grid = ttk.Frame(outer); grid.pack(fill="x", pady=(0, 10))
    vars_ = {k: tk.StringVar(value="Checking…") for k in ("bot", "heartbeat", "mt5", "worker", "capacity", "version")}
    cards = [("BOT API / RENDER", "bot"), ("RENDER HEARTBEAT ACK", "heartbeat"), ("MT5 INSTALLATION", "mt5"),
             ("LOCAL WORKER ENGINE", "worker"), ("PC CAPACITY", "capacity"), ("CONNECTOR VERSION", "version")]
    for idx, (label, key) in enumerate(cards):
        card = ttk.Frame(grid, style="Panel.TFrame", padding=10)
        card.grid(row=idx//3, column=idx%3, sticky="nsew", padx=4, pady=4)
        ttk.Label(card, text=label, style="Muted.TLabel").pack(anchor="w")
        ttk.Label(card, textvariable=vars_[key], style="Panel.TLabel", wraplength=260).pack(anchor="w", pady=(5, 0))
        grid.columnconfigure(idx%3, weight=1)

    # Customer account identities, assignments, credentials and trading telemetry
    # are intentionally not rendered on a shared/anonymous Windows computer.

    issue_var = tk.StringVar(value="No connector issue reported.")
    issue_box = ttk.Frame(outer, style="Panel.TFrame", padding=10); issue_box.pack(fill="x", pady=(0, 10))
    ttk.Label(issue_box, text="DIAGNOSTICS", style="Status.TLabel").pack(anchor="w")
    ttk.Label(issue_box, textvariable=issue_var, style="Panel.TLabel", wraplength=970).pack(anchor="w", pady=(4, 0))

    buttons = ttk.Frame(outer); buttons.pack(fill="x", pady=(12, 0))
    def open_url(url):
        try:
            import webbrowser; webbrowser.open(url)
        except Exception as exc:
            messagebox.showerror("Gold Scalper AI", str(exc), parent=root)
    def copy_diagnostics():
        rt = c.runtime_snapshot()
        text = ["Gold Scalper AI Connector v%s" % VERSION,
                "Stage: %s — %s" % (rt.get("stage"), rt.get("stage_detail")),
                "Active wave: %s" % c.cfg.get("wave_id", "discovering"),
                "BOT endpoint host: %s" % (urlsplit(str(c.cfg.get("url") or "")).hostname or "not selected"),
                "Connector registration: %s" % ("registered" if c.cfg.get("worker_id") else "pending"),
                "MT5 installation: %s" % ("detected" if rt.get("mt5_terminal_count", 0) else "not detected"),
                "Runtime stage: %s" % rt.get("stage", "unknown")]
        root.clipboard_clear(); root.clipboard_append("\n".join(text)); root.update()
        messagebox.showinfo("Diagnostics copied", "Redacted connector diagnostics copied to clipboard.", parent=root)
    def stop_app():
        if tray.get("stopping"):
            return
        if messagebox.askyesno("Stop Gold Scalper AI", "Stop the connector and its local account workers safely?", parent=root):
            tray["stopping"] = True
            c.stop_evt.set()
            status_var.set("Stopping connector…")
            detail_var.set("Waiting for account workers to shut down")
            def finish():
                if runner.is_alive(): root.after(500, finish)
                else: root.destroy()
            root.after(250, finish)
    ttk.Button(buttons, text="Open WEB dashboard", command=lambda: open_url(os.environ.get("GS_WEB_URL", "https://gold-scalper.kassimismael95.workers.dev"))).pack(side="left", padx=(0, 6))
    ttk.Button(buttons, text="Copy diagnostics", command=copy_diagnostics).pack(side="left", padx=6)
    def run_in_background():
        if tray.get("stopping"):
            return
        if not tray.get("ready"):
            messagebox.showerror("Background mode unavailable",
                "Windows could not create the Gold Scalper AI notification-area icon. The connector will keep running if you minimize this window, but background mode cannot be enabled until the tray component is available.\n\n%s" % (tray.get("error") or "Tray is still starting."), parent=root)
            return
        root.withdraw()
        log.info("dashboard hidden; connector continues running in background")
    ttk.Button(buttons, text="Run in background", command=run_in_background).pack(side="right", padx=(0, 8))
    ttk.Button(buttons, text="Exit connector", command=stop_app).pack(side="right", padx=(0, 8))

    def refresh():
        if not root.winfo_exists(): return
        rt = c.runtime_snapshot()
        stage = rt.get("stage", "starting")
        status_var.set({"online":"CONNECTED TO BOT — HEARTBEAT ACCEPTED", "reconnecting":"RECONNECTING TO BOT",
                        "backend_error":"BOT API ERROR", "fatal_error":"CONNECTOR ERROR", "stopped":"STOPPED",
                        "stopping":"STOPPING"}.get(stage, stage.replace("_", " ").upper()))
        detail_var.set(rt.get("stage_detail") or "Waiting for connector status")
        try:
            selected_bot_host = urlparse.urlsplit(str(c.cfg.get("url") or "")).hostname or "awaiting authority"
        except Exception:
            selected_bot_host = "awaiting authority"
        vars_["bot"].set("BOT endpoint: " + selected_bot_host + "\nWave: " + str(c.cfg.get("wave_id") or "discovering"))
        hb = rt.get("last_heartbeat")
        freshness = classify_heartbeat_freshness(hb)
        if freshness["status"] in ("FRESH", "STALE"):
            age = int(freshness["age_seconds"])
            heartbeat_state = "FRESH — Render accepted" if freshness["status"] == "FRESH" else "STALE — awaiting confirmation"
            rtt = rt.get("last_heartbeat_latency_ms")
            latency_status = classify_heartbeat_latency(rtt).get("status", "UNKNOWN")
            rtt_text = ("\nAPI round trip: %s ms (%s)" % (rtt, latency_status)) if rtt is not None else ""
            failure_streak = max(0, int(rt.get("heartbeat_failure_streak", 0) or 0))
            failure_text = ("\nConsecutive failures: %d" % failure_streak) if failure_streak else ""
            vars_["heartbeat"].set("%s\n%s\n%d sec ago%s%s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(hb))), heartbeat_state, age, rtt_text, failure_text))
        elif freshness["reason"] == "no_successful_heartbeat":
            vars_["heartbeat"].set("NOT CONFIRMED\nNo accepted heartbeat yet")
        else:
            vars_["heartbeat"].set("UNKNOWN\nHeartbeat timestamp or clock is invalid")
        term_count = rt.get("mt5_terminal_count", 0)
        api = rt.get("mt5_api_ready")
        mt5_path = rt.get("mt5_terminal_path") or "terminal path not detected"
        vars_["mt5"].set(("%s terminal(s) found" % term_count) + (" • Python API ready" if api is True else " • Python API missing" if api is False else " • checking") + "\n" + str(mt5_path))
        try: active = c._active_account_count()
        except Exception: active = 0
        vars_["worker"].set("RUNNING" if runner.is_alive() and not c.stop_evt.is_set() else "STOPPED")
        capacity_report = None
        try:
            capacity_report = resource_report(c.dir, active)
            vars_["capacity"].set("LOCAL CAPACITY: %s available" % capacity_report.get("available_account_slots"))
        except Exception as exc: vars_["capacity"].set("Unavailable: " + _safe_diagnostic(exc, 120))
        vars_["version"].set(VERSION)
        central_issue = c.store.kv_get("connector_issue")
        messages = []
        if isinstance(central_issue, dict) and central_issue.get("status") == "ACTIVE":
            messages.append(str(central_issue.get("message", central_issue.get("category"))))
        if rt.get("last_error"): messages.append(str(rt["last_error"]))
        if not messages and capacity_report:
            capacity_issue = resource_capacity_blocker(capacity_report)
            if capacity_issue: messages.append(capacity_issue)
        issue_var.set("\n".join(messages) if messages else "No active connector errors reported. A successful BOT heartbeat confirms the computer is registered and communicating; each MT5 account must still show CONNECTED before it can trade.")
        root.after(1500, refresh)

    def on_close():
        if tray.get("stopping"):
            return
        if tray.get("ready"):
            root.withdraw()
            log.info("dashboard closed to notification area; connector remains running")
        else:
            if messagebox.askyesno("Background mode unavailable", "The tray icon is unavailable. Stop the connector instead?", parent=root):
                stop_app()
    root.protocol("WM_DELETE_WINDOW", on_close)
    refresh()
    log.info("visible Windows connector dashboard started")
    root.mainloop()
    try:
        if control_server is not None:
            control_server.close()
    except Exception:
        log.exception("could not close the local dashboard control channel cleanly")
    try:
        if tray.get("icon"):
            tray["icon"].stop()
    except Exception:
        log.exception("could not stop the notification-area icon cleanly")
    if tray_thread.is_alive():
        tray_thread.join(timeout=3.0)
        if tray_thread.is_alive():
            log.warning("notification-area thread did not exit within the shutdown timeout")
    if runner.is_alive():
        c.stop_evt.set(); runner.join(timeout=30)
    return 0

# =============================================================================
# SECTION 8 - self-test (simulated broker; the strategy slots are stubbed ONLY here)
# =============================================================================
def validate_broker_api_failure_context(context):
    """Validate broker/API health telemetry from BOT; no command retry or entry gate."""
    if not isinstance(context, dict):
        return {"valid":False,"status":"UNKNOWN","reason":"invalid_context"}
    status, reason = context.get("status"), context.get("reason")
    allowed_status = {"HEALTHY","DEGRADED","UNKNOWN","AWAITING_CONFIRMATION"}
    allowed_reasons = {"connection_state_missing","heartbeat_age_invalid","failure_counter_invalid",
        "ambiguous_action_count_invalid","ambiguous_broker_action_requires_reconciliation",
        "broker_or_api_unavailable","broker_api_telemetry_stale_or_repeated_failures","broker_api_heartbeat_fresh"}
    if status not in allowed_status or reason not in allowed_reasons:
        return {"valid":False,"status":"UNKNOWN","reason":"invalid_status_or_reason"}
    for key in ("mt5_connected","api_ok"):
        if context.get(key) is not None and not isinstance(context.get(key),bool):
            return {"valid":False,"status":"UNKNOWN","reason":"invalid_connection_flag"}
    age, failures, ambiguous = context.get("heartbeat_age_seconds"), context.get("consecutive_failures"), context.get("ambiguous_actions")
    if age is not None and (isinstance(age,bool) or not isinstance(age,(int,float)) or not math.isfinite(float(age)) or age < 0):
        return {"valid":False,"status":"UNKNOWN","reason":"invalid_heartbeat_age"}
    for value in (failures,ambiguous):
        if isinstance(value,bool) or not isinstance(value,int) or value < 0:
            return {"valid":False,"status":"UNKNOWN","reason":"invalid_counters"}
    if context.get("tick_momentum_remains_primary") is not True or context.get("descriptive_only") is not True or context.get("entry_authorization") is not False or context.get("execution_authorization") is not False:
        return {"valid":False,"status":"UNKNOWN","reason":"authority_contract_violation"}
    if ambiguous > 0 and status != "AWAITING_CONFIRMATION":
        return {"valid":False,"status":"UNKNOWN","reason":"ambiguous_action_must_await_confirmation"}
    return {"valid":True,"status":status,"reason":reason,"descriptive_only":True,
            "tick_momentum_remains_primary":True,"entry_authorization":False,"execution_authorization":False}



def validate_execution_quality_context(context):
    if not isinstance(context, dict):
        return {"valid":False,"reason":"context_not_object"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid":False,"reason":"tick_momentum_or_descriptive_contract_missing"}
    if any(context.get(k) is not False for k in ("entry_authorization","execution_authorization","position_action_authorization")):
        return {"valid":False,"reason":"telemetry_claims_action_authority"}
    state = context.get("state")
    if state not in ("UNKNOWN","WITHIN_SPREAD","ADVERSE_SLIPPAGE","PRICE_IMPROVEMENT"):
        return {"valid":False,"reason":"invalid_execution_quality_state"}
    if state != "UNKNOWN":
        try:
            slip=float(context.get("slippage_price")); norm=float(context.get("slippage_spreads"))
            latency=float(context.get("latency_ms")); ratio=float(context.get("fill_ratio"))
            requested=float(context.get("requested_volume")); filled=float(context.get("filled_volume"))
            if not all(math.isfinite(x) for x in (slip,norm,latency,ratio,requested,filled)) or latency < 0 or not 0 < ratio <= 1 or requested <= 0 or not 0 < filled <= requested + 1e-9:
                raise ValueError("range")
        except (TypeError,ValueError,OverflowError):
            return {"valid":False,"reason":"invalid_execution_quality_measurements"}
    return {"valid":True,"state":state,"descriptive_only":True,"execution_authorization":False}


def validate_order_execution_plan(symbol, side, volume, quote, spec, *, now_ts=None, max_quote_age=3.0):
    """Validate live broker execution inputs without changing the tick-momentum signal."""
    result = {"valid":False, "reason":"invalid_execution_plan", "tick_momentum_primary":True,
              "execution_authorization":False, "order_submission_attempted":False}
    try:
        if not isinstance(symbol, str) or not symbol.strip() or not isinstance(quote, dict) or not isinstance(spec, dict):
            return dict(result, reason="missing_symbol_quote_or_spec")
        side = str(side).upper()
        bid, ask, qts, vol = float(quote.get("bid")), float(quote.get("ask")), float(quote.get("ts")), float(volume)
        now_value = float(time.time() if now_ts is None else now_ts)
        age = now_value-qts
        vmin, vmax, step = float(spec.get("volume_min")), float(spec.get("volume_max")), float(spec.get("volume_step"))
        point = float(spec.get("point")); tick_size = float(spec.get("tick_size"))
        values = (bid, ask, qts, vol, now_value, age, vmin, vmax, step, point, tick_size)
        if side not in ("BUY", "SELL") or not all(math.isfinite(x) for x in values):
            return dict(result, reason="invalid_or_non_finite_execution_fields")
        if bid <= 0 or ask < bid or vol <= 0 or vmin <= 0 or vmax < vmin or step <= 0 or point <= 0 or tick_size <= 0:
            return dict(result, reason="invalid_quote_or_broker_symbol_spec")
        if age < -1.0 or age > float(max_quote_age):
            return dict(result, reason="quote_stale_or_from_future", quote_age_seconds=age)
        units = (vol-vmin)/step
        if vol < vmin-1e-9 or vol > vmax+1e-9 or abs(units-round(units)) > 1e-7:
            return dict(result, reason="requested_volume_violates_broker_volume_grid")
        return {"valid":True, "reason":"execution_plan_preflight_valid", "symbol":symbol,
                "side":side, "volume":vol, "bid":bid, "ask":ask, "spread":ask-bid,
                "quote_age_seconds":max(0.0, age), "tick_size":tick_size,
                "tick_momentum_primary":True, "execution_authorization":False,
                "order_submission_attempted":False}
    except (TypeError, ValueError, OverflowError, AttributeError):
        return dict(result, reason="malformed_execution_plan")


def validate_spread_cost_context(context):
    """Validate descriptive spread telemetry; it cannot gate or authorize orders."""
    if not isinstance(context, dict) or context.get("state") not in ("MEASURED", "UNKNOWN"):
        return {"valid":False,"reason":"invalid_spread_cost_state"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid":False,"reason":"spread_context_must_remain_descriptive"}
    if any(context.get(k) is not False for k in ("entry_authorization","execution_authorization","position_action_authorization")):
        return {"valid":False,"reason":"spread_context_claims_action_authority"}
    if context.get("state") == "MEASURED":
        try:
            vals=[float(context.get(k)) for k in ("spread_price","spread_points","spread_ticks","quote_age_seconds")]
            if not all(math.isfinite(x) and x >= 0 for x in vals):
                raise ValueError("range")
        except (TypeError,ValueError,OverflowError):
            return {"valid":False,"reason":"invalid_spread_measurements"}
        if context.get("spread_ceiling_applied") is not False or context.get("entry_blocked_by_spread") is not False:
            return {"valid":False,"reason":"spread_measurement_must_not_gate_entry"}
    return {"valid":True,"state":context["state"],"descriptive_only":True,"execution_authorization":False}




def validate_execution_position_manager_context(context):
    """Validate joined execution/manager telemetry; never grants action authority."""
    if not isinstance(context, dict):
        return {"valid":False,"reason":"context_not_object"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid":False,"reason":"tick_momentum_descriptive_contract_missing"}
    if any(context.get(k) is not False for k in ("entry_authorization", "execution_authorization", "position_action_authorization")):
        return {"valid":False,"reason":"execution_manager_context_claims_authority"}
    allowed = {
        "execution_quality_state":{"UNKNOWN","WITHIN_SPREAD","ADVERSE_SLIPPAGE","PRICE_IMPROVEMENT"},
        "spread_cost_state":{"UNKNOWN","MEASURED"},
        "fill_state":{"UNKNOWN","FULL","PARTIAL","UNFILLED"},
        "profit_capture_state":{"UNKNOWN","MOMENTUM_FADING","RUNNER_CONTINUATION","MOMENTUM_MIXED"},
    }
    for key, states in allowed.items():
        if context.get(key) not in states:
            return {"valid":False,"reason":"invalid_"+key}
    for key in ("requested_volume", "filled_volume", "remaining_volume", "fill_ratio", "execution_latency_ms"):
        if key in context:
            try:
                value=float(context[key])
                if not math.isfinite(value) or value < 0:
                    raise ValueError("range")
            except (TypeError, ValueError, OverflowError):
                return {"valid":False,"reason":"invalid_"+key}
    if "fill_ratio" in context and context["fill_ratio"] > 1.0 + 1e-8:
        return {"valid":False,"reason":"invalid_fill_ratio"}
    return {"valid":True,"descriptive_only":True,"tick_momentum_primary":True,"position_action_authorization":False}


def validate_tick_profit_capture_context(context):
    """Validate profit-capture telemetry; connector grants no management authority."""
    if not isinstance(context, dict):
        return {"valid":False,"reason":"context_not_object"}
    if context.get("tick_momentum_primary") is not True or context.get("descriptive_only") is not True:
        return {"valid":False,"reason":"tick_momentum_descriptive_contract_missing"}
    if any(context.get(k) is not False for k in ("entry_authorization","execution_authorization","position_action_authorization")):
        return {"valid":False,"reason":"profit_context_claims_action_authority"}
    if context.get("state") not in ("UNKNOWN","MOMENTUM_FADING","RUNNER_CONTINUATION","MOMENTUM_MIXED"):
        return {"valid":False,"reason":"invalid_profit_capture_state"}
    if context.get("state") != "UNKNOWN":
        try:
            pressure=float(context.get("pressure",0.0))
            trigger=float(context.get("harvest_trigger_r")); fraction=float(context.get("harvest_fraction"))
            samples=int(context.get("sample_count"))
            if not math.isfinite(pressure) or not -1 <= pressure <= 1 or not math.isfinite(trigger) or trigger <= 0 or not math.isfinite(fraction) or not 0 < fraction < 1 or samples < 3:
                raise ValueError("range")
        except (TypeError,ValueError,OverflowError):
            # pressure is optional in compact contexts; all other fields are required
            try:
                trigger=float(context.get("harvest_trigger_r")); fraction=float(context.get("harvest_fraction")); samples=int(context.get("sample_count"))
                if not math.isfinite(trigger) or trigger <= 0 or not math.isfinite(fraction) or not 0 < fraction < 1 or samples < 3:
                    raise ValueError("range")
            except (TypeError,ValueError,OverflowError):
                return {"valid":False,"reason":"invalid_profit_capture_measurements"}
    return {"valid":True,"state":context["state"],"descriptive_only":True,"position_action_authorization":False}

def classify_broker_fill_result(requested_volume, filled_volume, retcode, *, done_codes=(10008,10009,10010)):
    """Classify MT5 fill quantity from a returned broker result; never retries."""
    base={"state":"UNKNOWN", "requested_volume":None, "filled_volume":None,
          "remaining_volume":None, "fill_ratio":None, "partial_fill":False,
          "broker_confirmed":False, "retry_allowed":False, "tick_momentum_primary":True}
    try:
        requested, filled, code=float(requested_volume), float(filled_volume), int(retcode)
        if (not math.isfinite(requested) or not math.isfinite(filled) or requested <= 0
                or filled < 0 or filled > requested+max(1e-8,requested*1e-6)):
            return dict(base, reason="invalid_or_excess_fill_volume")
        if code not in tuple(int(x) for x in done_codes):
            return dict(base, reason="retcode_not_broker_fill_confirmation")
        filled=min(filled,requested); remaining=max(0.0,requested-filled)
        tol=max(1e-8,requested*1e-6)
        state="UNFILLED" if filled <= tol else "PARTIAL" if remaining > tol else "FULL"
        return dict(base, state=state, reason="broker_confirmed_fill_result",
                    requested_volume=requested, filled_volume=filled, remaining_volume=remaining,
                    fill_ratio=filled/requested, partial_fill=state=="PARTIAL", broker_confirmed=True)
    except (TypeError,ValueError,OverflowError):
        return dict(base, reason="malformed_broker_fill_result")

def validate_restart_recovery_report(report):
    """Validate BOT restart evidence; never grants trading authority."""
    if not isinstance(report, dict):
        return {"valid": False, "state": "QUARANTINED", "reason": "report_missing"}
    state = report.get("state")
    allowed = {"QUARANTINED", "READY_FOR_IDENTITY_RECONCILIATION"}
    flags = ("descriptive_only", "entry_authorization", "execution_authorization", "position_action_authorization")
    if state not in allowed or report.get("descriptive_only") is not True or any(report.get(k) is not False for k in flags[1:]):
        return {"valid": False, "state": "QUARANTINED", "reason": "authority_or_state_contract_invalid"}
    if report.get("historical_momentum_inferred") is not False or report.get("tick_history_available") is not False or report.get("fresh_ticks_required") is not True:
        return {"valid": False, "state": "QUARANTINED", "reason": "tick_history_contract_invalid"}
    try:
        saved, broker = report.get("saved_position_count"), report.get("broker_position_count")
        pending = report.get("pending_action_count")
        if any(isinstance(x, bool) or not isinstance(x, int) or x < 0 for x in (saved, pending)):
            raise ValueError
        if broker is not None and (isinstance(broker, bool) or not isinstance(broker, int) or broker < 0):
            raise ValueError
    except (TypeError, ValueError):
        return {"valid": False, "state": "QUARANTINED", "reason": "count_contract_invalid"}
    if state == "READY_FOR_IDENTITY_RECONCILIATION" and not (report.get("evidence_complete") is True and report.get("count_match") is True and broker == saved):
        return {"valid": False, "state": "QUARANTINED", "reason": "readiness_evidence_inconsistent"}
    if state == "QUARANTINED" and report.get("evidence_complete") is True and report.get("count_match") is True:
        return {"valid": False, "state": "QUARANTINED", "reason": "quarantine_reason_inconsistent"}
    return {"valid": True, "state": state, "descriptive_only": True,
            "entry_authorization": False, "execution_authorization": False,
            "position_action_authorization": False}




UPDATE_MANIFEST_REQUIRED_FIELDS = frozenset({
    "version", "package_sha256", "package_size", "signature"
})


def verify_update_package(manifest, package_path, pinned_public_key_b64):
    """Fail-closed Ed25519 verification of an update package against a pinned key.

    The signature covers canonical JSON containing only version, package_sha256,
    and package_size. The public key must come from trusted deployment config,
    never from the downloaded manifest.
    """
    if not isinstance(manifest, dict) or set(manifest) != UPDATE_MANIFEST_REQUIRED_FIELDS:
        raise ValueError("update manifest has an invalid schema")
    version = manifest.get("version")
    digest = manifest.get("package_sha256")
    size = manifest.get("package_size")
    signature_b64 = manifest.get("signature")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,63}", version):
        raise ValueError("invalid update version")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid update package digest")
    if isinstance(size, bool) or not isinstance(size, int) or size < 1 or size > 536870912:
        raise ValueError("invalid update package size")
    if not isinstance(signature_b64, str) or len(signature_b64) > 256:
        raise ValueError("invalid update signature encoding")
    if not isinstance(pinned_public_key_b64, str) or len(pinned_public_key_b64) > 128:
        raise ValueError("trusted update verification key is not configured")
    try:
        public_key = base64.b64decode(pinned_public_key_b64, validate=True)
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:
        raise ValueError("invalid update verification encoding") from exc
    if len(public_key) != 32 or len(signature) != 64:
        raise ValueError("invalid Ed25519 key or signature length")
    payload = {"version": version, "package_sha256": digest, "package_size": size}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, canonical)
    except ImportError as exc:
        raise RuntimeError("Ed25519 verification dependency is unavailable; update rejected") from exc
    except Exception as exc:
        raise ValueError("update manifest signature verification failed") from exc
    actual_size = os.path.getsize(package_path)
    if actual_size != size:
        raise ValueError("update package size does not match signed manifest")
    hasher = hashlib.sha256()
    with open(package_path, "rb") as package:
        for chunk in iter(lambda: package.read(1024 * 1024), b""):
            hasher.update(chunk)
    if not hmac.compare_digest(hasher.hexdigest(), digest):
        raise ValueError("update package digest does not match signed manifest")
    return {"verified": True, "version": version, "package_size": size,
            "package_sha256": digest, "signature_algorithm": "Ed25519"}


def stage_verified_update(manifest, package_path, pinned_public_key_b64, staging_root=None):
    """Copy a signed package into a private staging area and verify the staged copy.

    This function never installs, launches, or replaces the running connector.
    """
    # Verify source before allocating staging space.
    verified = verify_update_package(manifest, package_path, pinned_public_key_b64)
    root = os.path.abspath(staging_root or os.path.join(data_dir(), "updates", "staging"))
    os.makedirs(root, exist_ok=True)
    secure_local_path(root, is_dir=True)
    version = verified["version"]
    destination = os.path.abspath(os.path.join(root, "connector-" + version + ".package"))
    if os.path.commonpath([root, destination]) != root:
        raise ValueError("update staging destination escaped its private directory")
    temp_path = destination + ".tmp-" + uuid.uuid4().hex
    source_size = verified["package_size"]
    copied = 0
    digest = hashlib.sha256()
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(temp_path, flags, 0o600)
        with os.fdopen(fd, "wb") as target, open(package_path, "rb") as source:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > source_size:
                    raise ValueError("update package changed while being staged")
                digest.update(chunk)
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        if copied != source_size or not hmac.compare_digest(digest.hexdigest(), verified["package_sha256"]):
            raise ValueError("staged update copy failed integrity verification")
        # Re-verify the copied bytes against the same pinned publisher key.
        verify_update_package(manifest, temp_path, pinned_public_key_b64)
        os.replace(temp_path, destination)
        secure_local_path(destination, is_dir=False)
        return {"staged": True, "installed": False, "version": version,
                "package_path": destination, "package_size": source_size,
                "package_sha256": verified["package_sha256"]}
    finally:
        try:
            if os.path.exists(temp_path):
                os.remove(temp_path)
        except OSError:
            pass


def recover_interrupted_update(target_path=None, backup_root=None):
    """Recover an update interrupted by power loss before its health check committed.

    A durable journal is written before replacement. If it survives startup,
    the transaction is considered uncommitted and the verified previous file
    is restored. Recovery is idempotent and never launches the candidate.
    """
    target = os.path.abspath(target_path or __file__)
    root = os.path.abspath(backup_root or os.path.join(data_dir(), "updates", "backups"))
    journal = os.path.join(root, "connector-update-transaction.json")
    if not os.path.exists(journal):
        return {"recovered": False, "reason": "no_pending_transaction"}
    secure_local_path(root, is_dir=True)
    secure_local_path(journal, is_dir=False)
    with open(journal, "r", encoding="utf-8") as stream:
        record = json.load(stream)
    if not isinstance(record, dict) or os.path.abspath(str(record.get("target", ""))) != target:
        raise RuntimeError("pending update journal target mismatch; refusing automatic modification")
    backup = os.path.abspath(str(record.get("backup", "")))
    if os.path.dirname(backup) != root or not os.path.isfile(backup) or os.path.islink(backup):
        raise RuntimeError("pending update backup is missing or unsafe; manual recovery required")
    expected = str(record.get("backup_sha256", ""))
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise RuntimeError("pending update backup digest is invalid")
    digest = hashlib.sha256()
    with open(backup, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if not hmac.compare_digest(digest.hexdigest(), expected):
        raise RuntimeError("pending update backup integrity check failed; manual recovery required")
    restore_tmp = os.path.join(os.path.dirname(target), ".connector-recovery-" + uuid.uuid4().hex + ".tmp")
    try:
        shutil.copy2(backup, restore_tmp)
        with open(restore_tmp, "rb") as stream:
            os.fsync(stream.fileno())
        os.replace(restore_tmp, target)
        secure_local_path(target, is_dir=False)
        os.remove(journal)
        return {"recovered": True, "rolled_back": True, "target_path": target}
    finally:
        try:
            if os.path.exists(restore_tmp):
                os.remove(restore_tmp)
        except OSError:
            pass


def install_update_transactionally(candidate_path, target_path, expected_sha256,
                                    health_check, backup_root=None):
    """Atomically replace one connector file and restore its backup on failure.

    The caller must supply an already authenticated, extracted candidate file.
    This primitive does not unpack archives or execute downloaded code. The
    health_check callback must perform a bounded, local post-replacement check.
    """
    if not callable(health_check):
        raise ValueError("a post-update health check is required")
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("invalid expected update digest")
    candidate = os.path.abspath(candidate_path)
    target = os.path.abspath(target_path)
    if candidate == target or not os.path.isfile(candidate) or os.path.islink(candidate):
        raise ValueError("update candidate must be a separate regular file")
    if not os.path.isfile(target) or os.path.islink(target):
        raise ValueError("existing installation must be a regular file")
    secure_local_path(candidate, is_dir=False)
    secure_local_path(target, is_dir=False)
    digest = hashlib.sha256()
    with open(candidate, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if not hmac.compare_digest(digest.hexdigest(), expected_sha256):
        raise ValueError("update candidate digest mismatch")

    root = os.path.abspath(backup_root or os.path.join(data_dir(), "updates", "backups"))
    os.makedirs(root, exist_ok=True)
    secure_local_path(root, is_dir=True)
    backup = os.path.join(root, "connector-backup-" + uuid.uuid4().hex + ".bak")
    backup_tmp = backup + ".tmp"
    target_dir = os.path.dirname(target)
    rollback_tmp = os.path.join(target_dir, ".connector-rollback-" + uuid.uuid4().hex + ".tmp")
    replaced = False
    try:
        shutil.copy2(target, backup_tmp)
        with open(backup_tmp, "rb") as stream:
            os.fsync(stream.fileno())
        os.replace(backup_tmp, backup)
        secure_local_path(backup, is_dir=False)
        backup_digest = hashlib.sha256()
        with open(backup, "rb") as backup_stream:
            for chunk in iter(lambda: backup_stream.read(1024 * 1024), b""):
                backup_digest.update(chunk)
        journal_path = os.path.join(root, "connector-update-transaction.json")
        journal_record = {"target": target, "backup": backup,
                          "backup_sha256": backup_digest.hexdigest(),
                          "candidate_sha256": expected_sha256, "created_at": time.time()}
        atomic_write(journal_path, json.dumps(journal_record, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        secure_local_path(journal_path, is_dir=False)
        # Candidate and target must share a volume for atomic replacement.
        os.replace(candidate, target)
        replaced = True
        secure_local_path(target, is_dir=False)
        if health_check() is not True:
            raise RuntimeError("post-update health check failed")
        # Removing the durable journal commits the update. If power is lost
        # before this unlink, startup conservatively restores the previous file.
        os.remove(journal_path)
        return {"installed": True, "rolled_back": False, "backup_path": backup,
                "target_path": target, "sha256": expected_sha256}
    except Exception as install_error:
        if replaced:
            try:
                shutil.copy2(backup, rollback_tmp)
                with open(rollback_tmp, "rb") as stream:
                    os.fsync(stream.fileno())
                os.replace(rollback_tmp, target)
                secure_local_path(target, is_dir=False)
                if os.path.exists(journal_path):
                    os.remove(journal_path)
            except Exception as rollback_error:
                raise RuntimeError("update failed and automatic rollback also failed; backup retained at " + backup) from rollback_error
        raise RuntimeError("update installation failed; previous connector restored") from install_error
    finally:
        for temporary in (backup_tmp, rollback_tmp):
            try:
                if os.path.exists(temporary):
                    os.remove(temporary)
            except OSError:
                pass

def security_configuration_audit(bot_url=None):
    """Read-only connector endpoint audit; never returns URL credentials or tokens."""
    raw = str(bot_url if bot_url is not None else BOT_URL).strip()
    checks = []
    try:
        parsed = urlparse.urlsplit(raw)
        https = parsed.scheme.lower() == "https" and bool(parsed.hostname)
        no_userinfo = parsed.username is None and parsed.password is None
        no_query_fragment = not parsed.query and not parsed.fragment
        host_ok = bool(parsed.hostname) and not any(ch.isspace() for ch in parsed.hostname)
    except Exception:
        https = no_userinfo = no_query_fragment = host_ok = False
    for name, ok in (("bot_endpoint_uses_https", https), ("bot_endpoint_has_no_embedded_credentials", no_userinfo),
                     ("bot_endpoint_has_no_query_or_fragment_secrets", no_query_fragment), ("bot_endpoint_hostname_valid", host_ok)):
        checks.append({"check": name, "status": "PASS" if ok else "ERROR"})
    errors = sum(x["status"] == "ERROR" for x in checks)
    return {"status": "PASS" if not errors else "FAIL", "checks": checks,
            "error_count": errors, "endpoint_value_disclosed": False,
            "descriptive_only": True, "trading_authorization": False}


def deployment_readiness_report(bot_url=None, directory=None, terminal_paths=None, engine=None, system=None):
    """Read-only local deployment checklist; terminal discovery is not login readiness."""
    endpoint = security_configuration_audit(bot_url)
    root = os.path.abspath(directory or data_dir())
    writable = False
    try:
        os.makedirs(root, exist_ok=True)
        probe = os.path.join(root, ".deployment_probe_" + uuid.uuid4().hex)
        with open(probe, "xb") as stream:
            stream.write(b"ok")
            stream.flush()
            os.fsync(stream.fileno())
        os.remove(probe)
        writable = True
    except Exception:
        writable = False
    eng = _bot_engine if engine is None else engine
    try:
        contract = eng.build_step15_release_contract()
        engine_ok = (contract.get("release_candidate_ready") is True and
                     getattr(eng, "CONNECTOR_ENGINE_PROTOCOL", None) == BOT_ENGINE_PROTOCOL_REQUIRED and
                     callable(getattr(eng, "momentum_signal", None)) and
                     contract.get("tick_momentum_entry_primary") is True and
                     contract.get("tick_momentum_position_manager_primary") is True)
    except Exception:
        contract, engine_ok = {}, False
    terminals = find_terminals() if terminal_paths is None else list(terminal_paths)
    checks = [
        {"check":"secure_bot_endpoint", "status":"PASS" if endpoint.get("status")=="PASS" else "ERROR"},
        {"check":"paired_bot_engine_and_protocol", "status":"PASS" if engine_ok else "ERROR"},
        {"check":"local_data_directory_writable", "status":"PASS" if writable else "ERROR"},
    ]
    if system is not None:
        is_windows = str(system).lower().startswith("win")
    else:
        is_windows = platform.system().lower() == "windows"
    errors = sum(x["status"] == "ERROR" for x in checks)
    return {"status":"READY_FOR_LOCAL_INSTALL_REVIEW" if errors == 0 else "NOT_READY",
        "checks":checks, "error_count":errors, "connector_version":VERSION,
        "bot_engine_version":getattr(eng,"VERSION","unknown"),
        "bot_engine_protocol":getattr(eng,"CONNECTOR_ENGINE_PROTOCOL",None),
        "windows_environment":is_windows, "platform_note":"Windows is required for live MT5 connector operation" if not is_windows else "Windows environment detected",
        "terminal_detected":bool(terminals), "terminal_count":len(terminals),
        "terminal_paths_disclosed":False, "mt5_terminal_is_installed_check_only":True,
        "account_login_verified":False, "local_data_path_disclosed":False,
        "tick_momentum_entry_primary":True, "tick_momentum_position_manager_primary":True,
        "descriptive_only":True, "trading_authorization":False,
        "entry_authorization":False, "execution_authorization":False,
        "position_action_authorization":False}


def final_release_validation(engine=None):
    """Read-only final paired-release validation; does not authorize execution."""
    eng = _bot_engine if engine is None else engine
    checks = []
    def add(name, ok):
        checks.append({"check":name, "status":"PASS" if ok else "ERROR"})
    protocol = getattr(eng, "CONNECTOR_ENGINE_PROTOCOL", None)
    schema = getattr(eng, "ENGINE_CONFIG_SCHEMA", None)
    add("connector_engine_protocol_matches", protocol == BOT_ENGINE_PROTOCOL_REQUIRED)
    add("engine_config_schema_supported", schema == BACKEND_CONFIG_SCHEMA_REQUIRED)
    try:
        contract = eng.build_step15_release_contract()
        validation = validate_step15_release_contract(contract)
        add("bot_release_contract_valid", validation.get("valid") is True)
        add("tick_momentum_is_primary_for_entries", contract.get("tick_momentum_entry_primary") is True)
        add("tick_momentum_is_primary_for_position_manager", contract.get("tick_momentum_position_manager_primary") is True)
        add("broker_side_protection_preserved", contract.get("broker_side_protection_preserved") is True)
        add("unknown_outcomes_require_reconciliation", contract.get("unknown_outcomes_require_reconciliation") is True)
    except Exception:
        contract, validation = {}, {"valid":False}
        add("bot_release_contract_valid", False)
    add("no_entry_execution_or_position_action_authority",
        contract.get("entry_authorization") is False and
        contract.get("execution_authorization") is False and
        contract.get("position_action_authorization") is False)
    errors = sum(item["status"] == "ERROR" for item in checks)
    return {"status":"FINAL_VALIDATION_PASS" if errors == 0 else "FINAL_VALIDATION_FAIL",
        "connector_version":VERSION, "bot_engine_version":getattr(eng,"VERSION","unknown"),
        "engine_protocol":protocol, "engine_config_schema":schema,
        "checks":checks, "error_count":errors,
        "tick_momentum_entry_primary":True, "tick_momentum_position_manager_primary":True,
        "descriptive_only":True, "trading_authorization":False,
        "entry_authorization":False, "execution_authorization":False,
        "position_action_authorization":False, "secrets_disclosed":False}

def release_validation_exit_code(report):
    """Return 0 only for a complete, internally consistent, non-authorizing report.

    Exit 1 means the report is structurally sound but a release check failed.
    Exit 2 means the report is incomplete, malformed, contradictory, or unsafe.
    """
    if not isinstance(report, dict):
        return 2
    status = report.get("status")
    if status not in ("FINAL_VALIDATION_PASS", "FINAL_VALIDATION_FAIL"):
        return 2
    # All authority/disclosure flags must be present and explicitly disabled.
    for key in ("trading_authorization", "entry_authorization",
                "execution_authorization", "position_action_authorization",
                "secrets_disclosed"):
        if report.get(key) is not False:
            return 2
    checks = report.get("checks")
    if not isinstance(checks, list) or not checks:
        return 2
    names = set()
    failures = 0
    for item in checks:
        if not isinstance(item, dict):
            return 2
        name = item.get("check")
        result = item.get("status")
        if not isinstance(name, str) or not name.strip() or name in names:
            return 2
        names.add(name)
        if result not in ("PASS", "ERROR"):
            return 2
        failures += result == "ERROR"
    declared_errors = report.get("error_count")
    if isinstance(declared_errors, bool) or not isinstance(declared_errors, int) or declared_errors < 0:
        return 2
    if declared_errors != failures:
        return 2
    if status == "FINAL_VALIDATION_PASS":
        return 0 if failures == 0 else 2
    return 1 if failures > 0 else 2


def _selftest_mt5_adapter(check):
    """Exercise the production MT5Broker adapter against a deterministic MT5 API double.

    These are adapter-boundary tests, not a claim that a real broker or Windows
    terminal was contacted. They ensure the exact production methods construct,
    preflight and classify broker requests conservatively.
    """
    from types import SimpleNamespace as NS

    class FakeMT5:
        TRADE_ACTION_DEAL, TRADE_ACTION_SLTP = 1, 6
        ORDER_TYPE_BUY, ORDER_TYPE_SELL = 0, 1
        ORDER_TIME_GTC = 0
        ORDER_FILLING_FOK, ORDER_FILLING_IOC, ORDER_FILLING_RETURN = 0, 1, 2
        TIMEFRAME_M1, TIMEFRAME_M5, TIMEFRAME_M15 = 1, 5, 15
        def __init__(self):
            self.sent = []
            self.check_retcode = 0
            self.send_result = NS(retcode=10009, comment="done", order=10,
                                  deal=11, price=2000.2, volume=0.01)
            self.position_rows = []
            self.position_result_none = False
            self.login, self.server, self.allowed = 123456, "Broker-Demo", True
            self.initialize_calls = 0
            self.switch_login_on_check = None
        def initialize(self, *args, **kwargs):
            self.initialize_calls += 1
            return True
        def shutdown(self): return None
        def last_error(self): return (0, "ok")
        def account_info(self):
            return NS(login=self.login, server=self.server, trade_mode=0,
                      trade_allowed=self.allowed, trade_expert=self.allowed,
                      company="Test Broker", name="Test Account", leverage=100,
                      balance=100.0, equity=100.0, margin_free=90.0,
                      margin_level=0.0, profit=0.0, currency="USD")
        def terminal_info(self):
            return NS(connected=True, trade_allowed=self.allowed, tradeapi_disabled=False)
        def symbols_get(self, group=None): return ()
        def symbol_select(self, symbol, selected): return True
        def symbol_info(self, symbol):
            return NS(digits=2, point=0.01, trade_tick_size=0.01,
                      trade_tick_value=1.0, trade_tick_value_profit=1.0,
                      trade_tick_value_loss=1.0, trade_contract_size=100.0,
                      volume_min=0.01, volume_max=100.0, volume_step=0.01,
                      trade_stops_level=0, trade_freeze_level=0, filling_mode=2,
                      trade_mode=4, order_mode=0, trade_calc_mode=0,
                      trade_exemode=0, expiration_mode=0, spread=20,
                      spread_float=True, currency_base="XAU",
                      currency_profit="USD", currency_margin="USD")
        def symbol_info_tick(self, symbol):
            return NS(time_msc=int(time.time() * 1000), bid=2000.0, ask=2000.2)
        def order_check(self, request):
            if self.switch_login_on_check is not None:
                self.login = self.switch_login_on_check
                self.switch_login_on_check = None
            return NS(retcode=self.check_retcode, comment="fake check")
        def order_send(self, request):
            self.sent.append(dict(request))
            return self.send_result
        def positions_get(self, symbol=None):
            return None if self.position_result_none else tuple(self.position_rows)
        def order_calc_margin(self, *args): return 1.0
        def copy_rates_from_pos(self, *args): return ()
        def history_deals_get(self, *args, **kwargs): return ()

    fake = FakeMT5()
    api_report = inspect_mt5_api_surface(fake)
    incomplete_api = NS(initialize=lambda: True, shutdown=lambda: None)
    incomplete_report = inspect_mt5_api_surface(incomplete_api)
    check("MT5 API compatibility check accepts the complete required API surface",
          api_report["compatible"] is True and api_report["checked_methods"] == len(MT5_REQUIRED_API_METHODS))
    check("MT5 API compatibility check rejects incomplete installations with explicit missing members",
          incomplete_report["compatible"] is False and bool(incomplete_report["missing_methods"]) and
          bool(incomplete_report["missing_constants"]))
    original_ensure_package = ensure_package
    try:
        globals()["ensure_package"] = lambda *args, **kwargs: fake
        broker = MT5Broker()
        broker.connect("123456", "test-password", "Broker-Demo", "demo")
        symbol_spec = broker.spec("XAUUSD")
        check("MT5 adapter authenticates and binds exact DEMO identity",
              fake.initialize_calls == 1 and broker.assert_assigned_identity() is True)

        opened = broker.open("XAUUSD", "BUY", 0.01, 1998.0, 2004.0, "adapter-test", symbol_spec)
        check("MT5 adapter submits valid BUY with broker IOC fill policy and protective prices",
              opened.get("ok") is True and len(fake.sent) == 1 and
              fake.sent[-1].get("type") == fake.ORDER_TYPE_BUY and
              fake.sent[-1].get("type_filling") == fake.ORDER_FILLING_IOC and
              fake.sent[-1].get("sl") == 1998.0 and fake.sent[-1].get("tp") == 2004.0)

        fake.check_retcode = 10006
        before = len(fake.sent)
        rejected = broker.open("XAUUSD", "BUY", 0.01, 1998.0, 2004.0, "adapter-test", symbol_spec)
        check("MT5 order_check rejection prevents order_send completely",
              rejected.get("ok") is False and len(fake.sent) == before)

        fake.check_retcode = 0
        fake.send_result = None
        ambiguous = False
        try:
            broker.open("XAUUSD", "BUY", 0.01, 1998.0, 2004.0, "adapter-test", symbol_spec)
        except UnknownOutcome:
            ambiguous = True
        check("MT5 ambiguous None order_send becomes UNKNOWN and is not retried",
              ambiguous and len(fake.sent) == before + 1)

        fake.send_result = NS(retcode=10009, comment="done", order=12,
                              deal=13, price=2000.2, volume=0.01)
        fake.position_rows = [NS(ticket=9, identifier=90, type=0, volume=0.02,
            price_open=1999.0, sl=1998.0, tp=2004.0, profit=1.0, swap=0.0,
            time=100, price_current=2000.0, comment="managed", symbol="XAUUSD", magic=MAGIC)]
        current = broker.positions("XAUUSD")[0]
        modified = broker.modify("XAUUSD", current, 1998.5, 2004.5)
        check("MT5 adapter modifies only exact broker position identity and tightens protection",
              modified.get("ok") is True and fake.sent[-1].get("action") == fake.TRADE_ACTION_SLTP and
              fake.sent[-1].get("position") == 9)

        stale_identity = dict(current, ticket=999)
        before = len(fake.sent)
        mismatch = broker.modify("XAUUSD", stale_identity, 1998.6, 2004.6)
        check("MT5 recycled or mismatched position ticket is rejected without sending",
              mismatch.get("ok") is False and len(fake.sent) == before)

        closed = broker.close("XAUUSD", current, 0.01, "adapter-test", symbol_spec)
        check("MT5 partial close sends opposite-side DEAL with exact partial volume",
              closed.get("ok") is True and fake.sent[-1].get("type") == fake.ORDER_TYPE_SELL and
              fake.sent[-1].get("volume") == 0.01 and fake.sent[-1].get("position") == 9)

        fake.allowed = False
        before = len(fake.sent)
        permission_block = broker.open("XAUUSD", "BUY", 0.01, 1998.0, 2004.0, "adapter-test", symbol_spec)
        check("MT5 terminal/account permission loss blocks new entry before order_send",
              permission_block.get("ok") is False and len(fake.sent) == before)

        fake.position_result_none = True
        unknown_positions = False
        try:
            broker.positions_all()
        except ConnectionError:
            unknown_positions = True
        check("MT5 positions_get None is UNKNOWN and never treated as flat",
              unknown_positions)

        fake.allowed = True
        fake.login = 654321
        mismatch_rejected = False
        try:
            broker.assert_assigned_identity()
        except FatalMismatch:
            mismatch_rejected = True
        check("MT5 changed account login is rejected against assigned identity",
              mismatch_rejected)

        # Restore the assigned identity and simulate a terminal switch during
        # order_check. The final execution-boundary guard must stop the send.
        fake.login = 123456
        fake.switch_login_on_check = 654321
        before = len(fake.sent)
        boundary_mismatch = False
        try:
            broker._send({"action": fake.TRADE_ACTION_DEAL, "symbol": "XAUUSD"})
        except FatalMismatch:
            boundary_mismatch = True
        check("MT5 account switch during order_check is blocked before order_send",
              boundary_mismatch and len(fake.sent) == before)
    finally:
        globals()["ensure_package"] = original_ensure_package


def selftest():
    global _system_resource_metrics, find_terminals, ensure_package, _hide_terminal_windows_for_path, data_dir
    # Deterministic test mode: production uses the asynchronous manager by default.
    _bot_engine.SUP_DEFAULTS["async_management"] = False
    global original_raw_score, original_confidence, original_dynamic_sl_tp, original_lot_for_entry, original_add_position_ok, _TIERS
    import tempfile
    os.environ["GS_ALLOW_INSECURE_STORE"] = "1"
    fails = []
    def check(name, cond):
        print(("PASS " if cond else "FAIL ") + name)
        if not cond: fails.append(name)
    _selftest_mt5_adapter(check)
    # STAGE 8: latency classification is diagnostic-only and rejects invalid samples.
    check("STAGE 8 heartbeat latency classification handles normal/elevated/slow/invalid values",
          classify_heartbeat_latency(120.0).get("status") == "NORMAL" and
          classify_heartbeat_latency(900.0).get("status") == "ELEVATED" and
          classify_heartbeat_latency(1800.0).get("status") == "SLOW" and
          classify_heartbeat_latency(None).get("status") == "UNKNOWN" and
          classify_heartbeat_latency(float("nan")).get("status") == "UNKNOWN" and
          classify_heartbeat_latency(True).get("status") == "UNKNOWN")
    # TASK 56: heartbeat freshness must remain independent of connection stage.
    _hb_fresh = classify_heartbeat_freshness(100.0, now=115.0, heartbeat_interval=5.0)
    _hb_stale = classify_heartbeat_freshness(100.0, now=121.0, heartbeat_interval=5.0)
    _hb_unknown = classify_heartbeat_freshness(None, now=121.0, heartbeat_interval=5.0)
    _hb_invalid = classify_heartbeat_freshness(True, now=121.0, heartbeat_interval=5.0)
    check("TASK 56 heartbeat classifier distinguishes fresh, stale, absent and invalid acknowledgements",
          _hb_fresh["status"] == "FRESH" and _hb_stale["status"] == "STALE" and
          _hb_unknown["status"] == "UNKNOWN" and _hb_invalid["status"] == "UNKNOWN")
    _task56_tel_valid, _task56_tel_health = _bot_engine.normalize_customer_telemetry(
        json.dumps({"mt5_connected": True, "engine_state": "RUNNING", "open_positions_count": 2,
                    "worker_token": "must-not-leak"}), 100.0, 110.0)
    _task56_tel_missing, _task56_tel_missing_health = _bot_engine.normalize_customer_telemetry(None, None, 110.0)
    _task56_tel_bad, _task56_tel_bad_health = _bot_engine.normalize_customer_telemetry("{broken", 100.0, 110.0)
    _task56_tel_partial, _task56_tel_partial_health = _bot_engine.normalize_customer_telemetry(
        {"mt5_connected": True}, 100.0, 110.0)
    _task56_tel_stale, _task56_tel_stale_health = _bot_engine.normalize_customer_telemetry(
        {"mt5_connected": True, "engine_state": "RUNNING", "open_positions_count": 0}, 50.0, 110.0)
    check("TASK 56.6.7 complete customer telemetry is classified fresh and secrets are filtered",
          _task56_tel_health.get("status") == "FRESH" and
          _task56_tel_valid.get("open_positions_count") == 2 and
          "worker_token" not in _task56_tel_valid)
    check("TASK 56.6.7 missing telemetry is reported explicitly without crashing",
          _task56_tel_missing is None and _task56_tel_missing_health.get("status") == "MISSING")
    check("TASK 56.6.7 malformed telemetry JSON is reported explicitly without exposing raw content",
          _task56_tel_bad is None and _task56_tel_bad_health.get("status") == "MALFORMED")
    check("TASK 56.6.7 incomplete telemetry remains unknown rather than healthy",
          _task56_tel_partial is not None and _task56_tel_partial_health.get("status") == "INCOMPLETE")
    check("TASK 56.6.7 stale telemetry is never classified as connected",
          _task56_tel_stale is not None and _task56_tel_stale_health.get("status") == "STALE")
    check("TASK 56.6.7 malformed owner worker metadata safely degrades",
          _bot_engine.parse_dashboard_object("not-json") == ({}, "MALFORMED") and
          _bot_engine.parse_dashboard_object(None) == ({}, "MISSING"))
    _task56_data_dir = data_dir
    _task56_conn = None
    with tempfile.TemporaryDirectory() as _task56_tmp:
        try:
            data_dir = lambda: _task56_tmp
            _task56_conn = Connector()
            _task56_conn.set_runtime(stage="reconnecting", stage_detail="network unavailable",
                                     last_heartbeat=100.0, last_heartbeat_latency_ms=25.0)
            _task56_stale = _task56_conn.refresh_heartbeat_runtime_state(now=121.0)
            _task56_snapshot = _task56_conn.runtime_snapshot()
            _task56_saved = _task56_conn.store.kv_get("connection_diagnostics", {})
            check("TASK 56 stale heartbeat remains explicitly STALE during reconnecting and persists last success",
                  _task56_stale["status"] == "STALE" and
                  _task56_snapshot.get("heartbeat_freshness") == "STALE" and
                  _task56_saved.get("last_heartbeat") == 100.0 and
                  _task56_saved.get("last_heartbeat_latency_ms") == 25.0)
            _task56_conn.set_runtime(stage="backend_error", stage_detail="server rejected request")
            _task56_backend_stale = _task56_conn.refresh_heartbeat_runtime_state(now=122.0)
            check("TASK 56 backend-error stage does not hide an expired heartbeat as UNKNOWN",
                  _task56_backend_stale["status"] == "STALE" and
                  _task56_conn.runtime_snapshot().get("heartbeat_freshness") == "STALE")
            _task56_conn.store.c.close()
        finally:
            if _task56_conn is not None:
                _task56_store = getattr(_task56_conn, "store", None)
                if _task56_store is not None:
                    try: _task56_store.close()
                    except Exception: pass
            data_dir = _task56_data_dir
    # STEP 15 PART 7 2B8H: independent broker deal evidence is conservative.
    _recon_action={"id":"recon-test","payload":{"symbol":"XAUUSDm","volume":0.10}}
    _recon_result={"status":"submitted","broker_result":{"order":401,"deal":501}}
    _recon_snapshot={"scope":"account_trade_deals","complete":True,"window_start":1699999900.0,
        "window_end":1700000100.0,"observed_at":1700000100.0,"count":1,
        "deals":[{"deal_ticket":"501","order_ticket":"401","position_id":"101","symbol":"XAUUSDm",
        "magic":MAGIC,"type":0,"entry":0,"reason":0,"volume":0.10,"price":2000.0,
        "profit":0.0,"commission":0.0,"swap":0.0,"time":1700000000.0}]}
    _recon_full=reconcile_central_action_against_deals(_recon_action,_recon_result,_recon_snapshot)
    check("STEP 15 PART 7 2B8H exact broker order/deal evidence confirms full fill",
          _recon_full["state"] == "CONFIRMED_FULL" and _recon_full["filled_volume"] == 0.10)
    _recon_partial_snapshot=dict(_recon_snapshot, count=1, deals=[dict(_recon_snapshot["deals"][0], volume=0.04)])
    _recon_partial=reconcile_central_action_against_deals(_recon_action,_recon_result,_recon_partial_snapshot)
    check("STEP 15 PART 7 2B8H exact broker evidence classifies partial fill",
          _recon_partial["state"] == "CONFIRMED_PARTIAL" and _recon_partial["filled_volume"] == 0.04)
    _recon_no_match_snapshot=dict(_recon_snapshot, deals=[dict(_recon_snapshot["deals"][0], order_ticket="999", deal_ticket="998")])
    _recon_no_match=reconcile_central_action_against_deals(_recon_action,_recon_result,_recon_no_match_snapshot)
    check("STEP 15 PART 7 2B8H absent broker match remains UNKNOWN and never authorizes retry",
          _recon_no_match["state"] == "NO_MATCH_UNKNOWN" and "no retry" in _recon_no_match["reason"])
    _recon_tmp=os.path.join(tempfile.gettempdir(), "gsai-2b8h-recon-"+uuid.uuid4().hex+".db")
    _recon_store=StateStore(_recon_tmp)
    _recon_fp="a"*64
    _recon_now=time.time()
    _recon_store.c.execute(
        "INSERT INTO central_action_journal(action_id,idempotency_key,fingerprint,account_id,lease_id,state,result_json,created_at,updated_at,execution_result_json) VALUES(?,?,?,?,?,'recovery_required',?,?,?,?)",
        ("recon-test","idem-recon",_recon_fp,"acct-recon","lease-recon", "{}",_recon_now,_recon_now,json.dumps(_recon_result,separators=(",",":"),sort_keys=True)))
    _recon_store.c.commit()
    check("STEP 15 PART 7 2B8H durable reconciliation evidence saves against exact journal identity",
          _recon_store.record_central_action_reconciliation("recon-test",_recon_fp,"acct-recon","lease-recon",_recon_full) is True and
          _recon_store.get_central_action_reconciliation("recon-test")["state"] == "CONFIRMED_FULL")
    check("STEP 15 PART 7 2B8H identical reconciliation evidence is idempotent",
          _recon_store.record_central_action_reconciliation("recon-test",_recon_fp,"acct-recon","lease-recon",_recon_full) is False)
    _recon_pending=_recon_store.get_pending_central_reconciliation_reports()
    check("STEP 15 PART 7 2B8J-A evidence and report intent are durably queued together",
          len(_recon_pending)==1 and _recon_pending[0]["payload"]["evidence_hash"]==_recon_store.get_central_action_reconciliation("recon-test")["evidence_hash"])
    check("STEP 15 PART 7 2B8J-A report attempt counter is durable and does not acknowledge",
          _recon_store.mark_central_reconciliation_report_attempt("recon-test",_recon_pending[0]["evidence_hash"]) is True and
          _recon_store.get_pending_central_reconciliation_reports()[0]["attempts"]==1)
    _recon_delivery=_recon_store.get_or_create_central_reconciliation_delivery_identity(
        "recon-test",_recon_pending[0]["evidence_hash"],"acct-recon")
    _recon_ack={"action_id":"recon-test","evidence_hash":_recon_pending[0]["evidence_hash"],
                "accepted":True,"idempotent":False,"message_id":_recon_delivery["message_id"],
                "sequence":_recon_delivery["sequence"],"server_verified":False,"trade_confirmation":False}
    check("STEP 15 PART 7 2B8J-A exact acknowledgement is persisted idempotently",
          _recon_store.acknowledge_central_reconciliation_report("recon-test",_recon_pending[0]["evidence_hash"],_recon_ack) is True and
          _recon_store.acknowledge_central_reconciliation_report("recon-test",_recon_pending[0]["evidence_hash"],_recon_ack) is False and
          len(_recon_store.get_pending_central_reconciliation_reports())==0)
    try:
        _recon_store.acknowledge_central_reconciliation_report("recon-test",_recon_pending[0]["evidence_hash"],
            {"action_id":"recon-test","evidence_hash":"0"*64,"accepted":True})
        _recon_bad_ack_rejected=False
    except ValueError:
        _recon_bad_ack_rejected=True
    check("STEP 15 PART 7 2B8J-A mismatched acknowledgement hash is rejected",_recon_bad_ack_rejected)
    _recon_store.c.close()
    try: os.remove(_recon_tmp)
    except OSError: pass

    # STAGE 9: local dashboard IPC accepts only the exact authenticated SHOW schema.
    _desktop_token = "a" * 43
    _desktop_valid = json.dumps({"command": "SHOW", "token": _desktop_token}).encode("utf-8")
    check("STAGE 9 desktop control accepts exact authenticated SHOW request",
          validate_desktop_control_request(_desktop_valid, _desktop_token))
    check("STAGE 9 desktop control rejects wrong token, extra fields and malformed payloads",
          not validate_desktop_control_request(json.dumps({"command":"SHOW","token":"b"*43}).encode(), _desktop_token)
          and not validate_desktop_control_request(json.dumps({"command":"SHOW","token":_desktop_token,"action":"trade"}).encode(), _desktop_token)
          and not validate_desktop_control_request(b"not-json", _desktop_token)
          and not validate_desktop_control_request(b"x"*2049, _desktop_token))

    # STEP 15 PART 7 / PROPORTION 1: strict signed-claim schema.
    _auth_secret = "step15-part7-proportion1-test-secret-0123456789"
    _auth_action = {"id":"auth-test-1", "account_id":"acct-1", "worker_id":"worker-1",
                    "lease_id":"lease-1", "action_type":"CLOSE",
                    "idempotency_key":"idem-1", "expires_at":time.time()+120,
                    "payload":{"ticket":12345}}
    _auth_payload_wire = json.dumps(_auth_action["payload"], separators=(",", ":"),
                                    sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")
    _auth_claims = {"schema":1, "action_id":"auth-test-1", "account_id":"acct-1",
                    "worker_id":"worker-1", "lease_id":"lease-1", "action_type":"CLOSE",
                    "idempotency_key":"idem-1",
                    "payload_sha256":hashlib.sha256(_auth_payload_wire).hexdigest(),
                    "expires_at":float(_auth_action["expires_at"]), "issued_at":time.time(),
                    "approved":True}
    _auth_wire = json.dumps(_auth_claims, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    _auth_signed = dict(_auth_claims, signature=hmac.new(_auth_secret.encode("utf-8"), _auth_wire, hashlib.sha256).hexdigest())
    check("STEP 15 PART 7 proportion 1 accepts the exact BOT-signed management claim schema",
          verify_central_bridge_authorization(_auth_action, _auth_signed, secret=_auth_secret) is True)
    _auth_extra_claims = dict(_auth_claims, unexpected_authority=True)
    _auth_extra_wire = json.dumps(_auth_extra_claims, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    _auth_extra_signed = dict(_auth_extra_claims, signature=hmac.new(_auth_secret.encode("utf-8"), _auth_extra_wire, hashlib.sha256).hexdigest())
    check("STEP 15 PART 7 proportion 1 rejects a correctly signed but unknown authority claim",
          verify_central_bridge_authorization(_auth_action, _auth_extra_signed, secret=_auth_secret) is False)
    _auth_missing_claims = dict(_auth_claims)
    _auth_missing_claims.pop("approved")
    _auth_missing_wire = json.dumps(_auth_missing_claims, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    _auth_missing_signed = dict(_auth_missing_claims, signature=hmac.new(_auth_secret.encode("utf-8"), _auth_missing_wire, hashlib.sha256).hexdigest())
    check("STEP 15 PART 7 proportion 1 rejects a signed authorization missing explicit approval",
          verify_central_bridge_authorization(_auth_action, _auth_missing_signed, secret=_auth_secret) is False)
    _open_auth_action = {"id":"auth-open-test", "account_id":"acct-open", "worker_id":"worker-open",
        "lease_id":"lease-open", "action_type":"OPEN", "idempotency_key":"idem-open",
        "expires_at":time.time()+120,
        "payload":{"symbol":"XAUUSDm", "side":"BUY", "volume":0.01, "sl":2298.0,
                   "tp":2302.0, "strategy":"tick_momentum", "momentum_signal_id":"b"*64}}
    _open_auth_payload = json.dumps(_open_auth_action["payload"], separators=(",", ":"),
        sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")
    _open_auth_claims = {"schema":1, "action_id":"auth-open-test", "account_id":"acct-open",
        "worker_id":"worker-open", "lease_id":"lease-open", "action_type":"OPEN",
        "idempotency_key":"idem-open", "payload_sha256":hashlib.sha256(_open_auth_payload).hexdigest(),
        "expires_at":float(_open_auth_action["expires_at"]), "issued_at":time.time(),
        "approved":True, "strategy":"tick_momentum", "momentum_signal_id":"b"*64}
    _open_auth_wire = json.dumps(_open_auth_claims, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    _open_auth_signed = dict(_open_auth_claims, signature=hmac.new(_auth_secret.encode("utf-8"), _open_auth_wire, hashlib.sha256).hexdigest())
    check("central tick-momentum OPEN authorization verifies exact signed payload identity",
          verify_central_bridge_authorization(_open_auth_action, _open_auth_signed, secret=_auth_secret) is True)
    _open_auth_tampered = dict(_open_auth_action, payload=dict(_open_auth_action["payload"], momentum_signal_id="c"*64))
    check("central OPEN authorization rejects a payload signal ID changed after signing",
          verify_central_bridge_authorization(_open_auth_tampered, _open_auth_signed, secret=_auth_secret) is False)

    _security_good = security_configuration_audit("https://example.invalid")
    check("STEP 15 PART 4 HTTPS BOT endpoint passes connector security audit", _security_good["status"] == "PASS")
    _security_bad = security_configuration_audit("http://user:password@example.invalid/path?token=secret")
    check("STEP 15 PART 4 insecure URL and embedded secrets are rejected", _security_bad["status"] == "FAIL" and _security_bad["error_count"] >= 3)
    check("STEP 15 PART 4 connector audit discloses no endpoint secrets or trading authority", _security_good["endpoint_value_disclosed"] is False and _security_good["trading_authorization"] is False and "example.invalid" not in json.dumps(_security_good))
    with tempfile.TemporaryDirectory() as _deploy_dir:
        _deploy_local = deployment_readiness_report("https://example.invalid", _deploy_dir, terminal_paths=[], system="Windows")
        check("STEP 15 PART 5 paired engine and writable local directory pass deployment review", _deploy_local["status"] == "READY_FOR_LOCAL_INSTALL_REVIEW")
        check("STEP 15 PART 5 absent terminal is reported without falsely failing static installation review", _deploy_local["terminal_detected"] is False and _deploy_local["account_login_verified"] is False)
        _deploy_bad = deployment_readiness_report("http://unsafe.invalid", _deploy_dir, terminal_paths=[], system="Linux")
        check("STEP 15 PART 5 insecure endpoint fails local deployment review", _deploy_bad["status"] == "NOT_READY")
        check("STEP 15 PART 5 report discloses no local paths and grants no trading authority", _deploy_local["local_data_path_disclosed"] is False and _deploy_local["trading_authorization"] is False and _deploy_local["execution_authorization"] is False)
    _restart_unknown = _bot_engine.build_restart_recovery_report(broker_positions_complete=False, broker_deals_complete=False, saved_position_count=1, broker_position_count=None)
    check("STEP 15 PART 3 connector accepts fail-closed restart quarantine", validate_restart_recovery_report(_restart_unknown)["valid"] is True)
    _restart_ok = _bot_engine.build_restart_recovery_report(broker_positions_complete=True, broker_deals_complete=True, saved_position_count=1, broker_position_count=1)
    check("STEP 15 PART 3 connector validates complete restart evidence without granting authority", validate_restart_recovery_report(_restart_ok)["valid"] is True and validate_restart_recovery_report(_restart_ok)["position_action_authorization"] is False)
    check("STEP 15 PART 3 connector rejects restart report that infers historical momentum", validate_restart_recovery_report(dict(_restart_ok, historical_momentum_inferred=True))["valid"] is False)
    check("STEP 15 PART 3 connector rejects restart report claiming position-action authority", validate_restart_recovery_report(dict(_restart_ok, position_action_authorization=True))["valid"] is False)
    check("STEP 15 PART 3 connector rejects internally inconsistent restart readiness", validate_restart_recovery_report(dict(_restart_ok, broker_position_count=0))["valid"] is False)
    _release_contract = _bot_engine.build_step15_release_contract()
    _release_validation = validate_step15_release_contract(_release_contract)
    check("STEP 15 PART 1 connector validates paired BOT release contract", _release_validation["valid"] is True)
    check("STEP 15 PART 1 connector rejects release contract that drops tick-momentum primacy",
          validate_step15_release_contract(dict(_release_contract, tick_momentum_position_manager_primary=False))["valid"] is False)
    check("STEP 15 PART 1 connector rejects release contract claiming action authority",
          validate_step15_release_contract(dict(_release_contract, position_action_authorization=True))["valid"] is False)
    _paired_report = build_paired_release_readiness_report()
    check("STEP 15 PART 1 paired release report is ready and read-only",
          _paired_report["release_candidate_ready"] is True and _paired_report["descriptive_only"] is True and
          _paired_report["entry_authorization"] is False and _paired_report["execution_authorization"] is False and
          _paired_report["position_action_authorization"] is False)
    _final_pair = final_release_validation()
    check("STEP 15 PART 6 connector validates final paired BOT release", _final_pair["status"] == "FINAL_VALIDATION_PASS")
    _release_safe_flags = {"trading_authorization":False, "entry_authorization":False,
        "execution_authorization":False, "position_action_authorization":False,
        "secrets_disclosed":False}
    _release_pass = dict(_release_safe_flags, status="FINAL_VALIDATION_PASS",
        checks=[{"check":"protocol","status":"PASS"}], error_count=0)
    _release_fail = dict(_release_safe_flags, status="FINAL_VALIDATION_FAIL",
        checks=[{"check":"protocol","status":"ERROR"}], error_count=1)
    check("release-check accepts only complete, unique, consistent, non-authorizing reports",
          release_validation_exit_code(_release_pass) == 0
          and release_validation_exit_code(_release_fail) == 1
          and release_validation_exit_code(dict(_release_pass, entry_authorization=True)) == 2
          and release_validation_exit_code(dict(_release_pass, checks=[{"check":"protocol","status":"MAYBE"}])) == 2
          and release_validation_exit_code(dict(_release_pass, checks=[{"check":"protocol","status":"PASS"},{"check":"protocol","status":"PASS"}])) == 2
          and release_validation_exit_code(dict(_release_pass, error_count=1)) == 2
          and release_validation_exit_code(dict(_release_pass, checks=[{"check":"protocol","status":"ERROR"}])) == 2
          and release_validation_exit_code(dict(_release_fail, error_count=0)) == 2
          and release_validation_exit_code(dict(_release_pass, secrets_disclosed=True)) == 2)
    check("STEP 15 PART 6 final paired validation keeps tick momentum primary and grants no authority", _final_pair["tick_momentum_entry_primary"] is True and _final_pair["tick_momentum_position_manager_primary"] is True and _final_pair["execution_authorization"] is False and _final_pair["position_action_authorization"] is False)
    _spread_ctx = {"state":"MEASURED","spread_price":0.2,"spread_points":20.0,"spread_ticks":20.0,"quote_age_seconds":1.0,"tick_momentum_primary":True,"descriptive_only":True,"entry_authorization":False,"execution_authorization":False,"position_action_authorization":False,"spread_ceiling_applied":False,"entry_blocked_by_spread":False}
    check("STEP 14 PART 3 connector accepts descriptive spread-cost telemetry", validate_spread_cost_context(_spread_ctx)["valid"] is True)
    check("STEP 14 PART 3 connector rejects spread telemetry that gates entries", validate_spread_cost_context(dict(_spread_ctx,entry_blocked_by_spread=True))["valid"] is False)
    check("STEP 14 PART 3 connector rejects spread telemetry claiming execution authority", validate_spread_cost_context(dict(_spread_ctx,execution_authorization=True))["valid"] is False)
    _plan_spec = {"volume_min":0.01,"volume_max":10.0,"volume_step":0.01,"point":0.01,"tick_size":0.01}
    _plan_ok = validate_order_execution_plan("XAUUSDm","BUY",0.03,{"bid":2000.0,"ask":2000.2,"ts":100.0},_plan_spec,now_ts=101.0)
    check("STEP 14 PART 2 accepts fresh quote and broker-valid volume grid", _plan_ok["valid"] is True and _plan_ok["execution_authorization"] is False)
    check("STEP 14 PART 2 rejects stale quote before order submission", validate_order_execution_plan("XAUUSDm","BUY",0.03,{"bid":2000.0,"ask":2000.2,"ts":90.0},_plan_spec,now_ts=101.0)["reason"] == "quote_stale_or_from_future")
    check("STEP 14 PART 2 rejects off-grid broker volume", validate_order_execution_plan("XAUUSDm","BUY",0.035,{"bid":2000.0,"ask":2000.2,"ts":100.0},_plan_spec,now_ts=101.0)["reason"] == "requested_volume_violates_broker_volume_grid")
    check("STEP 14 PART 2 rejects crossed quote", validate_order_execution_plan("XAUUSDm","BUY",0.03,{"bid":2000.2,"ask":2000.1,"ts":100.0},_plan_spec,now_ts=101.0)["valid"] is False)
    _eq_contract = {"state":"WITHIN_SPREAD","slippage_price":0.05,"slippage_spreads":0.25,"latency_ms":85.0,"requested_volume":0.1,"filled_volume":0.1,"fill_ratio":1.0,"partial_fill":False,"tick_momentum_primary":True,"descriptive_only":True,"entry_authorization":False,"execution_authorization":False,"position_action_authorization":False}
    check("STEP 14 PART 1 connector accepts valid descriptive fill-quality telemetry", validate_execution_quality_context(_eq_contract)["valid"] is True)
    check("STEP 14 PART 1 connector rejects execution-authority claims", validate_execution_quality_context(dict(_eq_contract,execution_authorization=True))["valid"] is False)
    check("STEP 14 PART 1 connector rejects invalid fill ratios", validate_execution_quality_context(dict(_eq_contract,fill_ratio=1.5))["valid"] is False)
    check("STEP 14 PART 1 connector accepts UNKNOWN when broker fill evidence is absent", validate_execution_quality_context({"state":"UNKNOWN","tick_momentum_primary":True,"descriptive_only":True,"entry_authorization":False,"execution_authorization":False,"position_action_authorization":False})["valid"] is True)
    _broker_health_ok = {"status":"HEALTHY","reason":"broker_api_heartbeat_fresh","mt5_connected":True,"api_ok":True,"heartbeat_age_seconds":2.0,"consecutive_failures":0,"ambiguous_actions":0,"tick_momentum_remains_primary":True,"descriptive_only":True,"entry_authorization":False,"execution_authorization":False}
    check("STEP 12 PART 6 connector accepts fresh broker/API health telemetry", validate_broker_api_failure_context(_broker_health_ok)["valid"] is True)
    _broker_health_bad = dict(_broker_health_ok, execution_authorization=True)
    check("STEP 12 PART 6 connector rejects telemetry claiming execution authority", validate_broker_api_failure_context(_broker_health_bad)["valid"] is False)
    _broker_health_ambiguous = dict(_broker_health_ok, status="AWAITING_CONFIRMATION", reason="ambiguous_broker_action_requires_reconciliation", ambiguous_actions=1)
    check("STEP 12 PART 6 ambiguous broker action is held for reconciliation", validate_broker_api_failure_context(_broker_health_ambiguous)["status"] == "AWAITING_CONFIRMATION")
    _accel_contract = {"state":"ACCELERATING", "sample_count":6, "prior_mean_delta":0.01,
        "recent_mean_delta":0.04, "magnitude_change":0.03, "tick_momentum_primary":True,
        "descriptive_only":True, "entry_authorization":False, "execution_authorization":False}
    check("STEP 13 PART 2 connector accepts valid tick acceleration telemetry", validate_tick_acceleration_intelligence_context(_accel_contract)["valid"] is True)
    _accel_authority = dict(_accel_contract, execution_authorization=True)
    check("STEP 13 PART 2 connector rejects acceleration telemetry claiming execution authority", validate_tick_acceleration_intelligence_context(_accel_authority)["valid"] is False)
    _accel_invalid = dict(_accel_contract, recent_mean_delta=float("nan"))
    check("STEP 13 PART 2 connector rejects non-finite acceleration measurements", validate_tick_acceleration_intelligence_context(_accel_invalid)["valid"] is False)
    _persist_contract = {"state":"STRONG_PERSISTENT","sample_count":8,"direction":"FAVOURABLE",
        "consistency":1.0,"longest_run":8,"current_run":8,"net_delta":0.18,"path_delta":0.18,
        "directional_efficiency":1.0,"tick_momentum_primary":True,"descriptive_only":True,
        "entry_authorization":False,"execution_authorization":False}
    check("STEP 13 PART 3 connector accepts valid tick persistence telemetry", validate_tick_momentum_persistence_context(_persist_contract)["valid"] is True)
    _persist_authority = dict(_persist_contract, execution_authorization=True)
    check("STEP 13 PART 3 connector rejects persistence telemetry claiming execution authority", validate_tick_momentum_persistence_context(_persist_authority)["valid"] is False)
    _persist_bad = dict(_persist_contract, consistency=1.5)
    check("STEP 13 PART 3 connector rejects out-of-range persistence consistency", validate_tick_momentum_persistence_context(_persist_bad)["valid"] is False)

    _rc_contract = {"state":"REVERSAL_CONFIRMED","sample_count":8,"prior_direction":"FAVOURABLE",
        "recent_direction":"ADVERSE","prior_net":0.14,"recent_net":-0.17,"opposing_ratio":1.0,
        "recent_run":4,"tick_momentum_primary":True,"descriptive_only":True,
        "entry_authorization":False,"execution_authorization":False}
    check("STEP 13 PART 4 connector accepts valid reversal/continuation telemetry", validate_tick_reversal_continuation_context(_rc_contract)["valid"] is True)
    _rc_authority = dict(_rc_contract, execution_authorization=True)
    check("STEP 13 PART 4 connector rejects reversal telemetry claiming execution authority", validate_tick_reversal_continuation_context(_rc_authority)["valid"] is False)
    _rc_bad_ratio = dict(_rc_contract, opposing_ratio=1.5)
    check("STEP 13 PART 4 connector rejects out-of-range opposing ratio", validate_tick_reversal_continuation_context(_rc_bad_ratio)["valid"] is False)

    _adapt_contract = {"state":"HIGH_COHERENCE","mode":"RESPONSIVE_TICK_INTERPRETATION","sample_count":8,
        "recommended_observation_window":6,"interpretation_sensitivity":1.10,"tick_momentum_primary":True,
        "descriptive_only":True,"entry_authorization":False,"execution_authorization":False,
        "position_action_authorization":False}
    check("STEP 13 PART 5 connector accepts valid adaptive tick telemetry", validate_adaptive_tick_momentum_context(_adapt_contract)["valid"] is True)
    _adapt_authority = dict(_adapt_contract, position_action_authorization=True)
    check("STEP 13 PART 5 connector rejects adaptive telemetry claiming position authority", validate_adaptive_tick_momentum_context(_adapt_authority)["valid"] is False)
    _adapt_sensitivity_bad = dict(_adapt_contract, interpretation_sensitivity=9.0)
    check("STEP 13 PART 5 connector rejects invalid adaptive sensitivity", validate_adaptive_tick_momentum_context(_adapt_sensitivity_bad)["valid"] is False)

    _pm_contract = {"reversal_state":"REVERSAL_CONFIRMED","adaptive_state":"REVERSAL_ADAPTATION","sample_count":12,
        "tick_momentum_primary":True,"descriptive_only":True,"entry_authorization":False,
        "execution_authorization":False,"position_action_authorization":False}
    check("STEP 13 PART 6 connector accepts integrated tick position-management telemetry", validate_tick_position_management_integration(_pm_contract)["valid"] is True)
    _pm_authority = dict(_pm_contract, position_action_authorization=True)
    check("STEP 13 PART 6 connector rejects integrated telemetry claiming position authority", validate_tick_position_management_integration(_pm_authority)["valid"] is False)
    _pm_bad = dict(_pm_contract, sample_count=-1)
    check("STEP 13 PART 6 connector rejects invalid integrated tick sample count", validate_tick_position_management_integration(_pm_bad)["valid"] is False)

    _mh_contract = {"state":"MICRO_DIVERGENCE", "sample_count":12,
        "micro":{"samples":3,"pressure":-0.8}, "short":{"samples":6,"pressure":0.2},
        "broad":{"samples":12,"pressure":0.5}, "tick_momentum_primary":True,
        "descriptive_only":True,"entry_authorization":False,"execution_authorization":False}
    check("STEP 13 PART 1 connector accepts valid multi-horizon tick telemetry", validate_multi_horizon_tick_momentum_context(_mh_contract)["valid"] is True)
    _mh_authority = dict(_mh_contract, execution_authorization=True)
    check("STEP 13 PART 1 connector rejects multi-horizon telemetry claiming execution authority", validate_multi_horizon_tick_momentum_context(_mh_authority)["valid"] is False)
    _mh_pressure_bad = dict(_mh_contract, micro={"samples":3,"pressure":2.0})
    check("STEP 13 PART 1 connector rejects out-of-range horizon pressure", validate_multi_horizon_tick_momentum_context(_mh_pressure_bad)["valid"] is False)
    _saved_recon_ok = {"status":"QUARANTINED", "count":1, "broker_snapshot_complete":True,
        "historical_state_inferred":False, "execution_authorization":False}
    check("STEP 12 PART 8 connector accepts quarantined state after complete broker snapshot", validate_saved_position_reconciliation_context(_saved_recon_ok)["valid"] is True)
    _saved_recon_bad = dict(_saved_recon_ok, historical_state_inferred=True)
    check("STEP 12 PART 8 connector rejects inferred saved trading history", validate_saved_position_reconciliation_context(_saved_recon_bad)["valid"] is False)
    _saved_recon_incomplete = dict(_saved_recon_ok, broker_snapshot_complete=False)
    check("STEP 12 PART 8 connector rejects quarantine without complete broker snapshot", validate_saved_position_reconciliation_context(_saved_recon_incomplete)["valid"] is False)
    _uncertainty_context = {"state":"INSUFFICIENT","reason":"not_enough_fresh_position_ticks","samples":2,"tick_momentum_primary":True,"descriptive_only":True,"entry_authorization":False,"execution_authorization":False}
    check("STEP 12 PART 7 connector accepts descriptive uncertainty telemetry", validate_tick_momentum_uncertainty_context(_uncertainty_context)["valid"] is True)
    _uncertainty_authority = dict(_uncertainty_context, execution_authorization=True)
    check("STEP 12 PART 7 connector rejects uncertainty telemetry claiming execution authority", validate_tick_momentum_uncertainty_context(_uncertainty_authority)["valid"] is False)
    _uncertainty_clear_bad = dict(_uncertainty_context, state="CLEAR", samples=2)
    check("STEP 12 PART 7 connector rejects CLEAR state without enough fresh ticks", validate_tick_momentum_uncertainty_context(_uncertainty_clear_bad)["valid"] is False)
    _tick_recovery_ok = {"status":"awaiting_fresh_ticks", "tick_history_available":False,
        "samples_required":2, "samples_observed":0, "historical_momentum_inferred":False,
        "descriptive_only":True, "entry_authorization":False}
    check("STEP 12 PART 5 connector accepts neutral fresh-tick recovery state",
          validate_tick_momentum_recovery_context(_tick_recovery_ok)["valid"] is True)
    _tick_recovery_fabricated = dict(_tick_recovery_ok, historical_momentum_inferred=True)
    check("STEP 12 PART 5 connector rejects fabricated historical momentum",
          validate_tick_momentum_recovery_context(_tick_recovery_fabricated)["valid"] is False)
    _tick_recovery_gate = dict(_tick_recovery_ok, entry_authorization=True)
    check("STEP 12 PART 5 recovery telemetry cannot authorize entries",
          validate_tick_momentum_recovery_context(_tick_recovery_gate)["valid"] is False)
    _tick_recovery_bad = dict(_tick_recovery_ok, samples_observed=3)
    check("STEP 12 PART 5 connector rejects impossible fresh-tick sample count",
          validate_tick_momentum_recovery_context(_tick_recovery_bad)["valid"] is False)
    _phase_contract_ok = validate_market_phase_context({"phase": "acceleration", "phase_confidence": 0.82})
    check("STEP 12 PART 1 connector accepts valid descriptive phase telemetry", _phase_contract_ok["valid"] and _phase_contract_ok["entry_authorization"] is False)
    _phase_contract_bad = validate_market_phase_context({"phase": "guaranteed_buy", "phase_confidence": 1.5})
    check("STEP 12 PART 1 connector neutralizes invalid phase telemetry to UNKNOWN", not _phase_contract_bad["valid"] and _phase_contract_bad["phase"] == "unknown")
    # STEP 11 PART 11: diagnostics classify only observed manager/market/broker state.
    _health_fn = _bot_engine.position_manager_health_snapshot
    _healthy = _health_fn(now=100.0, last_cycle_at=98.0, tick_age_seconds=0.5,
                          broker_snapshot_status="VALID", manager_enabled=True)
    check("STEP 11 PART 11 fresh manager and broker snapshot report healthy",
          _healthy["status"] == "HEALTHY")
    _stale = _health_fn(now=100.0, last_cycle_at=98.0, tick_age_seconds=9.0,
                        broker_snapshot_status="VALID")
    check("STEP 11 PART 11 stale market data reports degraded",
          _stale["status"] == "DEGRADED" and _stale["reason"] == "market_tick_stale_or_unknown")
    _unknown = _health_fn(now=100.0, last_cycle_at=98.0, tick_age_seconds=0.2,
                          broker_snapshot_status="UNKNOWN")
    check("STEP 11 PART 11 unknown broker snapshot never reports healthy",
          _unknown["status"] == "DEGRADED")
    _pending = _health_fn(now=100.0, last_cycle_at=98.0, tick_age_seconds=0.2,
                          broker_snapshot_status="VALID", pending_actions=1)
    check("STEP 11 PART 11 pending broker action is explicitly awaiting confirmation",
          _pending["status"] == "AWAITING_CONFIRMATION")
    _disabled = _health_fn(now=100.0, last_cycle_at=98.0, tick_age_seconds=0.2,
                            broker_snapshot_status="VALID", manager_enabled=False)
    check("STEP 11 PART 11 disabled manager is not reported healthy",
          _disabled["status"] == "DISABLED")
    # STEP 11 PART 12: alerts are emitted only when health state changes.
    _alert_fn = _bot_engine.position_manager_alert_transition
    _alert_health = {"status": "DEGRADED", "reason": "broker_snapshot_unknown", "observed_at": 10.0}
    _alert_first = _alert_fn(None, _alert_health)
    _alert_repeat = _alert_fn("DEGRADED", _alert_health)
    _alert_recover = _alert_fn("DEGRADED", {"status": "HEALTHY", "reason": "fresh", "observed_at": 11.0})
    check("STEP 11 PART 12 first degraded state creates a severity-tagged alert", _alert_first is not None and _alert_first["severity"] == "ERROR")
    check("STEP 11 PART 12 unchanged health state does not create alert spam", _alert_repeat is None)
    check("STEP 11 PART 12 recovery creates a single informational transition", _alert_recover is not None and _alert_recover["status"] == "HEALTHY" and _alert_recover["severity"] == "INFO")
    check("STEP 11 PART 12 malformed health payload creates no alert", _alert_fn("UNKNOWN", None) is None)
    # STEP 11 PART 13: bounded historical manager analytics use only supplied observations.
    _report_fn = _bot_engine.position_manager_performance_report
    _report = _report_fn([
        {"timestamp": 90.0, "action": "partial_close", "outcome": "confirmed", "duration_seconds": 2.0, "realized_r": 0.5},
        {"timestamp": 95.0, "action": "stop_update", "outcome": "confirmed", "duration_seconds": 1.0},
        {"timestamp": 99.0, "action": "close", "outcome": "unresolved", "realized_r": -0.25},
        {"timestamp": "bad", "action": "close"},
    ], now=100.0, window_seconds=20.0)
    check("STEP 11 PART 13 action and outcome counts are aggregated", _report["record_count"] == 3 and _report["action_counts"].get("partial_close") == 1 and _report["outcome_counts"].get("unresolved") == 1)
    check("STEP 11 PART 13 duration and known R statistics exclude missing values", _report["duration_seconds"]["mean"] == 1.5 and _report["realized_r"]["count"] == 2)
    _windowed = _report_fn([{"timestamp": 50.0, "action": "old"}, {"timestamp": 99.0, "action": "new"}], now=100.0, window_seconds=10.0)
    check("STEP 11 PART 13 report respects requested time window", _windowed["record_count"] == 1 and _windowed["action_counts"].get("new") == 1)
    _empty_report = _report_fn([{"timestamp": 99.0, "action": "unknown", "realized_r": "nan"}], now=100.0)
    check("STEP 11 PART 13 missing or invalid R is never treated as zero profit", _empty_report["realized_r"]["count"] == 0 and _empty_report["realized_r"]["mean"] is None and not _empty_report["profitability_assessed"])
    check("STEP 11 PART 13 malformed report input fails safely", _report_fn(None, now=100.0)["record_count"] == 0)
    # STEP 11 PART 14: dashboard summary exposes curated persisted events only.
    _dashboard_fn = _bot_engine.build_position_manager_dashboard_payload
    _dashboard = _dashboard_fn([
        {"kind": "position_manager_health_transition", "ts": 95.0,
         "data": {"status": "DEGRADED", "severity": "ERROR", "reason": "stale_tick", "secret": "must-not-leak"}},
        {"kind": "position_manager_partial_close", "ts": 96.0,
         "data": {"action": "partial_close", "outcome": "confirmed", "duration_seconds": 1.25, "realized_r": 0.4, "password": "must-not-leak"}},
        {"kind": "unrelated_event", "ts": 97.0, "data": {"action": "ignored"}},
    ], now=100.0, window_seconds=20.0)
    check("STEP 11 PART 14 dashboard summary selects latest health and manager events",
          _dashboard["health"]["status"] == "DEGRADED" and _dashboard["performance"]["record_count"] == 1)
    check("STEP 11 PART 14 dashboard summary is read-only and excludes arbitrary secrets",
          _dashboard["read_only"] is True and "secret" not in json.dumps(_dashboard) and "password" not in json.dumps(_dashboard))
    check("STEP 11 PART 14 malformed dashboard event collection fails safely",
          _dashboard_fn(None, now=100.0)["performance"]["record_count"] == 0)
    # STEP 11 PART 15: end-to-end contract joins health, transition alert,
    # persisted-event dashboard analytics and connector compatibility checks.
    _integration_fn = _bot_engine.position_manager_integration_status
    _integration = _integration_fn()
    check("STEP 11 PART 15 all required position-manager capabilities are present",
          _integration["status"] == "READY" and not _integration["missing_capabilities"])
    _e2e_health = _bot_engine.position_manager_health_snapshot(
        now=200.0, last_cycle_at=199.0, tick_age_seconds=0.25,
        broker_snapshot_status="VALID", manager_enabled=True)
    _e2e_alert = _bot_engine.position_manager_alert_transition("UNKNOWN", _e2e_health)
    _e2e_dashboard = _dashboard_fn([
        {"kind": "position_manager_health_transition", "ts": 200.0, "data": _e2e_alert or {"status": "HEALTHY", "severity": "INFO", "reason": "initial_healthy"}},
        {"kind": "position_manager_stop_update", "ts": 199.5,
         "data": {"action": "stop_update", "outcome": "confirmed", "duration_seconds": 0.75}},
    ], now=200.0, window_seconds=60.0)
    check("STEP 11 PART 15 health-to-alert-to-dashboard integration preserves healthy state",
          _e2e_dashboard["health"]["status"] == "HEALTHY" and _e2e_dashboard["read_only"] is True)
    check("STEP 11 PART 15 dashboard publishes matching integration capability status",
          _e2e_dashboard["integration"]["status"] == "READY" and _e2e_dashboard["integration"]["release_part"] == 15)
    check("STEP 11 PART 15 historical action flows through dashboard analytics",
          _e2e_dashboard["performance"]["record_count"] == 1 and _e2e_dashboard["performance"]["action_counts"].get("stop_update") == 1)
    check("STEP 11 PART 15 incomplete capability contracts are reported, not silently accepted",
          isinstance(_integration["required_capabilities"], list) and _integration["available_capabilities"] == _integration["required_capabilities"])

    # STEP 11 PART 8: basket telemetry aggregates distinct live positions while
    # preserving per-ticket risk history and remaining strictly observational.
    _basket_fn = _bot_engine.calculate_basket_intelligence
    _basket_states = [
        {"ticket": 101, "side": "BUY", "risk_dist": 2.0, "R": 1.5, "history_available": True},
        {"ticket": 102, "side": "SELL", "risk_dist": None, "R": 0.0, "history_available": False},
        {"ticket": 103, "side": "BUY", "risk_dist": 1.0, "R": -0.5, "history_available": True},
    ]
    _basket_live = [
        {"ticket": 101, "type": "BUY", "volume": 0.10, "profit": 12.0},
        {"ticket": 102, "type": "SELL", "volume": 0.20, "profit": -4.0},
        {"ticket": 103, "type": "BUY", "volume": 0.10, "profit": -2.0},
        {"ticket": 103, "type": "BUY", "volume": 0.10, "profit": -2.0},
    ]
    _basket = _basket_fn(_basket_states, _basket_live)
    check("STEP 11 PART 8 basket metrics count distinct live tickets only",
          _basket is not None and _basket["positions"] == 3 and _basket["gross_volume"] == 0.4)
    check("STEP 11 PART 8 BUY/SELL exposure is separated correctly",
          _basket is not None and _basket["buy_positions"] == 2 and _basket["sell_positions"] == 1
          and _basket["buy_volume"] == 0.2 and _basket["sell_volume"] == 0.2)
    check("STEP 11 PART 8 unknown recovered risk is excluded from weighted R",
          _basket is not None and _basket["known_r_positions"] == 2 and _basket["unknown_r_positions"] == 1
          and abs(_basket["volume_weighted_r"] - 0.5) < 1e-9)
    check("STEP 11 PART 8 risk coverage reports partial history honestly",
          _basket is not None and abs(_basket["risk_coverage"] - (2.0 / 3.0)) < 1e-6)
    check("STEP 11 PART 8 malformed basket input fails closed",
          _basket_fn(None, _basket_live) is None and _basket_fn(_basket_states, None) is None)
    # STEP 11 PART 10: classify persisted management intents after reconnect without resending.
    _recovery_fn = _bot_engine.classify_management_recovery
    _pending_partial = {"ticket": 501, "partial_pending": {"from_volume": 0.10, "vol": 0.04}, "exit_pending": None}
    _same_volume = _recovery_fn(_pending_partial, {"ticket": 501, "volume": 0.10}, 0.01)
    _reduced_volume = _recovery_fn(_pending_partial, {"ticket": 501, "volume": 0.06}, 0.01)
    _ambiguous_volume = _recovery_fn(_pending_partial, {"ticket": 501, "volume": 0.08}, 0.01)
    check("STEP 11 PART 10 unchanged partial volume remains unresolved without retry",
          _same_volume["status"] == "partial_volume_unchanged_unresolved" and _same_volume["action"] == "none")
    check("STEP 11 PART 10 matching partial remainder is recognized from broker evidence",
          _reduced_volume["status"] == "partial_volume_change_matches_request" and _reduced_volume["action"] == "none")
    check("STEP 11 PART 10 unexpected partial remainder is marked ambiguous",
          _ambiguous_volume["status"] == "partial_volume_change_ambiguous")
    _pending_close = {"ticket": 502, "exit_pending": {"reason": "test"}, "partial_pending": None}
    _close_recovery = _recovery_fn(_pending_close, {"ticket": 502, "volume": 0.1}, 0.01)
    check("STEP 11 PART 10 uncertain close with position still open is not resent",
          _close_recovery["status"] == "close_outcome_unresolved_position_still_open" and _close_recovery["action"] == "none")
    check("STEP 11 PART 10 mismatched broker identity fails closed",
          _recovery_fn(_pending_close, {"ticket": 999, "volume": 0.1}, 0.01)["status"] == "unknown")
    # STEP 11 PART 6: TP extensions remain forward-only and independent of partial volume.
    _tp_extend = _bot_engine.calculate_tp_extension
    _buy_ext = _tp_extend("BUY", 2010.0, 2009.85, 2.0, 1.0, 0.25, 0.20)
    _sell_ext = _tp_extend("SELL", 1990.0, 1990.15, 2.0, 1.0, 0.25, 0.20)
    check("STEP 11 PART 6 BUY TP extends beyond the existing target", bool(_buy_ext) and abs(_buy_ext["target"] - 2012.0) < 1e-9)
    check("STEP 11 PART 6 SELL TP extends beyond the existing target", bool(_sell_ext) and abs(_sell_ext["target"] - 1988.0) < 1e-9)
    check("STEP 11 PART 6 does not extend while price is far from target",
          _tp_extend("BUY", 2010.0, 2008.0, 2.0, 1.0, 0.25, 0.20) is None)
    check("STEP 11 PART 6 rejects invalid or non-finite extension inputs",
          _tp_extend("BUY", float("nan"), 2009.9, 2.0) is None and _tp_extend("SELL", 1.0, 1.0, 2.0) is None)
    _tp_history = _bot_engine.normalize_supervisor_state("tp-extension", {"risk_dist": 1.0, "R": 1.0,
        "last_tp_extension": {"from": 2000.0, "to": 2001.0, "extension": 1.0, "ts": 123.0}})
    check("STEP 11 PART 6 TP extension history survives state normalization",
          _tp_history is not None and _tp_history.get("last_tp_extension", {}).get("to") == 2001.0)
    _tp_bad_history = _bot_engine.normalize_supervisor_state("tp-extension-bad", {"risk_dist": 1.0,
        "last_tp_extension": {"from": 2001.0, "to": 1999.0, "extension": float("nan")}})
    check("STEP 11 PART 6 corrupt TP extension history is neutralized",
          _tp_bad_history is not None and _tp_bad_history.get("last_tp_extension") is None)
    # STEP 11 PART 5: coordinated protection levels must remain on the correct
    # side of executable quotes and satisfy the broker stop/freeze distance.
    _protect = _bot_engine.validate_protective_levels
    check("STEP 11 PART 5 BUY SL/TP pair is valid around live bid/ask",
          _protect("BUY", 1998.0, 2005.0, 2000.0, 2000.2, 0.5, 0.1)["ok"])
    check("STEP 11 PART 5 SELL SL/TP pair is valid around live bid/ask",
          _protect("SELL", 2005.0, 1998.0, 2000.0, 2000.2, 0.5, 0.1)["ok"])
    check("STEP 11 PART 5 rejects BUY stop above executable market",
          not _protect("BUY", 2001.0, 2005.0, 2000.0, 2000.2, 0.5, 0.1)["ok"])
    check("STEP 11 PART 5 rejects SELL target above executable market",
          not _protect("SELL", 2005.0, 2001.0, 2000.0, 2000.2, 0.5, 0.1)["ok"])
    check("STEP 11 PART 5 rejects levels inside broker minimum distance",
          not _protect("BUY", 1999.8, 2005.0, 2000.0, 2000.2, 0.5, 0.1)["ok"])
    check("STEP 11 PART 5 rejects malformed/non-finite protection data",
          not _protect("BUY", float("nan"), 2005.0, 2000.0, 2000.2)["ok"])
    # STEP 11 PART 4: staged partial-profit policy applies to remaining volume.
    _stage_cfg = dict(_bot_engine.SUP_DEFAULTS)
    _stage_cfg.update({"partial_stage_targets_r": [1.5, 2.5, 3.5],
                       "partial_stage_fractions": [0.35, 0.25, 0.20]})
    check("STEP 11 PART 4 first partial stage uses configured threshold and fraction",
          _bot_engine.select_partial_profit_stage(0, _stage_cfg) == {"stage": 1, "target_r": 1.5, "fraction": 0.35})
    check("STEP 11 PART 4 second partial stage is available after first confirmation",
          _bot_engine.select_partial_profit_stage(1, _stage_cfg) == {"stage": 2, "target_r": 2.5, "fraction": 0.25})
    check("STEP 11 PART 4 third partial stage is available after second confirmation",
          _bot_engine.select_partial_profit_stage(2, _stage_cfg) == {"stage": 3, "target_r": 3.5, "fraction": 0.20})
    check("STEP 11 PART 4 no more stages after configured final stage",
          _bot_engine.select_partial_profit_stage(3, _stage_cfg) is None)
    check("STEP 11 PART 4 malformed stage configuration fails closed",
          _bot_engine.select_partial_profit_stage(0, {"partial_stage_targets_r": [1.0], "partial_stage_fractions": [1.0]}) is None)
    # STEP 11 PART 3: adaptive peak-profit lock calculation is deterministic and
    # the connector is paired with the BOT implementation that owns the decision.
    _peak_lock_cfg = dict(_bot_engine.SUP_DEFAULTS)
    _peak_lock_cfg.update({"peak_lock_start_r": 0.75, "peak_lock_fraction": 0.55,
                           "peak_lock_step_r": 0.50, "peak_lock_step_fraction": 0.05,
                           "peak_lock_max_fraction": 0.85})
    check("STEP 11 PART 3 connector loads adaptive peak-lock BOT helper",
          callable(getattr(_bot_engine, "peak_profit_stop_price", None)))
    check("STEP 11 PART 3 BUY peak-lock candidate is risk-scaled",
          abs(_bot_engine.peak_profit_stop_price("BUY", 2000.0, 2.0, 1.5, _peak_lock_cfg) - 2001.80) < 1e-9)
    check("STEP 11 PART 3 SELL peak-lock candidate is risk-scaled",
          abs(_bot_engine.peak_profit_stop_price("SELL", 2000.0, 2.0, 1.5, _peak_lock_cfg) - 1998.20) < 1e-9)
    check("STEP 11 PART 3 connector helper refuses unknown original risk",
          _bot_engine.peak_profit_stop_price("BUY", 2000.0, None, 1.5, _peak_lock_cfg) is None)
    # STEP 11 PART 1: restart hydration validates durable supervisor metrics and
    # never reconstructs original risk for broker-recovered positions.
    _sup_raw = {"key":"9001:1700000000", "risk_dist":2.0, "mfe":1.25, "mae":-0.4,
                "R":0.625, "health":78, "partial_done":[0.8, 1.2], "tp_ext":2,
                "partial_pending":None, "exit_pending":None, "recovered":False, "history_available":True}
    _sup_clean = _bot_engine.normalize_supervisor_state(_sup_raw["key"], _sup_raw)
    check("STEP 11 PART 1 restores valid R/MFE/MAE and partial-profit history",
          _sup_clean["R"] == 0.625 and _sup_clean["mfe"] == 1.25 and _sup_clean["mae"] == -0.4
          and _sup_clean["partial_done"] == [0.8, 1.2] and _sup_clean["tp_ext"] == 2)
    _sup_bad = dict(_sup_raw, mfe=float("nan"), health=140, partial_done="corrupt")
    _sup_bad_clean = _bot_engine.normalize_supervisor_state(_sup_raw["key"], _sup_bad)
    check("STEP 11 PART 1 corrupt persisted metrics are neutralized and flagged",
          _sup_bad_clean["mfe"] == 0.0 and _sup_bad_clean["health"] is None
          and _sup_bad_clean["partial_done"] == [] and bool(_sup_bad_clean["management_state_warning"]))
    _sup_recovered = _bot_engine.normalize_supervisor_state(_sup_raw["key"],
        dict(_sup_raw, recovered=True, history_available=False, risk_dist=2.0, R=1.5))
    check("STEP 11 PART 1 recovered positions never inherit guessed original risk or R",
          _sup_recovered["risk_dist"] is None and _sup_recovered["R"] == 0.0
          and _sup_recovered["history_available"] is False)
    _identity_ref12 = {"ticket": 101, "identifier": 9001, "time": 1700000000}
    check("STEP 10 PART 12 exact broker position identity accepted",
          _same_broker_position_identity(_identity_ref12, dict(_identity_ref12, volume=0.1)))
    check("STEP 10 PART 12 recycled ticket with different identifier rejected",
          not _same_broker_position_identity(_identity_ref12, {"ticket":101,"identifier":9002,"time":1700000000}))
    check("STEP 10 PART 12 recycled ticket with different opening time rejected",
          not _same_broker_position_identity(_identity_ref12, {"ticket":101,"identifier":9001,"time":1700000001}))
    check("STEP 10 PART 12 missing identity field rejected",
          not _same_broker_position_identity(_identity_ref12, {"ticket":101,"identifier":9001}))
    check("STEP 10 PART 13 BUY stop cannot be loosened",
          _protective_change_error({"side":"BUY","sl":1998.0,"tp":2004.0}, 1997.0, 2004.0) is not None)
    check("STEP 10 PART 13 SELL stop cannot be loosened",
          _protective_change_error({"side":"SELL","sl":2002.0,"tp":1996.0}, 2003.0, 1996.0) is not None)
    check("STEP 10 PART 13 existing protection cannot be removed",
          _protective_change_error({"side":"BUY","sl":1998.0,"tp":2004.0}, 0, 2004.0) is not None)
    check("STEP 10 PART 13 protective levels may tighten and extend",
          _protective_change_error({"side":"BUY","sl":1998.0,"tp":2004.0}, 1999.0, 2005.0) is None)
    check("STEP 10 PART 13 close volume must align to broker step",
          _close_volume_error(0.10, 0.025, {"volume_step":0.01,"volume_min":0.01}) is not None)
    check("STEP 10 PART 13 partial close cannot leave sub-minimum remainder",
          _close_volume_error(0.02, 0.015, {"volume_step":0.005,"volume_min":0.01}) is not None)
    check("STEP 10 PART 13 valid full close volume accepted",
          _close_volume_error(0.02, 0.02, {"volume_step":0.01,"volume_min":0.01}) is None)
    _old_reenroll_cfg = {"url": "https://old.example", "installation_id": "old-installation-id", "worker_id": "old-worker"}
    _new_reenroll_cfg = fresh_reenrollment_config(_old_reenroll_cfg, "https://new.example")
    check("TASK 4.5.6 re-enrollment creates a distinct installation identity and drops stale worker ID",
          _new_reenroll_cfg.get("url") == "https://new.example" and
          _new_reenroll_cfg.get("installation_id") != _old_reenroll_cfg["installation_id"] and
          bool(re.fullmatch(r"[0-9a-f]{32}", _new_reenroll_cfg.get("installation_id", ""))) and
          "worker_id" not in _new_reenroll_cfg)
    # TASK 4.5.4: verify secret-store persistence across a fresh object/process-like
    # reopen, and fail closed on corrupted protected data. This uses the explicitly
    # test-only non-Windows store; Windows DPAPI requires a real Windows host.
    with tempfile.TemporaryDirectory() as _secret_tmp:
        _secret_path = os.path.join(_secret_tmp, "secrets.bin")
        _secret_payload = {"installation_id":"restart-test-id", "worker_token":"restart-test-token"}
        _secret_store_first = SecretStore(_secret_path)
        _secret_store_first.save(_secret_payload)
        _secret_store_reopened = SecretStore(_secret_path)
        check("TASK 4.5.4 secret store restores identity and token after reopening",
              _secret_store_reopened.load() == _secret_payload)
        _secret_store_non_object_rejected = False
        try: _secret_store_reopened.save(["not", "an", "object"])
        except ValueError: _secret_store_non_object_rejected = True
        check("P16 secret store refuses non-object credential payloads",
              _secret_store_non_object_rejected)
        _secret_store_oversize_rejected = False
        try: _secret_store_reopened.save({"oversized": "x" * (SecretStore.MAX_STORE_BYTES + 1)})
        except ValueError: _secret_store_oversize_rejected = True
        check("P16 secret store refuses oversized credential payloads before writing",
              _secret_store_oversize_rejected and _secret_store_reopened.load() == _secret_payload)
        _machine_identity = uuid.uuid4().hex
        _secret_store_reopened.save(dict(_secret_payload, machine_id=_machine_identity))
        _machine_identity_reopened = SecretStore(_secret_path).load().get("machine_id")
        check("STEP 5 TASK 2 machine identity persists in protected storage across reopen",
              _machine_identity_reopened == _machine_identity and bool(re.fullmatch(r"[0-9a-f]{32}", _machine_identity_reopened or "")))
        with open(_secret_path, "wb") as _secret_corrupt_file:
            _secret_corrupt_file.write(b"not-valid-protected-data")
        _secret_corruption_rejected = False
        try: _secret_store_reopened.load()
        except Exception: _secret_corruption_rejected = True
        check("TASK 4.5.4 corrupted secret store fails closed without empty-credential fallback",
              _secret_corruption_rejected)
        with open(_secret_path, "wb") as _secret_oversize_file:
            _secret_oversize_file.write(b"x" * (SecretStore.MAX_STORE_BYTES + 65537))
        _secret_oversize_read_rejected = False
        try: _secret_store_reopened.load()
        except Exception: _secret_oversize_read_rejected = True
        check("P16 secret store rejects oversized on-disk files before unbounded reading",
              _secret_oversize_read_rejected)
        _secret_recovery_refused = False
        try: _secret_store_reopened.quarantine_for_reenrollment(confirm=False)
        except RuntimeError: _secret_recovery_refused = True
        check("TASK 4.5.5 recovery refuses to reset credentials without explicit confirmation",
              _secret_recovery_refused and os.path.exists(_secret_path))
        _secret_backup = _secret_store_reopened.quarantine_for_reenrollment(confirm=True)
        check("TASK 4.5.5 explicit recovery preserves the unreadable credential file",
              bool(_secret_backup) and os.path.exists(_secret_backup) and not os.path.exists(_secret_path))
        check("TASK 4.5.5 fresh enrollment can start only after preserved-file quarantine",
              _secret_store_reopened.load() == {})
    _bridge = central_bridge_envelope("account_snapshot", "worker-test", "account-test", "lease-test", 2, {"equity": 100.0}, sent_at=1700000000.0)
    check("central bridge envelope creates valid versioned message", validate_central_bridge_envelope(_bridge))
    check("central bridge transport class is available", callable(CentralBridgeTransport))
    # TASK 5.14.3.50: versioned replacement files must load their exact paired BOT,
    # never an older bot_TASK artifact selected by an ambiguous timestamp sort.
    _pair_match50 = re.fullmatch(r"connector_(TASK[0-9_]+)\.py", os.path.basename(__file__), re.IGNORECASE)
    if _pair_match50:
        _expected_pair50 = os.path.join(_BUNDLE_ROOT, "bot_%s.py" % _pair_match50.group(1))
        check("TASK 5.14.3.50 versioned connector loads its exact paired BOT engine",
              os.path.isfile(_expected_pair50) and os.path.abspath(_BOT_ENGINE_PATH) == os.path.abspath(_expected_pair50))
    else:
        check("TASK 5.14.3.50 canonical packaged connector engine selection remains available",
              os.path.basename(_BOT_ENGINE_PATH).lower() in ("goldscalperai_bot.py", "bot.py", "good.py") or os.path.isfile(_BOT_ENGINE_PATH))
    # TASK 54: enforce exact BOT/connector bridge-contract parity before a release
    # can pass its connector regression suite.  This is deliberately a test-only
    # guard: it does not enable action execution or alter the strategy engine.
    try:
        _bot_bridge_constants_match = (
            CENTRAL_BRIDGE_PROTOCOL == _bot_engine.CENTRAL_BRIDGE_PROTOCOL and
            CENTRAL_BRIDGE_MAX_ENVELOPE_BYTES == _bot_engine.CENTRAL_BRIDGE_MAX_ENVELOPE_BYTES and
            CENTRAL_BRIDGE_KINDS == _bot_engine.CENTRAL_BRIDGE_KINDS and
            CENTRAL_BRIDGE_REQUIRED_FIELDS == _bot_engine.CENTRAL_BRIDGE_REQUIRED_FIELDS
        )
        check("TASK 54 BOT and connector bridge protocol constants match exactly", _bot_bridge_constants_match)
        _bot_bridge_accepts_connector_envelope = _bot_engine.validate_central_bridge_envelope(_bridge)
        _connector_bridge_accepts_bot_envelope = validate_central_bridge_envelope(
            _bot_engine.central_bridge_envelope("account_snapshot", "worker-test", "account-test",
                                                  "lease-test", 3, {"equity": 100.0},
                                                  sent_at=1700000001.0))
        check("TASK 54 BOT and connector accept each other's valid bridge envelopes",
              _bot_bridge_accepts_connector_envelope is True and _connector_bridge_accepts_bot_envelope is True)
        _parity_rejections = []
        for _mutate in (
            lambda m: m.update(protocol=CENTRAL_BRIDGE_PROTOCOL + 1),
            lambda m: m.update(sequence=True),
            lambda m: m.update(sequence=0),
            lambda m: m.update(sequence=9223372036854775808),
            lambda m: m.update(sent_at=float("nan")),
            lambda m: m.update(payload={"bad": float("inf")}),
            lambda m: m.update(message_id="not-a-uuid"),
        ):
            _bad_for_both = dict(_bridge)
            _bad_for_both["payload"] = dict(_bridge["payload"])
            _mutate(_bad_for_both)
            _rejected_by_connector = _rejected_by_bot = False
            try: validate_central_bridge_envelope(_bad_for_both)
            except (TypeError, ValueError): _rejected_by_connector = True
            try: _bot_engine.validate_central_bridge_envelope(_bad_for_both)
            except (TypeError, ValueError): _rejected_by_bot = True
            _parity_rejections.append(_rejected_by_connector and _rejected_by_bot)
        check("TASK 54 both bridge validators reject the same malformed envelope classes",
              len(_parity_rejections) == 7 and all(_parity_rejections))
        _task57_cases = []
        for _bad in (
            dict(_bridge, protocol=True),
            dict(_bridge, unexpected="not-in-contract"),
            dict(_bridge, payload={1: "not a JSON object key"}),
        ):
            _accepted = True
            try: validate_central_bridge_envelope(_bad)
            except ValueError: _accepted = False
            _task57_cases.append(not _accepted)
        _task57_deep = {"leaf": True}
        for _ in range(18): _task57_deep = {"nested": _task57_deep}
        _task57_deep_rejected = False
        try: validate_central_bridge_envelope(dict(_bridge, payload=_task57_deep))
        except ValueError: _task57_deep_rejected = True
        _task57_cases.append(_task57_deep_rejected)
        check("TASK 57 strict envelope schema rejects coercion, unknown fields, invalid keys and deep payloads",
              len(_task57_cases) == 4 and all(_task57_cases))
        _task57_valid_nested = dict(_bridge, payload={"levels":[{"ok":True,"n":2.5}]})
        check("TASK 57 strict envelope schema accepts valid bounded nested JSON",
              validate_central_bridge_envelope(_task57_valid_nested) is True)
    except Exception as _bridge_parity_exc:
        check("TASK 54 cross-file bridge contract parity", False)
        logging.exception("TASK54_BRIDGE_PARITY_FAILED: %s", _bridge_parity_exc)
    # TASK 68: action-result reports require an exact, typed server acknowledgement.
    _good_action_result_ack = {"action_id":"ack-action-1", "status":"staged", "idempotent":False}
    _good_action_result_ack_ok = validate_bridge_action_result_ack(_good_action_result_ack, "ack-action-1", "staged")
    check("TASK 68 bridge action result accepts exact action/status acknowledgement",
          _good_action_result_ack_ok is _good_action_result_ack)
    _bad_action_result_acks = [
        ({"action_id":"other-action", "status":"staged", "idempotent":False}, "ack-action-1", "staged"),
        ({"action_id":"ack-action-1", "status":"failed", "idempotent":False}, "ack-action-1", "staged"),
        ({"action_id":"ack-action-1", "status":"staged", "idempotent":"false"}, "ack-action-1", "staged"),
        ({"action_id":"ack-action-1", "status":"staged"}, "ack-action-1", "staged"),
        (None, "ack-action-1", "staged"),
    ]
    _bad_action_result_ack_rejections = 0
    for _bad_ack, _ack_id, _ack_status in _bad_action_result_acks:
        try:
            validate_bridge_action_result_ack(_bad_ack, _ack_id, _ack_status)
        except RuntimeError:
            _bad_action_result_ack_rejections += 1
    check("TASK 68 bridge action result rejects mismatched or malformed acknowledgements",
          _bad_action_result_ack_rejections == len(_bad_action_result_acks))
    # TASK 5.14.3.69: never coerce non-string acknowledgement identities/statuses.
    _coercion_ack_cases = [
        ({"action_id": 123, "status":"staged", "idempotent":False}, "123", "staged"),
        ({"action_id":"ack-action-1", "status": 1, "idempotent":False}, "ack-action-1", "1"),
        ({"action_id":"ack-action-1", "status":"staged", "idempotent":0}, "ack-action-1", "staged"),
        ({"action_id":"ack-action-1", "status":"staged", "idempotent":False}, " ", "staged"),
        ({"action_id":"ack-action-1", "status":"staged", "idempotent":False}, "ack-action-1", " "),
    ]
    _coercion_ack_rejections = 0
    for _ack, _ack_id, _ack_status in _coercion_ack_cases:
        try:
            validate_bridge_action_result_ack(_ack, _ack_id, _ack_status)
        except RuntimeError:
            _coercion_ack_rejections += 1
    check("TASK 5.14.3.69 bridge action result acknowledgement rejects type coercion and blank expectations",
          _coercion_ack_rejections == len(_coercion_ack_cases))
    _casefold_ack = validate_bridge_action_result_ack(
        {"action_id":"ack-action-1", "status":"STAGED", "idempotent":True},
        "ack-action-1", "staged")
    check("TASK 5.14.3.69 bridge action result status comparison remains case-insensitive",
          _casefold_ack["status"] == "STAGED")
    # TASK 5.14.3.70: report_action_result rejects invalid caller data before
    # allocating a sequence or making an HTTP request; it never coerces values.
    _report_action_source70 = inspect.getsource(CentralBridgeTransport.report_action_result)
    _report_validation_order70 = (
        _report_action_source70.index("if not isinstance(action_id, str)") < _report_action_source70.index("self._next_sequence")
        and _report_action_source70.index("if result is not None and not isinstance(result, dict)") < _report_action_source70.index("self.client.call")
        and "str(action_id)" not in _report_action_source70
        and "str(status)" not in _report_action_source70
    )
    check("TASK 5.14.3.70 action-result reporting validates exact caller types before sequence allocation and network I/O",
          _report_validation_order70)
    class _ReportActionPreflightFake70:
        worker_id = "worker-70"
        def __init__(self):
            self.sequence_calls = 0
            self.network_calls = 0
            self.client = self
        def _next_sequence(self, *args):
            self.sequence_calls += 1
            return 1
        def call(self, *args, **kwargs):
            self.network_calls += 1
            return {"action_id":"action-1", "status":"staged", "idempotent":False}
    _report_bad_input_cases70 = [
        ("account-1", "lease-1", 123, "staged", {}),
        ("account-1", "lease-1", "action-1", 1, {}),
        ("account-1", "lease-1", "action-1", "staged", []),
        ("", "lease-1", "action-1", "staged", {}),
        ("account-1", "", "action-1", "staged", {}),
    ]
    _report_preflight_rejections70 = 0
    for _args70 in _report_bad_input_cases70:
        _fake70 = _ReportActionPreflightFake70()
        try:
            CentralBridgeTransport.report_action_result(_fake70, *_args70)
        except ValueError:
            if _fake70.sequence_calls == 0 and _fake70.network_calls == 0:
                _report_preflight_rejections70 += 1
    check("TASK 5.14.3.70 invalid action-result caller values are rejected before sequence allocation and network I/O",
          _report_preflight_rejections70 == len(_report_bad_input_cases70))
    # TASK 55: independently fence every polled central action to the exact
    # worker/account/lease tuple and reject duplicate or malformed action IDs.
    class _FakeBridgePollClient:
        def __init__(self, actions): self.actions = actions
        def call(self, method, path, timeout=10): return {"actions": self.actions, "server_time": 1700000000.0, "batch_limit": 50}
    _poll_worker, _poll_account, _poll_lease = "worker-poll-test", "account-poll-test", "lease-poll-test"
    _valid_polled_action = {"id":"action-poll-1", "worker_id":_poll_worker,
                            "account_id":_poll_account, "lease_id":_poll_lease, "payload":{},
                            "expires_at":1700000060.0,
                            "payload_sha256":hashlib.sha256(b"{}").hexdigest()}
    _poll_transport = CentralBridgeTransport(_FakeBridgePollClient([dict(_valid_polled_action)]),
                                              _poll_worker, type("S", (), {})())
    _poll_valid = _poll_transport.poll_actions(_poll_account, _poll_lease)
    check("TASK 55 action polling accepts exact worker/account/lease binding",
          len(_poll_valid) == 1 and _poll_valid[0]["id"] == "action-poll-1")
    _expired_poll_rejected = False
    try:
        CentralBridgeTransport(_FakeBridgePollClient([dict(_valid_polled_action, expires_at=1699999999.0)]),
                               _poll_worker, type("S", (), {})()).poll_actions(_poll_account, _poll_lease)
    except RuntimeError as _expiry_exc:
        _expired_poll_rejected = "expired" in str(_expiry_exc)
    check("TASK 66 connector rejects actions expired according to BOT server time", _expired_poll_rejected)
    _missing_expiry_rejected = False
    try:
        _missing_expiry_action = dict(_valid_polled_action)
        _missing_expiry_action.pop("expires_at", None)
        CentralBridgeTransport(_FakeBridgePollClient([_missing_expiry_action]),
                               _poll_worker, type("S", (), {})()).poll_actions(_poll_account, _poll_lease)
    except RuntimeError:
        _missing_expiry_rejected = True
    check("TASK 66 connector rejects actions without a valid expiry", _missing_expiry_rejected)
    _digest_tamper_rejected = False
    _tampered_action = dict(_valid_polled_action, payload={"unexpected": True})
    try:
        CentralBridgeTransport(_FakeBridgePollClient([_tampered_action]), _poll_worker, type("S", (), {})()).poll_actions(_poll_account, _poll_lease)
    except RuntimeError as _digest_exc:
        _digest_tamper_rejected = "digest verification" in str(_digest_exc)
    check("TASK 62 connector rejects action payload altered after BOT intent hashing", _digest_tamper_rejected)
    _missing_digest_rejected = False
    try:
        CentralBridgeTransport(_FakeBridgePollClient([dict(_valid_polled_action, payload_sha256="")]), _poll_worker, type("S", (), {})()).poll_actions(_poll_account, _poll_lease)
    except RuntimeError:
        _missing_digest_rejected = True
    check("TASK 62 connector rejects missing or malformed immutable payload digest", _missing_digest_rejected)
    # TASK 64: local journal fingerprints cover every immutable action identity field.
    _fingerprint_base = {"id":"fingerprint-action", "action_type":"CLOSE_ALL",
                         "account_id":"fingerprint-account", "lease_id":"fingerprint-lease",
                         "idempotency_key":"fingerprint-idem", "expires_at":time.time()+60,
                         "payload":{"symbol":"XAUUSDm"}}
    _fingerprint = central_bridge_action_fingerprint(_fingerprint_base, "fingerprint-worker")
    _fingerprint_variants = [
        (dict(_fingerprint_base, idempotency_key="other-idem"), "fingerprint-worker"),
        (dict(_fingerprint_base, lease_id="other-lease"), "fingerprint-worker"),
        (dict(_fingerprint_base, account_id="other-account"), "fingerprint-worker"),
        (dict(_fingerprint_base, action_type="CLOSE"), "fingerprint-worker"),
        (dict(_fingerprint_base, payload={"symbol":"EURUSD"}), "fingerprint-worker"),
        (dict(_fingerprint_base, expires_at=_fingerprint_base["expires_at"]+1), "fingerprint-worker"),
        (_fingerprint_base, "other-worker"),
        (dict(_fingerprint_base, id="other-action"), "fingerprint-worker"),
    ]
    check("TASK 64 journal fingerprint changes when any immutable action identity field changes",
          bool(re.fullmatch(r"[0-9a-f]{64}", _fingerprint)) and
          all(central_bridge_action_fingerprint(a, w) != _fingerprint for a, w in _fingerprint_variants))
    _invalid_fingerprint_expiry_rejected = False
    try:
        central_bridge_action_fingerprint(dict(_fingerprint_base, expires_at=float("nan")), "fingerprint-worker")
    except ValueError:
        _invalid_fingerprint_expiry_rejected = True
    check("TASK 5.14.3.64 journal fingerprint rejects non-finite expiry and binds valid expiry", _invalid_fingerprint_expiry_rejected and
          central_bridge_action_fingerprint(dict(_fingerprint_base, expires_at=_fingerprint_base["expires_at"]+1), "fingerprint-worker") != _fingerprint)
    _malformed_fingerprint_cases = [
        (dict(_fingerprint_base, id=""), "fingerprint-worker"),
        (dict(_fingerprint_base, action_type="UNKNOWN"), "fingerprint-worker"),
        (dict(_fingerprint_base, account_id=""), "fingerprint-worker"),
        (dict(_fingerprint_base, lease_id=""), "fingerprint-worker"),
        (dict(_fingerprint_base, idempotency_key=""), "fingerprint-worker"),
        (_fingerprint_base, ""),
    ]
    _malformed_fingerprints_rejected = True
    for _bad_fp_action, _bad_fp_worker in _malformed_fingerprint_cases:
        try:
            central_bridge_action_fingerprint(_bad_fp_action, _bad_fp_worker)
            _malformed_fingerprints_rejected = False
            break
        except ValueError:
            pass
    check("TASK 5.14.3.65 journal fingerprint rejects missing or unsupported identity fields",
          _malformed_fingerprints_rejected)
    check("TASK 5.14.3.65 journal fingerprint normalizes action type casing consistently",
          central_bridge_action_fingerprint(dict(_fingerprint_base, action_type="close_all"), "fingerprint-worker") == _fingerprint)
    _poll_rejections = []
    for _bad_action in (
        dict(_valid_polled_action, account_id="another-account"),
        dict(_valid_polled_action, lease_id="another-lease"),
        dict(_valid_polled_action, worker_id="another-worker"),
        dict(_valid_polled_action, id=""),
    ):
        _bad_transport = CentralBridgeTransport(_FakeBridgePollClient([_bad_action]),
                                                 _poll_worker, type("S", (), {})())
        try: _bad_transport.poll_actions(_poll_account, _poll_lease); _poll_rejections.append(False)
        except RuntimeError: _poll_rejections.append(True)
    check("TASK 55 action polling rejects cross-account, cross-lease, cross-worker and missing IDs",
          len(_poll_rejections) == 4 and all(_poll_rejections))
    _dup_transport = CentralBridgeTransport(_FakeBridgePollClient([dict(_valid_polled_action),
                                                                     dict(_valid_polled_action)]),
                                             _poll_worker, type("S", (), {})())
    _duplicate_rejected = False
    try: _dup_transport.poll_actions(_poll_account, _poll_lease)
    except RuntimeError: _duplicate_rejected = True
    check("TASK 55 action polling rejects duplicate action identities", _duplicate_rejected)
    _malformed_transport = CentralBridgeTransport(_FakeBridgePollClient([None]),
                                                   _poll_worker, type("S", (), {})())
    _malformed_rejected = False
    try: _malformed_transport.poll_actions(_poll_account, _poll_lease)
    except RuntimeError: _malformed_rejected = True
    check("TASK 55 action polling rejects non-object action records", _malformed_rejected)
    # TASK 57: validate response-level freshness and bounded-batch metadata.
    _poll_metadata_rejections = []
    for _bad_response in (
        {"actions": [], "server_time": float("nan"), "batch_limit": 50},
        {"actions": [], "server_time": 1700000000.0, "batch_limit": 49},
        {"actions": [], "server_time": "not-a-time", "batch_limit": 50},
        {"actions": [], "server_time": 1700000000.0},
    ):
        _bad_metadata_client = type("C", (), {"call": lambda self, method, path, timeout=10, r=_bad_response: r})()
        _bad_metadata_transport = CentralBridgeTransport(_bad_metadata_client, _poll_worker, type("S", (), {})())
        try: _bad_metadata_transport.poll_actions(_poll_account, _poll_lease); _poll_metadata_rejections.append(False)
        except RuntimeError: _poll_metadata_rejections.append(True)
    check("TASK 57 action polling rejects missing, non-finite or inconsistent response metadata",
          len(_poll_metadata_rejections) == 4 and all(_poll_metadata_rejections))
    _good_metadata_client = type("C", (), {"call": lambda self, method, path, timeout=10: {
        "actions": [], "server_time": 1700000000.0, "batch_limit": 50}})()
    _good_metadata_transport = CentralBridgeTransport(_good_metadata_client, _poll_worker, type("S", (), {})())
    check("TASK 57 action polling accepts valid server-time and batch-limit metadata",
          _good_metadata_transport.poll_actions(_poll_account, _poll_lease) == [])
    # TASK 60: enforce the same per-action payload wire-size bound at both ends.
    _oversized_payload_action = dict(_valid_polled_action, payload={"blob": "x" * 16385})
    _oversized_payload_client = _FakeBridgePollClient([_oversized_payload_action])
    _oversized_payload_transport = CentralBridgeTransport(_oversized_payload_client,
                                                           _poll_worker, type("S", (), {})())
    _oversized_payload_rejected = False
    try: _oversized_payload_transport.poll_actions(_poll_account, _poll_lease)
    except RuntimeError as _payload_exc:
        _oversized_payload_rejected = "16 KiB" in str(_payload_exc)
    check("TASK 60 action polling rejects payloads exceeding the 16 KiB wire limit",
          _oversized_payload_rejected)
    _bounded_payload_action = dict(_valid_polled_action, payload={"symbol": "EURUSD"},
                                   payload_sha256=hashlib.sha256(b'{"symbol":"EURUSD"}').hexdigest())
    _bounded_payload_transport = CentralBridgeTransport(_FakeBridgePollClient([_bounded_payload_action]),
                                                          _poll_worker, type("S", (), {})())
    check("TASK 60 action polling accepts a bounded JSON object payload",
          len(_bounded_payload_transport.poll_actions(_poll_account, _poll_lease)) == 1)
    class _FakeMT5Positions:
        def __init__(self, rows): self.rows = rows
        def positions_get(self): return self.rows
        def last_error(self): return (1, "simulated IPC failure")
    _fake_broker = MT5Broker.__new__(MT5Broker)
    _fake_broker.mt5 = _FakeMT5Positions([
        type("P", (), {"ticket": 11, "identifier": 101, "magic": 9924102, "type": 0, "volume": 0.01,
                       "price_open": 2000.0, "sl": 1998.0, "tp": 2002.0, "profit": 1.0, "swap": 0.0,
                       "time": 1700000000, "price_current": 2001.0, "comment": "EA", "symbol": "XAUUSDm"})(),
        type("P", (), {"ticket": 12, "identifier": 102, "magic": 0, "type": 1, "volume": 0.02,
                       "price_open": 2003.0, "sl": 2005.0, "tp": 2001.0, "profit": -1.0, "swap": 0.0,
                       "time": 1700000001, "price_current": 2004.0, "comment": "manual", "symbol": "EURUSD"})(),
    ])
    _all_positions = _fake_broker.positions_all()
    check("account-wide broker observation includes EA and manual positions", len(_all_positions) == 2 and
          {p["magic"] for p in _all_positions} == {0, 9924102})
    _fake_broker.mt5 = _FakeMT5Positions(None)
    _unknown_positions_rejected = False
    try: _fake_broker.positions_all()
    except ConnectionError: _unknown_positions_rejected = True
    check("account-wide broker observation treats MT5 API failure as UNKNOWN, not flat", _unknown_positions_rejected)
    _valid_position_snapshot = [dict(ticket=11, identifier=101, magic=9924102, side="BUY", symbol="XAUUSDm",
        volume=0.01, price_open=2000.0, price_current=2001.0, sl=1998.0, tp=2002.0,
        profit=1.0, swap=0.0, time=1700000000.0)]
    check("broker reconciliation accepts a complete uniquely identified position snapshot",
          validate_broker_position_snapshot(_valid_position_snapshot))
    _bad_position_snapshot = [dict(_valid_position_snapshot[0], price_open=float("nan"))]
    _bad_position_rejected = False
    try: validate_broker_position_snapshot(_bad_position_snapshot)
    except ValueError: _bad_position_rejected = True
    check("broker reconciliation rejects non-finite position evidence instead of publishing null", _bad_position_rejected)
    _duplicate_position_rejected = False
    try: validate_broker_position_snapshot(_valid_position_snapshot + [dict(_valid_position_snapshot[0])])
    except ValueError: _duplicate_position_rejected = True
    check("broker reconciliation rejects duplicate position identities", _duplicate_position_rejected)
    _valid_deal_snapshot = {"scope":"account_trade_deals", "complete":True, "window_start":1699999900.0,
        "window_end":1700000100.0, "observed_at":1700000100.0, "count":1,
        "deals":[{"deal_ticket":"501", "order_ticket":"401", "position_id":"101", "symbol":"XAUUSDm",
        "magic":9924102, "type":0, "entry":0, "reason":0, "volume":0.01, "price":2000.0,
        "profit":0.0, "commission":0.0, "swap":0.0, "time":1700000000.0}]}
    check("broker reconciliation accepts complete, bounded deal history evidence", validate_broker_deal_snapshot(_valid_deal_snapshot))
    # STEP 10 PART 14: None/malformed close-history responses must never be
    # collapsed into an empty history result.
    class _CloseDealFake:
        def __init__(self, rows): self.rows = rows
        def history_deals_get(self, **kwargs): return self.rows
        def last_error(self): return (-10005, "simulated history IPC timeout")
    _close_probe = MT5Broker.__new__(MT5Broker)
    _close_probe.mt5 = _CloseDealFake(None)
    _close_unknown = False
    try: _close_probe.close_deal(101)
    except ConnectionError: _close_unknown = True
    check("STEP 10 PART 14 MT5 None close-history response raises UNKNOWN", _close_unknown)
    _close_probe.mt5 = _CloseDealFake([])
    check("STEP 10 PART 14 genuine empty close-history response remains no-evidence None", _close_probe.close_deal(101) is None)
    from types import SimpleNamespace as _CloseNS
    _close_rows = [_CloseNS(ticket=501, order=401, position_id=101, symbol="XAUUSDm", type=0, entry=0, time=100.0, price=2000.0, profit=0.0, commission=-0.1, swap=0.0, reason=0),
                   _CloseNS(ticket=502, order=402, position_id=101, symbol="XAUUSDm", type=1, entry=1, time=110.0, price=2001.0, profit=1.0, commission=-0.1, swap=0.0, reason=1)]
    _close_probe.mt5 = _CloseDealFake(_close_rows)
    _close_evidence = _close_probe.close_deal(101)
    check("STEP 10 PART 14 close evidence uses chronological exit deal and aggregates broker P&L",
          bool(_close_evidence and _close_evidence["price"] == 2001.0 and _close_evidence["profit"] == 1.0 and _close_evidence["deal_count"] == 2))
    _close_probe.mt5 = _CloseDealFake([_CloseNS(ticket=0, order=402, position_id=101, symbol="XAUUSDm", type=1, entry=1, time=110.0, price=2001.0, profit=1.0, commission=0.0, swap=0.0, reason=1)])
    _close_malformed = False
    try: _close_probe.close_deal(101)
    except RuntimeError: _close_malformed = True
    check("STEP 10 PART 14 malformed close-deal ticket is rejected", _close_malformed)
    _close_probe.mt5 = _CloseDealFake([_CloseNS(ticket=503, order=403, position_id=999, symbol="XAUUSDm", type=1, entry=1, time=111.0, price=2002.0, profit=1.0, commission=0.0, swap=0.0, reason=1)])
    _wrong_position_rejected = False
    try: _close_probe.close_deal(101)
    except RuntimeError: _wrong_position_rejected = True
    check("STEP 10 PART 15 close history rejects a deal belonging to another position", _wrong_position_rejected)
    _close_probe.mt5 = _CloseDealFake([_CloseNS(ticket=504, order=404, position_id=101, symbol="XAUUSDm", type=2, entry=1, time=112.0, price=2002.0, profit=1.0, commission=0.0, swap=0.0, reason=1)])
    _bad_side_rejected = False
    try: _close_probe.close_deal(101)
    except RuntimeError: _bad_side_rejected = True
    check("STEP 10 PART 15 close history rejects invalid deal side", _bad_side_rejected)
    _close_probe.mt5 = _CloseDealFake([_CloseNS(ticket=505, order=405, position_id=101, symbol="XAUUSDm", type=1, entry=9, time=113.0, price=2002.0, profit=1.0, commission=0.0, swap=0.0, reason=1)])
    _bad_entry_rejected = False
    try: _close_probe.close_deal(101)
    except RuntimeError: _bad_entry_rejected = True
    check("STEP 10 PART 15 close history rejects unsupported entry type", _bad_entry_rejected)
    _incomplete_deal_rejected = False
    try: validate_broker_deal_snapshot(dict(_valid_deal_snapshot, complete=False))
    except ValueError: _incomplete_deal_rejected = True
    check("broker reconciliation rejects incomplete history rather than treating it as no executions", _incomplete_deal_rejected)
    _bad_deal_count_rejected = False
    try: validate_broker_deal_snapshot(dict(_valid_deal_snapshot, count=0))
    except ValueError: _bad_deal_count_rejected = True
    check("broker reconciliation rejects inconsistent deal-history counts", _bad_deal_count_rejected)
    _bad_bridge = dict(_bridge); _bad_bridge["sequence"] = -1
    try: validate_central_bridge_envelope(_bad_bridge); _bad_sequence_rejected = False
    except ValueError: _bad_sequence_rejected = True
    check("central bridge rejects negative sequence", _bad_sequence_rejected)
    _zero_sequence_rejected = False
    try: validate_central_bridge_envelope(dict(_bridge, sequence=0))
    except ValueError: _zero_sequence_rejected = True
    check("TASK 5.14.3.49 connector rejects zero bridge sequence", _zero_sequence_rejected)
    _overflow_sequence_rejected = False
    try: validate_central_bridge_envelope(dict(_bridge, sequence=9223372036854775808))
    except ValueError: _overflow_sequence_rejected = True
    check("TASK 5.14.3.49 connector rejects bridge sequence beyond BIGINT range", _overflow_sequence_rejected)
    _bad_bridge = dict(_bridge); _bad_bridge["message_id"] = "not-a-uuid"
    try: validate_central_bridge_envelope(_bad_bridge); _bad_uuid_rejected = False
    except ValueError: _bad_uuid_rejected = True
    check("central bridge rejects invalid message id", _bad_uuid_rejected)
    _bad_bridge = dict(_bridge); _bad_bridge["payload"] = {"bad": float("inf")}
    try: validate_central_bridge_envelope(_bad_bridge); _bad_finite_rejected = False
    except ValueError: _bad_finite_rejected = True
    check("central bridge rejects non-finite payload", _bad_finite_rejected)
    check("tick batch transport is registered in the bridge protocol", "tick_batch" in CENTRAL_BRIDGE_KINDS)
    _ack_valid = {"accepted":True,"idempotent":False,"message_id":"m1","first_tick_sequence":1,
                  "last_tick_sequence":2,"tick_count":2,"shadow_only":True,"shadow_job_queued":True,
                  "entry_authorized":False,"broker_actions_created":False}
    check("tick acknowledgement validator accepts an exact durable acceptance",
          validate_tick_batch_ack(_ack_valid,"m1",1,2,2))
    _ack_replay = {"accepted":True,"idempotent":True,"message_id":"m1","last_tick_sequence":2}
    check("tick acknowledgement validator accepts an exact idempotent replay",
          validate_tick_batch_ack(_ack_replay,"m1",1,2,2))
    _ack_bad = dict(_ack_valid, message_id="other")
    try: validate_tick_batch_ack(_ack_bad,"m1",1,2,2); _ack_identity_rejected=False
    except RuntimeError: _ack_identity_rejected=True
    check("tick acknowledgement validator rejects a mismatched message identity", _ack_identity_rejected)
    _ack_bad = dict(_ack_valid, last_tick_sequence=99)
    try: validate_tick_batch_ack(_ack_bad,"m1",1,2,2); _ack_sequence_rejected=False
    except RuntimeError: _ack_sequence_rejected=True
    check("tick acknowledgement validator rejects a mismatched sequence", _ack_sequence_rejected)
    _ack_bad = dict(_ack_valid, shadow_job_queued=False)
    try: validate_tick_batch_ack(_ack_bad,"m1",1,2,2); _ack_queue_rejected=False
    except RuntimeError: _ack_queue_rejected=True
    check("tick acknowledgement validator rejects missing durable shadow-job confirmation", _ack_queue_rejected)
    class _FakeTickApi:
        def __init__(self): self.calls=[]
        def call(self, method, path, body, timeout=0):
            self.calls.append((method,path,body,timeout))
            ticks = body["payload"]["ticks"]
            return {"accepted":True,"idempotent":False,"message_id":body["message_id"],
                    "first_tick_sequence":ticks[0]["tick_sequence"],
                    "last_tick_sequence":ticks[-1]["tick_sequence"],"tick_count":len(ticks),
                    "shadow_only":True,"shadow_job_queued":True,
                    "entry_authorized":False,"broker_actions_created":False}
    _tick_api = _FakeTickApi()
    _tick_transport = CentralBridgeTransport(_tick_api,"worker-tick",StateStore(os.path.join(tempfile.mkdtemp(prefix="gs-tick-api-"),"api.db")))
    _transport_tick = {"tick_sequence":1,"ts":1700000000.0,"bid":2000.0,"ask":2000.1,
                       "minute_utc":28333333,"minute_open":1999.9}
    _tick_transport.send_tick_batch("acct-api","lease-api",{"symbol":"XAUUSDm","stream_id":"stream-api","ticks":[_transport_tick]},"11111111-1111-4111-8111-111111111111")
    check("tick batch transport uses authenticated BOT tick-ingestion route", bool(_tick_api.calls) and
          _tick_api.calls[0][0]=="POST" and _tick_api.calls[0][1]=="/api/v1/workers/bridge/ticks" and
          _tick_api.calls[0][2]["kind"]=="tick_batch")
    _tick_root = tempfile.mkdtemp(prefix="gs-tick-publisher-")
    _tick_store = StateStore(os.path.join(_tick_root,"ticks.db"))
    class _FakeTickBridge:
        def __init__(self): self.sent=[]
        def send_tick_batch(self, account_id, lease_id, payload, message_id):
            self.sent.append((account_id,lease_id,payload,message_id))
            ticks = payload["ticks"]
            return {"accepted":True,"idempotent":False,"message_id":message_id,
                    "first_tick_sequence":ticks[0]["tick_sequence"],
                    "last_tick_sequence":ticks[-1]["tick_sequence"],"tick_count":len(ticks),
                    "shadow_only":True,"shadow_job_queued":True,
                    "entry_authorized":False,"broker_actions_created":False}
    _fake_tick_bridge = _FakeTickBridge()
    _pub = CentralTickPublisher(_fake_tick_bridge,_tick_store,"acct-tick","lease-tick","XAUUSDm")
    class _FakeTickEngine:
        ticks=collections.deque([{"ts":1700000040.1,"bid":2000.0,"ask":2000.1}],maxlen=20)
        _entry_minute_utc=1700000040//60
        entry_candle_open=1999.9
    _captured = _pub.capture(_FakeTickEngine())
    _duplicate = not _pub.capture(_FakeTickEngine())
    _captured_payload = json.loads(_tick_store.c.execute("SELECT tick_json FROM central_tick_outbox ORDER BY tick_sequence DESC LIMIT 1").fetchone()[0])
    _local_shadow_ok = (_captured_payload.get("local_shadow", {}).get("signal") in ("BUY", "SELL") and
                        _captured_payload.get("local_shadow", {}).get("tick_window_count") == 1 and
                        abs(_captured_payload.get("local_shadow", {}).get("minute_open", 0)-1999.9) < 1e-9)
    _pub_health = _pub.health_snapshot()
    check("tick publisher health reports durable outbox backlog and stream identity",
          _pub_health["stream_id"]==_pub.stream_id and _pub_health["outbox_count"]==1 and
          _pub_health["last_captured_sequence"]==1 and _pub_health["last_capture_at"] is not None)
    _flushed = _pub.flush_once()
    _ack_health = _pub.health_snapshot()
    check("tick publisher persists acknowledgement time and sequence after server acceptance",
          _pub.last_acked_sequence==1 and _pub.last_ack_at is not None and _ack_health["outbox_count"]==0)
    check("tick publisher captures exact engine observation once", _captured and _duplicate)
    check("tick publisher attaches local shadow for the same sequence and minute anchor", _local_shadow_ok)
    check("tick publisher sends lease-bound ordered batch and clears only after acknowledgement",
          _flushed and len(_fake_tick_bridge.sent)==1 and _fake_tick_bridge.sent[0][2]["ticks"][0]["tick_sequence"]==1)
    _FakeTickEngine.ticks=collections.deque([{"ts":1700000040.2,"bid":2000.1,"ask":2000.2}],maxlen=20)
    _pub.capture(_FakeTickEngine())
    class _FailTickBridge:
        def send_tick_batch(self,*a,**k): raise TimeoutError("simulated timeout")
    _pub.bridge=_FailTickBridge()
    _retry_retained = (not _pub.flush_once() and _tick_store.c.execute("SELECT COUNT(*) FROM central_tick_outbox").fetchone()[0] == 1)
    check("tick publisher retains unacknowledged ticks after network timeout", _retry_retained)
    class _MalformedAckBridge:
        def send_tick_batch(self,*a,**k):
            return {"accepted":True,"message_id":"wrong-message","last_tick_sequence":2}
    _pub.bridge=_MalformedAckBridge()
    _malformed_ack_retained = (not _pub.flush_once() and
        _tick_store.c.execute("SELECT COUNT(*) FROM central_tick_outbox").fetchone()[0] == 1)
    check("tick publisher retains durable rows when acknowledgement identity is malformed", _malformed_ack_retained)
    _tick_store.c.close(); shutil.rmtree(_tick_root,ignore_errors=True)
    check("live bridge constants are bound from the BOT engine", MAGIC == _bot_engine.MAGIC and POLL_DELAY == _bot_engine.POLL_DELAY and HEARTBEAT_SECONDS >= 1.0)
    # A blocked position-manager thread must never be mistaken for a clean stop:
    # AccountRunner defers MT5 shutdown until its isolated process can exit.
    class _StuckManagerThread:
        def __init__(self): self.alive, self.join_timeouts = True, []
        def is_alive(self): return self.alive
        def join(self, timeout=None): self.join_timeouts.append(timeout)
    _stop_root = tempfile.mkdtemp(prefix="gs-stop-fence-")
    _stop_engine = AccountEngine(SimBroker(), StateStore(os.path.join(_stop_root, "state.db")),
                                 "stop-fence", "demo", "BOSSMODE98", {"async_management": False})
    _stuck_manager = _StuckManagerThread()
    _stop_engine._management_thread = _stuck_manager
    _stop_deferred = (_stop_engine.stop() is False and _stop_engine._management_thread is _stuck_manager
                      and bool(_stuck_manager.join_timeouts))
    _stuck_manager.alive = False
    _stop_completed = (_stop_engine.stop() is True and _stop_engine._management_thread is None)
    check("MT5 shutdown is deferred while position-management thread is still active", _stop_deferred)
    check("MT5 shutdown becomes eligible after position-management thread stops", _stop_completed)
    shutil.rmtree(_stop_root, ignore_errors=True)
    _permission_root = tempfile.mkdtemp(prefix="gs-private-permissions-")
    _permission_file = os.path.join(_permission_root, "secret.bin")
    with open(_permission_file, "wb") as _permission_stream: _permission_stream.write(b"protected")
    _old_permission_platform = platform.system
    _old_permission_chmod = os.chmod
    _requested_permission_modes = []
    def _record_permission_chmod(_path, _mode, *args, **kwargs):
        _requested_permission_modes.append((os.path.abspath(_path), int(_mode) & 0o777))
        return _old_permission_chmod(_path, _mode, *args, **kwargs)
    try:
        # Exercise the POSIX branch on every CI host. Windows exposes only a
        # read-only chmod flag, so stat() cannot validate POSIX mode bits there.
        platform.system = lambda: "Linux"
        os.chmod = _record_permission_chmod
        secure_local_path(_permission_root, is_dir=True)
        secure_local_path(_permission_file, is_dir=False)
    finally:
        os.chmod = _old_permission_chmod
        platform.system = _old_permission_platform
    _permission_requests = dict(_requested_permission_modes)
    check("local connector data directory requests owner-only POSIX mode 0700",
          _permission_requests.get(os.path.abspath(_permission_root)) == 0o700)
    check("local connector secret files request owner-only POSIX mode 0600",
          _permission_requests.get(os.path.abspath(_permission_file)) == 0o600)
    _atomic_target = os.path.join(_permission_root, "upgrade-state.json")
    # Test the platform's real atomic-write security path. The POSIX permission
    # test above deliberately mocks platform.system(), but atomic_write uses
    # os.name to select fchmod versus inherited Windows ACLs. Mocking only
    # platform.system() here created a false POSIX expectation on Windows:
    # os.name remained "nt", so the POSIX chmod branch correctly did not run.
    # On Windows, secure the parent with the real current-user/SYSTEM ACL before
    # writing; the temporary file and its atomic replacement inherit that ACL.
    if os.name == "nt":
        secure_local_path(_permission_root, is_dir=True)
    atomic_write(_atomic_target, b'{"generation":1}')
    _atomic_first_mode = os.stat(_atomic_target).st_mode & 0o777
    atomic_write(_atomic_target, b'{"generation":2}')
    _atomic_second_mode = os.stat(_atomic_target).st_mode & 0o777
    _atomic_permissions_ok = (os.name == "nt" or
                              (_atomic_first_mode == 0o600 and _atomic_second_mode == 0o600))
    check("atomic upgrade-state replacement keeps complete new data and owner-only permissions",
          open(_atomic_target, "rb").read() == b'{"generation":2}' and _atomic_permissions_ok)
    check("atomic replacement leaves no abandoned temporary file",
          not any(name.startswith("upgrade-state.json.tmp-") for name in os.listdir(_permission_root)))
    shutil.rmtree(_permission_root, ignore_errors=True)
    _redaction_cases = (
        'password="phrase with spaces"' ,
        "'api_key': 'key with spaces'",
        'Authorization: Bearer abc.def.ghi',
        'enrollment_key=owner-secret-value',
        'refresh_token: refresh-secret-value',
    )
    _redaction_output = " | ".join(_safe_diagnostic(x) for x in _redaction_cases)
    check("connector diagnostics redact quoted credentials, API keys, bearer tokens and enrollment keys",
          all(secret not in _redaction_output for secret in (
              "phrase with spaces", "key with spaces", "abc.def.ghi", "owner-secret-value", "refresh-secret-value")))
    _url_secret_cases = (
        "https://example.invalid/hook?token=url-secret-123&mode=health",
        "https://example.invalid/?access_token=access-secret-456#section",
        "https://example.invalid/?client_secret=client-secret-789&safe=yes",
    )
    _url_redacted = [_safe_diagnostic(item) for item in _url_secret_cases]
    check("connector diagnostics redact secret-bearing URL query parameters while preserving safe parameters",
          all(secret not in " ".join(_url_redacted) for secret in
              ("url-secret-123", "access-secret-456", "client-secret-789")) and
          "mode=health" in _url_redacted[0] and "safe=yes" in _url_redacted[2])
    _log_redaction_record = logging.LogRecord("x", 20, "", 0,
        'authorization="Bearer private-token-value" password="phrase with spaces"', (), None)
    Redactor().filter(_log_redaction_record)
    check("connector log filter redacts quoted credential values before handlers write them",
          "private-token-value" not in _log_redaction_record.msg and "phrase with spaces" not in _log_redaction_record.msg)
    check("startup diagnostics redact secrets and remain available before GUI startup",
          "[REDACTED]" in _safe_diagnostic("token=private-value") and callable(_startup_error_dialog))
    check("Windows logon startup launches the unified desktop owner in background mode",
          _startup_command().rstrip().endswith("background"))
    _preflight_root = tempfile.mkdtemp(prefix="gs-mt5-preflight-")
    _fake_terminal = os.path.join(_preflight_root, "terminal64.exe")
    with open(_fake_terminal, "wb") as _f: _f.write(b"test-terminal-binary")
    _preflight_good = inspect_mt5_environment(
        system="Windows", machine="AMD64", python_bits=64,
        terminal_paths=[_fake_terminal], package_loader=lambda: object())
    _preflight_no_terminal = inspect_mt5_environment(
        system="Windows", machine="AMD64", python_bits=64,
        terminal_paths=[], package_loader=lambda: object())
    _preflight_no_package = inspect_mt5_environment(
        system="Windows", machine="AMD64", python_bits=64,
        terminal_paths=[_fake_terminal], package_loader=lambda: (_ for _ in ()).throw(ImportError("missing")))
    _preflight_non_windows = inspect_mt5_environment(
        system="Linux", machine="x86_64", python_bits=64,
        terminal_paths=[_fake_terminal], package_loader=lambda: object())
    check("MT5 preflight requires 64-bit Windows, terminal executable and Python package",
          _preflight_good["ready_for_account_initialization"] and
          not _preflight_no_terminal["ready_for_account_initialization"] and
          not _preflight_no_package["ready_for_account_initialization"] and
          not _preflight_non_windows["ready_for_account_initialization"])
    check("MT5 installation preflight never claims broker login or trade readiness",
          _preflight_good["broker_login_verified"] is False and _preflight_good["broker_trade_ready"] is False)
    shutil.rmtree(_preflight_root, ignore_errors=True)
    _startup_test_command = subprocess.list2cmdline([r"C:\Program Files\Gold Scalper AI\GoldScalperAI_Connector.exe", "run"])
    _startup_test_vbs = _startup_vbs_contents(_startup_test_command)
    check("Windows startup fallback safely quotes executable paths with spaces",
          'GoldScalperAI_Connector.exe' in _startup_test_vbs and 'gsShell.Run ' in _startup_test_vbs and _startup_test_vbs.endswith("\r\n"))
    check("Windows startup fallback uses a per-user Startup folder, not an elevated service",
          os.path.join("Microsoft", "Windows", "Start Menu", "Programs", "Startup", "GoldScalperAI.vbs") in _startup_folder_script_path())
    check("remote BOT fallback is opt-in and requires an immutable commit URL",
          not BOT_ENGINE_SOURCE_URL or _is_immutable_engine_url(BOT_ENGINE_SOURCE_URL))
    check("moving BOT main-branch URLs are rejected for fallback",
          not _is_immutable_engine_url("https://raw.githubusercontent.com/example/repo/main/GoldScalperAI_BOT.py"))
    check("BOT engine source is accepted by protocol rather than exact version/hash",
          _valid_engine_source(open(_BOT_ENGINE_PATH, "r", encoding="utf-8").read(), _BOT_ENGINE_PATH))
    _canonical_bot_path = os.path.join(_BUNDLE_ROOT, "GoldScalperAI_BOT.py")
    check("CI canonical GoldScalperAI_BOT.py takes priority over stale generic BOT files",
          bool(_engine_override) or not os.path.isfile(_canonical_bot_path) or
          os.path.abspath(_BOT_ENGINE_PATH) == os.path.abspath(_canonical_bot_path))
    try:
        with open(_BOT_ENGINE_PATH, "rb") as _engine_file:
            _loaded_engine_sha256 = hashlib.sha256(_engine_file.read()).hexdigest()
        print("BOT_ENGINE_SELECTED=%s" % os.path.basename(_BOT_ENGINE_PATH))
        print("BOT_ENGINE_VERSION=%s" % str(getattr(_bot_engine, "VERSION", "unknown")))
        print("BOT_ENGINE_SHA256=%s" % _loaded_engine_sha256)
    except Exception as _engine_diag_exc:
        print("BOT_ENGINE_DIAGNOSTIC_ERROR=%s" % _safe_diagnostic(_engine_diag_exc, 200))
    _duplicate_json_rejected = False
    try:
        strict_json_loads('{"mode":"demo","mode":"live"}')
    except ValueError:
        _duplicate_json_rejected = True
    check("connector strict JSON decoder rejects duplicate keys", _duplicate_json_rejected)
    _constant_json_rejected = False
    try:
        strict_json_loads('{"value":Infinity}')
    except ValueError:
        _constant_json_rejected = True
    check("connector strict JSON decoder rejects non-standard constants", _constant_json_rejected)
    _oversized_json_rejected = False
    try:
        strict_json_loads('{"payload":"' + ('x' * 65536) + '"}')
    except ValueError:
        _oversized_json_rejected = True
    check("connector strict JSON decoder rejects input over 64 KiB before parsing", _oversized_json_rejected)
    _url_checks = (
        validate_backend_base_url("https://gold.example") == "https://gold.example"
        and validate_backend_base_url("http://localhost:5000", allow_http=False) == "http://localhost:5000"
    )
    _bad_urls_rejected = True
    for _bad_url in (
        "http://example.com", "https://user:pass@example.com", "https://example.com/?token=x",
        "https://example.com/#fragment", "https://example.com/api", "https://example.com:99999",
        "ftp://example.com", "https:///missing-host",
    ):
        try:
            validate_backend_base_url(_bad_url, allow_http=False)
            _bad_urls_rejected = False
        except ValueError:
            pass
    check("backend URL accepts HTTPS and explicit localhost HTTP only", _url_checks)
    check("backend URL rejects credentials, paths, query, fragment and malformed origins", _bad_urls_rejected)
    class _FakeBoundedResponse:
        def __init__(self, chunks, headers=None, status_code=200):
            self._chunks = chunks; self.headers = headers or {}; self.closed = False
            self.status_code = status_code
        def iter_content(self, chunk_size=16384):
            yield from self._chunks
        def close(self):
            self.closed = True
    _redirect_response = _FakeBoundedResponse([], {"Location": "https://unexpected.example/config"}, status_code=302)
    _redirect_rejected = False
    try:
        _reject_engine_config_redirect(_redirect_response)
    except ValueError:
        _redirect_rejected = _redirect_response.closed
    check("engine config rejects redirects and closes the response", _redirect_rejected)
    _api_redirect_response = _FakeBoundedResponse([], {"Location": "https://unexpected.example/api"}, status_code=307)
    _api_redirect_rejected = False
    try:
        _reject_api_redirect(_api_redirect_response)
    except ValueError:
        _api_redirect_rejected = _api_redirect_response.closed
    check("all authenticated BOT API responses reject redirects and close the response", _api_redirect_rejected)
    _api_status_200 = _FakeBoundedResponse([], status_code=200)
    _api_status_401 = _FakeBoundedResponse([], status_code=401)
    _api_status_204 = _FakeBoundedResponse([], status_code=204)
    _api_status_202 = _FakeBoundedResponse([], status_code=202)
    _api_status_checks = _validate_api_success_status(_api_status_200) and _validate_api_success_status(_api_status_401)
    _api_nonstandard_success_rejected = True
    for _status_response in (_api_status_204, _api_status_202):
        try:
            _validate_api_success_status(_status_response)
            _api_nonstandard_success_rejected = False
        except ValueError:
            _api_nonstandard_success_rejected = _api_nonstandard_success_rejected and _status_response.closed
    check("BOT API accepts HTTP 200 and structured error statuses while rejecting empty/nonstandard 2xx responses", _api_status_checks and _api_nonstandard_success_rejected)
    _api_path_valid = (_validate_backend_api_path("/api/v1/test") == "/api/v1/test"
                       and _validate_backend_api_path("/api/v1/workers/bridge/actions?limit=10") == "/api/v1/workers/bridge/actions?limit=10")
    _api_path_invalid = True
    for _bad_path in ("https://evil.example/api/v1/test", "//evil.example/api/v1/test",
                      "api/v1/test", "/api/v1/test#fragment", "/api/v1/test\\evil",
                      "/api/v1/test\r\nX-Evil: yes", "/api/v1/%2fadmin",
                      "/api/v1/%5cadmin", "/api/v1/%00admin", "/api/v1/%2e%2e/admin",
                      "/api/v1/%GG", "", None):
        try:
            _validate_backend_api_path(_bad_path)
            _api_path_invalid = False
        except (TypeError, ValueError):
            pass
    check("BOT API paths reject host overrides, fragments, malformed escapes, encoded separators/control characters, and dot segments", _api_path_valid and _api_path_invalid)
    _timeout_valid = (_normalize_backend_timeout(15) == (5, 15.0)
                      and _normalize_backend_timeout((4, 6)) == (4.0, 6.0))
    _timeout_invalid = True
    for _bad_timeout in (0, -1, True, float("nan"), float("inf"), (1,), (1, 0), (1, float("inf")), "5"):
        try:
            _normalize_backend_timeout(_bad_timeout)
            _timeout_invalid = False
        except (TypeError, ValueError):
            pass
    check("BOT API timeout validation accepts positive scalar/pair values and rejects invalid values", _timeout_valid and _timeout_invalid)
    class _FakeCallResponse:
        def __init__(self, status=200, payload=None, json_error=False):
            self.status_code = status; self._payload = payload or {"ok": True}
            self._json_error = json_error; self.text = "not-json"; self.headers = {}; self.closed = False
        def json(self):
            if self._json_error: raise ValueError("invalid JSON")
            return self._payload
        def iter_content(self, chunk_size=16384):
            raw = self.text.encode("utf-8") if self._json_error else json.dumps(self._payload).encode("utf-8")
            for offset in range(0, len(raw), chunk_size):
                yield raw[offset:offset + chunk_size]
        def close(self): self.closed = True
    class _FakeCallSession:
        def __init__(self, response): self.response = response
        def request(self, *args, **kwargs): return self.response
    def _make_fake_backend(response):
        _client = BackendClient.__new__(BackendClient)
        _client.url = _DEFAULT_BOT_URLS[0]; _client.urls = [_DEFAULT_BOT_URLS[0]]
        _client.expected_wave = 1; _client._paired_bot_url = _DEFAULT_BOT_URLS[0]
        _client._wave_identity_verified = True
        _client._authority_probe = lambda: {"active_wave": 1, "epoch": 0, "state": "ACTIVE", "routing_allowed": True,
                                             "bot_service_id": "BOT1", "bot_base_url": _DEFAULT_BOT_URLS[0]}
        _client.token = "test-token"; _client._requests = ensure_package("requests", "requests")
        _client.s = _FakeCallSession(response); _client._request_lock = threading.RLock()
        return _client
    class _TrackingCallSession(_FakeCallSession):
        def __init__(self, response):
            super().__init__(response); self.called = False
        def request(self, *args, **kwargs):
            self.called = True
            return self.response
    _invalid_path_response = _FakeCallResponse(payload={"ok": True})
    _invalid_path_client = _make_fake_backend(_invalid_path_response)
    _invalid_path_session = _TrackingCallSession(_invalid_path_response)
    _invalid_path_client.s = _invalid_path_session
    _invalid_path_rejected_preflight = False
    try:
        _invalid_path_client.call("GET", "https://evil.example/api/v1/test")
    except ValueError:
        _invalid_path_rejected_preflight = not _invalid_path_session.called
    check("BackendClient rejects absolute API URLs before any network request", _invalid_path_rejected_preflight)
    class _FakeTimeoutSession(_FakeCallSession):
        def __init__(self, response):
            super().__init__(response); self.kwargs = None
        def request(self, *args, **kwargs):
            self.kwargs = kwargs
            return self.response
    _timeout_response = _FakeCallResponse(payload={"ok": True})
    _timeout_client = _make_fake_backend(_timeout_response)
    _timeout_session = _FakeTimeoutSession(_timeout_response)
    _timeout_client.s = _timeout_session
    _timeout_client.call("GET", "/api/v1/test", timeout=(4, 6))
    check("BackendClient passes validated connect/read timeout pair to requests", _timeout_session.kwargs.get("timeout") == (4.0, 6.0))
    _expected_bot_pool = [
        "https://gold-trading-bot-1-15n5.onrender.com",
        "https://gold-trading-bot-1h2n.onrender.com",
        "https://gold-trading-bot-lrqo.onrender.com",
    ]
    check("connector embeds three fixed WEB/BOT pair mappings",
          tuple(BOT_URLS) == tuple(_expected_bot_pool)
          and len(_DEFAULT_WEB_API_URLS) == 3 and len(_DEFAULT_BOT_URLS) == 3)
    class _SingleOriginCallSession:
        def __init__(self, response=None, error=None):
            self.response, self.error, self.calls = response, error, []
        def request(self, method, url, **kwargs):
            self.calls.append(url)
            if self.error is not None:
                raise self.error
            return self.response
    _multi_origin_client = _make_fake_backend(_FakeCallResponse(payload={"must_not_route": True}))
    _multi_origin_client.urls = ["https://bot.example", "https://bot-secondary.example"]
    _multi_origin_session = _SingleOriginCallSession(response=_FakeCallResponse(payload={"unexpected": True}))
    _multi_origin_client.s = _multi_origin_session
    _multi_origin_rejected = False
    try:
        _multi_origin_client.call("GET", "/api/v1/test")
    except RuntimeError as exc:
        _multi_origin_rejected = "endpoint changed" in str(exc) or "cross-wave" in str(exc)
    check("BackendClient rejects mutated or multi-origin BOT endpoint pools before network access",
          _multi_origin_rejected and not _multi_origin_session.calls)
    _single_origin_client = _make_fake_backend(_FakeCallResponse(payload={"same_origin_only": True}))
    _single_origin_session = _SingleOriginCallSession(
        error=_single_origin_client._requests.exceptions.ConnectTimeout("connect timed out"))
    _single_origin_client.s = _single_origin_session
    _single_origin_no_fallback = False
    try:
        _single_origin_client.call("POST", "/api/v1/workers/register", {"stable": True})
    except _single_origin_client._requests.exceptions.ConnectTimeout:
        _single_origin_no_fallback = len(_single_origin_session.calls) == 1 and _single_origin_session.calls[0].startswith(_DEFAULT_BOT_URLS[0])
    check("BackendClient never falls back to another BOT after a connection failure",
          _single_origin_no_fallback)
    _unsafe_client = _make_fake_backend(_FakeCallResponse(payload={"must_not_replay": True}))
    _unsafe_session = _SingleOriginCallSession(
        error=_unsafe_client._requests.exceptions.ReadTimeout("response read timed out"))
    _unsafe_client.s = _unsafe_session
    _unsafe_not_replayed = False
    try:
        _unsafe_client.call("POST", "/api/v1/workers/commands/ack", {"command_id": "x"})
    except _unsafe_client._requests.exceptions.ReadTimeout:
        _unsafe_not_replayed = len(_unsafe_session.calls) == 1
    check("BackendClient never replays a possibly processed state-changing request after a read timeout",
          _unsafe_not_replayed)
    _suspended_client = _make_fake_backend(_FakeCallResponse(status=503, payload={"error": "service unavailable"}))
    _suspended_session = _FakeCallSession(_FakeCallResponse(status=503, payload={"error": "service unavailable"}))
    _suspended_client.s = _suspended_session
    try:
        _suspended_client.call("POST", "/api/v1/workers/heartbeat", {"heartbeat": True})
    except ApiError as _suspended_error:
        _suspended_503_recorded = _suspended_error.status == 503
    else:
        _suspended_503_recorded = False
    _suspended_next = _FakeCallResponse(payload={"accepted": True})
    _suspended_session = _TrackingCallSession(_suspended_next)
    _suspended_client.s = _suspended_session
    _suspended_retry_result = _suspended_client.call("GET", "/api/v1/test")
    check("BackendClient retries a later operation only against the same paired BOT after HTTP 503",
          _suspended_503_recorded and _suspended_session.called
          and _suspended_client.url == _DEFAULT_BOT_URLS[0]
          and _suspended_retry_result == {"accepted": True})
    _close_success = _FakeCallResponse(payload={"result": "ok"})
    _close_success_result = _make_fake_backend(_close_success).call("GET", "/api/v1/test")
    check("BackendClient closes successful ordinary API responses", _close_success_result == {"result": "ok"} and _close_success.closed)
    _close_error = _FakeCallResponse(status=401, payload={"error": "unauthorized"})
    _close_error_closed = False
    try: _make_fake_backend(_close_error).call("GET", "/api/v1/test")
    except ApiError: _close_error_closed = _close_error.closed
    check("BackendClient closes responses after structured HTTP API errors", _close_error_closed)
    _close_decode = _FakeCallResponse(json_error=True)
    _close_decode_result = _make_fake_backend(_close_decode).call("GET", "/api/v1/test")
    check("BackendClient closes responses after JSON decode fallback", _close_decode_result == {"raw": "not-json"} and _close_decode.closed)
    _oversized_api_response = _FakeCallResponse(payload={"data": "x" * (BACKEND_API_MAX_RESPONSE_BYTES + 1)})
    _oversized_api_rejected = False
    try:
        _make_fake_backend(_oversized_api_response).call("GET", "/api/v1/test")
    except ValueError:
        _oversized_api_rejected = _oversized_api_response.closed
    check("BackendClient bounds ordinary API response bodies and closes oversized responses", _oversized_api_rejected)
    _engine_status_202 = _FakeBoundedResponse([], {"Content-Type": "application/json"}, status_code=202)
    _engine_status_204 = _FakeBoundedResponse([], {"Content-Type": "application/json"}, status_code=204)
    _engine_status_rejected = True
    for _status_response in (_engine_status_202, _engine_status_204):
        try:
            _validate_api_success_status(_status_response)
            _engine_status_rejected = False
        except ValueError:
            _engine_status_rejected = _engine_status_rejected and _status_response.closed
    check("engine config also rejects non-200 success statuses and closes responses", _engine_status_rejected)
    _json_type_response = _FakeBoundedResponse([], {"Content-Type": "application/json; charset=utf-8"})
    _vendor_json_response = _FakeBoundedResponse([], {"Content-Type": "application/vnd.goldscalper.config+json"})
    _html_type_response = _FakeBoundedResponse([], {"Content-Type": "text/html; charset=utf-8"})
    _missing_type_response = _FakeBoundedResponse([], {})
    _json_type_ok = _validate_engine_config_content_type(_json_type_response)
    _vendor_json_ok = _validate_engine_config_content_type(_vendor_json_response)
    _html_type_rejected = False
    try:
        _validate_engine_config_content_type(_html_type_response)
    except ValueError:
        _html_type_rejected = _html_type_response.closed
    _missing_type_rejected = False
    try:
        _validate_engine_config_content_type(_missing_type_response)
    except ValueError:
        _missing_type_rejected = _missing_type_response.closed
    check("engine config accepts standard and vendor JSON media types", _json_type_ok and _vendor_json_ok)
    check("engine config rejects HTML responses and closes the response", _html_type_rejected)
    check("engine config rejects missing Content-Type and closes the response", _missing_type_rejected)
    _bounded_ok_response = _FakeBoundedResponse([b'{"ok":', b'true}'], {"Content-Length": "10"})
    _bounded_ok_body = _read_bounded_response(_bounded_ok_response)
    check("engine config HTTP body is streamed and response is closed", _bounded_ok_body == b'{"ok":true}' and _bounded_ok_response.closed)
    _bounded_oversize_response = _FakeBoundedResponse([b'x' * 40000, b'y' * 30000])
    _bounded_oversize_rejected = False
    try:
        _read_bounded_response(_bounded_oversize_response)
    except ValueError:
        _bounded_oversize_rejected = True
    check("engine config HTTP stream stops above 64 KiB after decompression", _bounded_oversize_rejected and _bounded_oversize_response.closed)
    _bounded_header_response = _FakeBoundedResponse([], {"Content-Length": "70000"})
    _bounded_header_rejected = False
    try:
        _read_bounded_response(_bounded_header_response)
    except ValueError:
        _bounded_header_rejected = True
    check("engine config rejects oversized Content-Length before reading body", _bounded_header_rejected and _bounded_header_response.closed)
    _contract_good = {"bot_version": "5.9.1", "connector_engine_protocol": BOT_ENGINE_PROTOCOL_REQUIRED,
                      "config_schema": BACKEND_CONFIG_SCHEMA_REQUIRED,
                      "capabilities": sorted(REQUIRED_BACKEND_CAPABILITIES)}
    _contract_good["hash"] = _backend_config_fingerprint(_contract_good)
    _oversized_cfg_rejected = False
    try:
        _backend_config_fingerprint({"blob": "x" * 65537})
    except RuntimeError:
        _oversized_cfg_rejected = True
    check("backend config rejects payloads over 64 KiB", _oversized_cfg_rejected)
    _deep_cfg_rejected = False
    try:
        _deep = {}; _cursor = _deep
        for _ in range(14): _cursor["nested"] = {}; _cursor = _cursor["nested"]
        _backend_config_fingerprint(_deep)
    except RuntimeError:
        _deep_cfg_rejected = True
    check("backend config rejects excessive nesting", _deep_cfg_rejected)
    check("different BOT release accepted by protocol and capability contract",
          validate_backend_contract(_contract_good))
    _duplicate_caps = dict(_contract_good, capabilities=list(_contract_good["capabilities"]) + [_contract_good["capabilities"][0]])
    _duplicate_caps_rejected = False
    try:
        validate_backend_contract(_duplicate_caps)
    except RuntimeError:
        _duplicate_caps_rejected = True
    check("backend config rejects duplicate capability declarations", _duplicate_caps_rejected)
    _nonstring_caps = dict(_contract_good, capabilities=list(_contract_good["capabilities"]) + [7])
    _nonstring_caps_rejected = False
    try:
        validate_backend_contract(_nonstring_caps)
    except RuntimeError:
        _nonstring_caps_rejected = True
    check("backend config rejects non-string capability declarations", _nonstring_caps_rejected)
    _long_hash_contract = dict(_contract_good, hash="a" * 64)
    _long_hash_rejected = False
    try:
        validate_backend_contract(_long_hash_contract)
    except RuntimeError:
        _long_hash_rejected = True
    check("backend config enforces the exact 16-character fingerprint format", _long_hash_rejected)
    _tampered_contract = dict(_contract_good, capabilities=list(_contract_good["capabilities"]) + ["unexpected_mutation"])
    _fingerprint_tamper_rejected = False
    try:
        validate_backend_contract(_tampered_contract)
    except RuntimeError:
        _fingerprint_tamper_rejected = True
    check("backend config content tampering is rejected by fingerprint validation", _fingerprint_tamper_rejected)
    _reordered_contract = dict(reversed(list(_contract_good.items())))
    check("backend config fingerprint is stable across JSON object key order",
          validate_backend_contract(_reordered_contract))
    _nonfinite_contract = dict(_contract_good, extra_value=float("nan"))
    _nonfinite_rejected = False
    try:
        validate_backend_contract(_nonfinite_contract)
    except RuntimeError:
        _nonfinite_rejected = True
    check("backend config rejects non-finite JSON numeric values", _nonfinite_rejected)
    _legacy_contract = {"bot_version": "5.9.0", "version": 1,
                       "connector_engine_protocol": BOT_ENGINE_PROTOCOL_REQUIRED,
                       "hash": "0123456789abcdef"}
    _legacy_contract_rejected = False
    try:
        validate_backend_contract(_legacy_contract)
    except RuntimeError:
        _legacy_contract_rejected = True
    check("legacy BOT without heartbeat-ack-v2 capability is rejected before going online",
          _legacy_contract_rejected)
    _contract_rejected = False
    try:
        validate_backend_contract(dict(_contract_good, capabilities=["worker_register_v1"]))
    except RuntimeError:
        _contract_rejected = True
    check("backend missing required capability is rejected safely", _contract_rejected)
    _protocol_rejected = False
    try:
        validate_backend_contract(dict(_contract_good, connector_engine_protocol=99))
    except RuntimeError:
        _protocol_rejected = True
    check("breaking connector protocol is rejected safely", _protocol_rejected)
    _good_hb_ack = {"server_time": 1700000000, "worker_id": "worker-test", "heartbeat_sequence": 77,
                    "lease_ttl_seconds": 90, "assignments": [], "commands": []}
    check("heartbeat acknowledgement validates exact worker identity and complete payload",
          validate_heartbeat_ack(_good_hb_ack, "worker-test", 77) == 1700000000.0)
    _good_hb_assignment = dict(_good_hb_ack, assignments=[{"account_id": "acct-1", "login": "123", "server": "Demo", "mode": "demo",
                         "entries_allowed": True, "lease_expires_at": 1700000090, "worker_id": "worker-test", "lease_id": "lease-test-0001"}],
                         commands=[{"command_id": "cmd-1", "account_id": "acct-1", "type": "START", "expires_at": 1700000060}])
    check("heartbeat acknowledgement validates account lease ownership and command schema",
          validate_heartbeat_ack(_good_hb_assignment, "worker-test", 77) == 1700000000.0)
    _duplicate_broker_identity_rejected = False
    _duplicate_broker_batch = dict(_good_hb_ack, assignments=[
        dict(_good_hb_assignment["assignments"][0]),
        dict(_good_hb_assignment["assignments"][0], account_id="acct-2", lease_id="lease-test-0002")])
    try:
        validate_heartbeat_ack(_duplicate_broker_batch, "worker-test", 77)
    except RuntimeError:
        _duplicate_broker_identity_rejected = True
    check("multi-account heartbeat rejects duplicate broker login/server across separate customer accounts",
          _duplicate_broker_identity_rejected)
    _distinct_broker_batch = dict(_good_hb_ack, assignments=[
        dict(_good_hb_assignment["assignments"][0]),
        dict(_good_hb_assignment["assignments"][0], account_id="acct-2", server="Other-Demo", lease_id="lease-test-0002")])
    check("multi-account heartbeat permits the same numeric login on a different broker server",
          validate_heartbeat_ack(_distinct_broker_batch, "worker-test", 77) == 1700000000.0)
    _malformed_ack_rejected = True
    for _bad_ack in (dict(_good_hb_assignment, assignments=[dict(_good_hb_assignment["assignments"][0], worker_id="worker-other")]),
                     dict(_good_hb_assignment, assignments=[dict(_good_hb_assignment["assignments"][0], lease_expires_at=1)]),
                     dict(_good_hb_assignment, commands=[dict(_good_hb_assignment["commands"][0], type="EXECUTE_ARBITRARY")])):
        try: validate_heartbeat_ack(_bad_ack, "worker-test", 77)
        except RuntimeError: pass
        else: _malformed_ack_rejected = False
    check("foreign, expired or unsupported heartbeat work is rejected before dispatch", _malformed_ack_rejected)
    _bad_hb_ack_rejected = False
    try:
        validate_heartbeat_ack(dict(_good_hb_ack, worker_id="another-worker"), "worker-test", 77)
    except RuntimeError:
        _bad_hb_ack_rejected = True
    check("heartbeat acknowledgement from another worker is rejected", _bad_hb_ack_rejected)
    # TASK 57 proportion 1: exact command envelope shape, primitive types and ownership.
    _task57_now = 1700000000.0
    _task57_envelope = {"command_id":"cmd-task57-001", "account_id":"acct-1",
                        "type":"START", "expires_at":_task57_now+60}
    _task57_valid = validate_worker_command_envelope(
        _task57_envelope, assigned_account_ids={"acct-1"}, server_time=_task57_now)
    check("TASK 57.1 canonical command envelope validates and normalizes numeric expiry",
          _task57_valid["command_id"] == "cmd-task57-001" and _task57_valid["expires_at"] == _task57_now+60)
    _task57_rejections = []
    for _task57_bad in (
        dict(_task57_envelope, unexpected="field"),
        {k:v for k,v in _task57_envelope.items() if k != "type"},
        dict(_task57_envelope, command_id="../escape"),
        dict(_task57_envelope, account_id="acct-foreign"),
        dict(_task57_envelope, type="start"),
        dict(_task57_envelope, expires_at=True),
        dict(_task57_envelope, expires_at=float("nan")),
        dict(_task57_envelope, expires_at=_task57_now),
    ):
        try:
            validate_worker_command_envelope(_task57_bad, assigned_account_ids={"acct-1"}, server_time=_task57_now)
        except (TypeError, ValueError):
            _task57_rejections.append(True)
        else:
            _task57_rejections.append(False)
    check("TASK 57.1 rejects extra/missing fields, unsafe IDs, foreign accounts, noncanonical types and invalid/expired timestamps",
          len(_task57_rejections) == 8 and all(_task57_rejections))
    _task57_duplicate_rejected = False
    try:
        validate_heartbeat_ack(dict(_good_hb_assignment, commands=[_task57_envelope, dict(_task57_envelope)]),
                               "worker-test", 77)
    except RuntimeError:
        _task57_duplicate_rejected = True
    check("TASK 57.1 heartbeat rejects duplicate command IDs atomically", _task57_duplicate_rejected)
    _task57_foreign_rejected = False
    try:
        validate_heartbeat_ack(dict(_good_hb_assignment,
            commands=[dict(_task57_envelope, account_id="acct-not-assigned")]), "worker-test", 77)
    except RuntimeError:
        _task57_foreign_rejected = True
    check("TASK 57.1 heartbeat rejects commands for accounts not assigned to this worker", _task57_foreign_rejected)
    _bad_hb_sequence_rejected = True
    for _bad_seq_ack in (dict(_good_hb_ack, heartbeat_sequence=76),
                         dict(_good_hb_ack, heartbeat_sequence=True),
                         {k: v for k, v in _good_hb_ack.items() if k != "heartbeat_sequence"}):
        try: validate_heartbeat_ack(_bad_seq_ack, "worker-test", 77)
        except RuntimeError: pass
        else: _bad_hb_sequence_rejected = False
    check("heartbeat acknowledgement must echo the exact sent sequence and rejects missing, stale or boolean sequence", _bad_hb_sequence_rejected)
    check("live PID-matched worker retains lease while broker snapshot is stale",
          _lease_hold_eligible(True, True, False, 240) is True)
    check("slow MT5 startup without a status file retains lease within bounded startup grace",
          _lease_hold_eligible(True, False, True, 120) is True and
          _lease_hold_eligible(True, False, True, WORKER_STARTUP_GRACE_SECONDS + 1) is False)
    check("dead or PID-mismatched worker cannot retain lease indefinitely",
          _lease_hold_eligible(False, True, False, 90) is False and
          _lease_hold_eligible(True, False, False, 90) is False)
    check("account startup grace is bounded and long enough for MT5 IPC recovery",
          120 <= WORKER_STARTUP_GRACE_SECONDS <= 300)
    check("new worker admission gate applies equally to persisted-assignment restarts",
          _capacity_allows_new_worker(0, 1) is True and
          _capacity_allows_new_worker(1, 1) is False and
          _capacity_allows_new_worker(1, 0) is False)
    _resource_env_test = _bounded_env_number("GS_TEST_RESOURCE_SETTING", 0.45, 0.1, 64.0)
    os.environ["GS_TEST_RESOURCE_SETTING"] = "not-a-number"
    _resource_env_bad = _bounded_env_number("GS_TEST_RESOURCE_SETTING", 0.45, 0.1, 64.0)
    os.environ["GS_TEST_RESOURCE_SETTING"] = "9999"
    _resource_env_clamped = _bounded_env_number("GS_TEST_RESOURCE_SETTING", 0.45, 0.1, 64.0)
    os.environ.pop("GS_TEST_RESOURCE_SETTING", None)
    check("resource configuration safely handles malformed and out-of-range operator settings",
          _resource_env_test == 0.45 and _resource_env_bad == 0.45 and _resource_env_clamped == 64.0)
    check("confidence-aware equity tiers", original_equity_tier(3.99, 7) == (0.01, 2) and original_equity_tier(4, 6) == (0.01, 3) and original_equity_tier(249.99, 6) == (0.06, 12) and original_equity_tier(250, 6) == (0.10, 14))
    _required_gold_symbols = {"XAUUSD", "XAUUSDm", "XAUUSDc", "XAUUSDr", "XAUUSD.a", "XAUUSD.ecn", "GOLD"}
    check("configured Exness gold symbol variants are supported", _required_gold_symbols.issubset(set(_bot_engine.SYMBOL_ORDER)))
    _entry_code = _bot_engine.AccountEngine.try_entry.__code__
    check("original equity-tier position limit is not confidence-gated",
          "confidence_position_limit" not in _entry_code.co_names and
          "tier_max_pos" in _entry_code.co_varnames and
          original_equity_tier(9.99, 0)[1] == original_equity_tier(9.99, 10)[1] == 3)
    _identity_creds = {"login": "123456", "server": "Broker-Live"}
    _identity_good = {"login": "123456", "server": "broker-live", "mode": "live", "connected": True, "trade_allowed": True}
    _identity_bad_login = dict(_identity_good, login="999999")
    _identity_bad_server = dict(_identity_good, server="Other-Server")
    _identity_bad_mode = dict(_identity_good, mode="demo")
    _identity_no_connection = dict(_identity_good, connected=False)
    _identity_no_trade_permission = dict(_identity_good, trade_allowed=False)
    _identity_checks = [validate_account_identity(_identity_good, _identity_creds, "live")]
    _stage5_verified_identity={"verified":True,"login":"123456","server":"Broker-Live","mode":"live"}
    check("STAGE 5 verified MT5 identity may renew only for the same assigned broker account",
          broker_identity_matches_assignment(_stage5_verified_identity,
              {"login":"123456","server":"broker-live","mode":"live"}) and
          not broker_identity_matches_assignment(_stage5_verified_identity,
              {"login":"999999","server":"Broker-Live","mode":"live"}) and
          not broker_identity_matches_assignment(_stage5_verified_identity,
              {"login":"123456","server":"Broker-Live","mode":"demo"}))
    _stage5_runner=AccountRunner.__new__(AccountRunner)
    _stage5_runner.active_broker=object()
    _stage5_runner.broker_identity=dict(_stage5_verified_identity)
    _stage5_runner.stop_evt=threading.Event()
    _stage5_runner.a={"account_id":"stage5-account","login":"123456","server":"Broker-Live","mode":"live"}
    _stage5_runner.bridge=None; _stage5_runner.engine=None
    _stage5_runner.bridge_action_preflight_executor=None
    _stage5_runner.conn=type("_Stage5RunnerConn",(),{"cfg":{"worker_id":"worker-stage5"}})()
    _stage5_runner.apply({"account_id":"stage5-account","login":"123456","server":"Broker-Live",
                          "mode":"live","lease_id":"lease-renewed","entries_allowed":False,
                          "lease_expires_at":time.time()+120},time.time())
    _stage5_renewal_keeps_session=(_stage5_runner.broker_identity.get("lease_id")=="lease-renewed"
                                   and not _stage5_runner.stop_evt.is_set())
    _stage5_runner.apply({"account_id":"stage5-account","login":"999999","server":"Other-Broker",
                          "mode":"live","lease_id":"lease-reassigned","entries_allowed":False,
                          "lease_expires_at":time.time()+120},time.time())
    check("STAGE 5 live MT5 session is retained for exact lease renewal but stopped on broker identity reassignment",
          _stage5_renewal_keeps_session and _stage5_runner.stop_evt.is_set())
    for _candidate in (_identity_bad_login, _identity_bad_server, _identity_bad_mode, _identity_no_connection):
        try:
            validate_account_identity(_candidate, _identity_creds, "live")
            _identity_checks.append(False)
        except FatalMismatch:
            _identity_checks.append(True)
    try:
        validate_account_identity(_identity_good, _identity_creds, "contest")
        _identity_checks.append(False)
    except FatalMismatch:
        _identity_checks.append(True)
    _connected_trade_disabled = dict(_identity_good, trade_allowed=False)
    _permission_is_separate = True
    try:
        validate_account_identity(_connected_trade_disabled, _identity_creds, "live")
    except FatalMismatch:
        _permission_is_separate = False
    check("assigned MT5 identity is verified separately from trade permission", all(_identity_checks) and _permission_is_separate)
    _ready_probe = MT5Broker.__new__(MT5Broker)
    class _ReadyMT5:
        def account_info(self): return type("Account", (), {"login": 123456, "server": "Broker-Demo", "trade_mode": 0,
            "balance": 100.0, "equity": 100.0, "margin_free": 100.0, "margin_level": 0.0, "profit": 0.0,
            "currency": "USD", "trade_allowed": True, "trade_expert": True})()
        def terminal_info(self): return type("Terminal", (), {"connected": True, "trade_allowed": True, "tradeapi_disabled": False})()
    _ready_probe.mt5 = _ReadyMT5()
    _ready_account = _ready_probe.account()
    class _BlockedMT5(_ReadyMT5):
        def terminal_info(self): return type("Terminal", (), {"connected": True, "trade_allowed": True, "tradeapi_disabled": True})()
    _ready_probe.mt5 = _BlockedMT5()
    _blocked_account = _ready_probe.account()
    check("broker readiness requires authenticated account, terminal connection, account permissions and enabled terminal API",
          _ready_account["broker_readiness"]["ready_for_new_entries"] and
          not _blocked_account["broker_readiness"]["ready_for_new_entries"] and
          "terminal_api_not_disabled" in _blocked_account["broker_readiness"]["blockers"])
    _health_probe = MT5Broker.__new__(MT5Broker)
    _health_probe.expected_credentials = {"login": "123456", "server": "Broker-Demo"}
    _health_probe.expected_mode = "demo"
    _health_probe.mt5 = _ReadyMT5()
    check("MT5 live health check accepts the same connected assigned account",
          _health_probe.check_connection_health().get("healthy") is True)
    class _DisconnectedHealthMT5(_ReadyMT5):
        def terminal_info(self): return type("Terminal", (), {"connected": False, "trade_allowed": True, "tradeapi_disabled": False})()
    _health_probe.mt5 = _DisconnectedHealthMT5()
    _health_disconnect_detected = False
    try: _health_probe.check_connection_health()
    except ConnectionError: _health_disconnect_detected = True
    check("MT5 live health check detects a dropped terminal connection", _health_disconnect_detected)
    class _WrongAccountHealthMT5(_ReadyMT5):
        def account_info(self): return type("Account", (), {"login": 999999, "server": "Broker-Demo", "trade_mode": 0,
            "balance": 100.0, "equity": 100.0, "margin_free": 100.0, "margin_level": 0.0, "profit": 0.0,
            "currency": "USD", "trade_allowed": True, "trade_expert": True})()
    _health_probe.mt5 = _WrongAccountHealthMT5()
    _health_identity_rejected = False
    try: _health_probe.check_connection_health()
    except FatalMismatch: _health_identity_rejected = True
    check("MT5 live health check treats an unexpected account as fatal identity mismatch", _health_identity_rejected)
    _symbol_probe = MT5Broker.__new__(MT5Broker)
    _symbol_probe.select = lambda _symbol: True
    _symbol_probe.spec = lambda _symbol: {"trade_mode": 4, "digits": 2, "volume_min": 0.01, "volume_max": 100.0, "volume_step": 0.01}
    _symbol_ready = _symbol_probe.symbol_readiness("XAUUSD")
    _symbol_probe.spec = lambda _symbol: {"trade_mode": 3, "digits": 2, "volume_min": 0.01, "volume_max": 100.0, "volume_step": 0.01}
    _symbol_blocked = _symbol_probe.symbol_readiness("XAUUSD")
    check("gold symbol readiness accepts enabled trade modes and rejects close-only mode",
          _symbol_ready["ready_for_new_entries"] and not _symbol_blocked["ready_for_new_entries"])
    class _Stage5SymbolInfo:
        digits=2; point=0.01; trade_tick_size=0.01
        trade_tick_value=1.0; trade_tick_value_profit=1.0; trade_tick_value_loss=1.0
        trade_contract_size=100.0; volume_min=0.01; volume_max=200.0; volume_step=0.01
        trade_stops_level=30; trade_freeze_level=10; filling_mode=2; trade_mode=4
        order_mode=127; trade_calc_mode=1; trade_exemode=2; expiration_mode=15
        spread=25; spread_float=True; currency_base="XAU"; currency_profit="USD"; currency_margin="USD"
    _stage5_spec_probe=MT5Broker.__new__(MT5Broker)
    _stage5_spec_probe.mt5=type("_Stage5SpecAPI",(),{"symbol_info":staticmethod(lambda _symbol:_Stage5SymbolInfo())})()
    _stage5_spec=_stage5_spec_probe.spec("XAUUSDm")
    check("STAGE 5 full broker specification preserves tick value, contract size, lot rules, stop/freeze and currencies",
          _stage5_spec.get("tick_value")==1.0 and _stage5_spec.get("contract_size")==100.0 and
          _stage5_spec.get("volume_step")==0.01 and _stage5_spec.get("stops_level")==30 and
          _stage5_spec.get("freeze_level")==10 and _stage5_spec.get("currency_profit")=="USD")
    _stage5_spec_probe.mt5=type("_Stage5SpecAPI",(),{"symbol_info":staticmethod(lambda _symbol:type("BadSpec",(),{
        "digits":2,"point":0.01,"trade_tick_size":0.01,"trade_tick_value":float("nan"),
        "volume_min":0.01,"volume_max":100.0,"volume_step":0.01,"trade_stops_level":0,
        "trade_freeze_level":0,"filling_mode":2,"trade_mode":4})())})()
    _stage5_invalid_spec_rejected=False
    try: _stage5_spec_probe.spec("XAUUSDm")
    except ConnectionError: _stage5_invalid_spec_rejected=True
    check("STAGE 5 non-finite broker tick-value specification is rejected, never guessed",_stage5_invalid_spec_rejected)
    check("all original strategy calculations available", strategy_gaps() == [])
    # The Windows connector must delegate entry decisions to the paired Python
    # BOT engine; it may perform broker I/O and post-entry supervision only.
    _connector_entry_names = set(AccountEngine.try_entry.__code__.co_names)
    check("connector uses the paired BOT AccountEngine entry implementation",
          AccountEngine is _bot_engine.AccountEngine and
          momentum_signal is _bot_engine.momentum_signal)
    check("connector entry implementation contains no supervisor or timeframe gate",
          not (_connector_entry_names & {"Supervisor", "manage", "manage_basket", "phase", "m5", "m15", "health_score"}))
    check("connector delegates tick-momentum BUY and SELL calculations to BOT",
          momentum_signal([
              {"bid": 2000.00, "ask": 2000.10},
              {"bid": 2000.10, "ask": 2000.20},
              {"bid": 2000.20, "ask": 2000.30}], 2000.00) == ("BUY", 10) and
          momentum_signal([
              {"bid": 2000.20, "ask": 2000.30},
              {"bid": 2000.10, "ask": 2000.20},
              {"bid": 2000.00, "ask": 2000.10}], 2000.30) == ("SELL", 10))
    # Python BOT regression: a $0.20 gold spread contributes $2.00 to the
    # dynamic stop/target calculation under the preserved strategy rules.
    _spread_ctx = {"tick": {"bid": 3000.00, "ask": 3000.20},
                   "ticks": [{"bid": 3000.00, "ask": 3000.00},
                             {"bid": 3000.00, "ask": 3000.00},
                             {"bid": 3000.00, "ask": 3000.00}],
                   "confidence": 6, "n": 0}
    _spread_result = original_dynamic_sl_tp("BUY", _spread_ctx)
    check("Python gold spread-to-USD calculation ($0.20 spread)",
          abs(_spread_result[0] - 3.0) < 1e-10 and abs(_spread_result[1] - 3.024) < 1e-10)
    check("original tick momentum weighting", original_raw_score([{'bid':2000.0,'ask':2000.2},{'bid':2000.1,'ask':2000.3},{'bid':2000.2,'ask':2000.4}], 2000.0) == 10.0)
    check("<3 ticks -> BUY/6", momentum_signal([1, 2], 1) == ("BUY", 6))
    check("broker direction permissions: full/long-only/short-only/close-only",
          _bot_engine.broker_allows_direction({"trade_mode": 4}, "BUY") and
          _bot_engine.broker_allows_direction({"trade_mode": 4}, "SELL") and
          _bot_engine.broker_allows_direction({"trade_mode": 1}, "BUY") and
          not _bot_engine.broker_allows_direction({"trade_mode": 1}, "SELL") and
          _bot_engine.broker_allows_direction({"trade_mode": 2}, "SELL") and
          not _bot_engine.broker_allows_direction({"trade_mode": 2}, "BUY") and
          not _bot_engine.broker_allows_direction({"trade_mode": 3}, "BUY"))
    _margin_sim = SimBroker()
    _margin_spec = _margin_sim.spec("XAUUSDm")
    check("original margin fitting reduces lots by broker step, never upsizes",
          _bot_engine.fit_volume_to_margin(_margin_sim, "XAUUSDm", "BUY", 0.05, 2000.0, 2.0, _margin_spec) == 0.02 and
          _bot_engine.fit_volume_to_margin(_margin_sim, "XAUUSDm", "BUY", 0.05, 2000.0, 0.5, _margin_spec) == 0.0)
    _mt5_probe = MT5Broker.__new__(MT5Broker)
    class _CheckOK: retcode=0; comment="ok"
    class _SendTimeout: retcode=10012; comment="timeout"; order=0; deal=0; price=0.0; volume=0.0
    class _FakeMT5:
        # The send-timeout test must first pass the same assigned-account identity
        # preflight as a real order. Keep the mock complete so the test reaches the
        # ambiguous order_send outcome it is intended to exercise.
        def account_info(self): return type("Account", (), {
            "login": 123456, "server": "Broker-Demo", "trade_mode": 0,
            "balance": 100.0, "equity": 100.0, "margin_free": 100.0,
            "margin_level": 0.0, "profit": 0.0, "currency": "USD",
            "trade_allowed": True, "trade_expert": True})()
        def terminal_info(self): return type("Terminal", (), {
            "connected": True, "trade_allowed": True, "tradeapi_disabled": False})()
        def order_check(self, req): return _CheckOK()
        def order_send(self, req): return _SendTimeout()
        def last_error(self): return (10012, "timeout")
    _mt5_probe.mt5 = _FakeMT5()
    _mt5_probe.expected_credentials = {"login": "123456", "server": "Broker-Demo"}
    _mt5_probe.expected_mode = "demo"
    _ambiguous_mt5 = False
    try: _mt5_probe._send({"action": 1})
    except UnknownOutcome: _ambiguous_mt5 = True
    check("MT5 timeout retcode is treated as unknown outcome, never ordinary rejection", _ambiguous_mt5)
    class _PositionsErrorMT5:
        def positions_get(self, **kwargs): return None
        def last_error(self): return (-10005, "IPC timeout")
    _positions_probe = MT5Broker.__new__(MT5Broker)
    _positions_probe.mt5 = _PositionsErrorMT5()
    _positions_error_is_unknown = False
    try:
        _positions_probe.positions("XAUUSDm")
    except ConnectionError as _positions_exc:
        _positions_error_is_unknown = "UNKNOWN, not flat" in str(_positions_exc)
    check("MT5 positions_get IPC failure is UNKNOWN, never misreported as a flat account", _positions_error_is_unknown)
    # Simulate an interrupted terminal copy: an executable exists, but the
    # completion manifest is absent. The connector must rebuild, not trust it.
    _tmp_terminal_root = tempfile.mkdtemp()
    _source_terminal_dir = os.path.join(_tmp_terminal_root, "source")
    os.makedirs(_source_terminal_dir, exist_ok=True)
    _source_terminal = os.path.join(_source_terminal_dir, "terminal64.exe")
    with open(_source_terminal, "wb") as _f: _f.write(b"verified-terminal-binary")
    _old_mt5_path = os.environ.get("MT5_PATH")
    _old_platform_system = platform.system
    _old_find_terminals = find_terminals
    try:
        os.environ["MT5_PATH"] = _source_terminal
        platform.system = lambda: "Windows"
        find_terminals = lambda: [_source_terminal]
        _copy_probe = Connector.__new__(Connector)
        _copy_probe.dir = os.path.join(_tmp_terminal_root, "connector-data")
        _partial_slot = os.path.join(_copy_probe._account_dir("atomic-copy-test"), "terminal")
        os.makedirs(_partial_slot, exist_ok=True)
        with open(os.path.join(_partial_slot, "terminal64.exe"), "wb") as _f: _f.write(b"partial")
        _verified_terminal = _copy_probe._prepare_account_terminal("atomic-copy-test")
        _copy_marker = os.path.join(_partial_slot, ".gs_terminal_copy_complete.json")
        _atomic_copy_ok = (os.path.isfile(_verified_terminal) and os.path.isfile(_copy_marker)
                           and open(_verified_terminal, "rb").read() == b"verified-terminal-binary")
    except Exception:
        _atomic_copy_ok = False
    finally:
        platform.system = _old_platform_system
        find_terminals = _old_find_terminals
        if _old_mt5_path is None: os.environ.pop("MT5_PATH", None)
        else: os.environ["MT5_PATH"] = _old_mt5_path
        shutil.rmtree(_tmp_terminal_root, ignore_errors=True)
    check("interrupted per-account MT5 terminal copy is rebuilt atomically", _atomic_copy_ok)
    _tmp_running_root = tempfile.mkdtemp()
    _running_source_dir = os.path.join(_tmp_running_root, "source")
    os.makedirs(_running_source_dir, exist_ok=True)
    _running_source = os.path.join(_running_source_dir, "terminal64.exe")
    with open(_running_source, "wb") as _f: _f.write(b"source-terminal")
    _old_mt5_path_running = os.environ.get("MT5_PATH")
    _old_platform_running = platform.system
    _old_ensure_running = ensure_package
    try:
        os.environ["MT5_PATH"] = _running_source
        platform.system = lambda: "Windows"
        _running_probe = Connector.__new__(Connector)
        _running_probe.dir = os.path.join(_tmp_running_root, "connector-data")
        _running_slot = os.path.join(_running_probe._account_dir("upgrade-running-test"), "terminal")
        os.makedirs(_running_slot, exist_ok=True)
        _running_target = os.path.join(_running_slot, "terminal64.exe")
        with open(_running_target, "wb") as _f: _f.write(b"existing-live-terminal")
        class _RunningProc:
            info = {"exe": _running_target}
        class _RunningPsutil:
            @staticmethod
            def process_iter(fields): return [_RunningProc()]
        ensure_package = lambda module, package=None: _RunningPsutil()
        _adopted_target = _running_probe._prepare_account_terminal("upgrade-running-test")
        _adopt_manifest = json.load(open(os.path.join(_running_slot, ".gs_terminal_copy_complete.json"), encoding="utf-8"))
        _running_terminal_preserved = (_adopted_target == _running_target and
                                       open(_running_target, "rb").read() == b"existing-live-terminal" and
                                       _adopt_manifest.get("adopted_existing_running_terminal") is True)
    except Exception:
        _running_terminal_preserved = False
    finally:
        platform.system = _old_platform_running
        ensure_package = _old_ensure_running
        if _old_mt5_path_running is None: os.environ.pop("MT5_PATH", None)
        else: os.environ["MT5_PATH"] = _old_mt5_path_running
        shutil.rmtree(_tmp_running_root, ignore_errors=True)
    check("connector upgrade never deletes an account terminal that is still running", _running_terminal_preserved)
    # Verify the real adapter calls initialize(path, login=..., ...) with the path positional.
    class _FakeMT5Init:
        def __init__(self): self.args = None; self.kwargs = None
        def initialize(self, *args, **kwargs): self.args, self.kwargs = args, kwargs; return True
        def account_info(self):
            return type("Account", (), {"login": 123456, "server": "Broker-Demo", "trade_mode": 0,
                "balance": 100.0, "equity": 100.0, "margin_free": 100.0, "margin_level": 0.0,
                "profit": 0.0, "currency": "USD", "trade_allowed": False, "trade_expert": False})()
        def terminal_info(self): return type("Terminal", (), {"trade_allowed": False, "tradeapi_disabled": False, "connected": True})()
        def last_error(self): return (0, "ok")
    _fake_init = _FakeMT5Init()
    _mt5_init_probe = MT5Broker.__new__(MT5Broker)
    _mt5_init_probe.mt5, _mt5_init_probe.path, _mt5_init_probe.terminal_process = _fake_init, "C:/MT5/terminal64.exe", None
    _mt5_init_probe.expected_credentials, _mt5_init_probe.expected_mode = None, None
    _portable_before = os.environ.get("GS_MT5_PORTABLE")
    _delay_before = os.environ.get("GS_MT5_START_DELAY")
    _original_popen = subprocess.Popen
    _original_platform_system_init = platform.system
    _popen_calls = []
    class _FakeTerminalProcess:
        pid = 12345
        def poll(self): return 0
    subprocess.Popen = lambda *args, **kwargs: (_popen_calls.append((args, kwargs)) or _FakeTerminalProcess())
    # This test checks the MT5 initialize arguments, not Windows platform
    # discovery.  platform.system() may itself spawn a subprocess on Windows;
    # doing that while Popen is deliberately replaced by our fake process
    # makes the test fail before the connector reaches initialize().
    platform.system = lambda: "Linux"
    os.environ["GS_MT5_PORTABLE"] = "1"
    os.environ["GS_MT5_START_DELAY"] = "0"
    try:
        _mt5_init_probe.connect("123456", "test-password", "Broker-Demo", "demo")
        _path_positional = (_fake_init.args == ("C:/MT5/terminal64.exe",) and
                            _fake_init.kwargs.get("login") == 123456 and
                            _fake_init.kwargs.get("portable") is True and
                            _mt5_init_probe.account()["connected"] is True and
                            _mt5_init_probe.account()["trade_allowed"] is False)
    finally:
        subprocess.Popen = _original_popen
        platform.system = _original_platform_system_init
        if _portable_before is None: os.environ.pop("GS_MT5_PORTABLE", None)
        else: os.environ["GS_MT5_PORTABLE"] = _portable_before
        if _delay_before is None: os.environ.pop("GS_MT5_START_DELAY", None)
        else: os.environ["GS_MT5_START_DELAY"] = _delay_before
    check("MT5 initializes the isolated portable terminal without duplicate manual launch",
          _path_positional and not _popen_calls)
    _guard_seen = threading.Event()
    _old_platform_system_guard = platform.system
    _old_ensure_package_guard = ensure_package
    _old_hide_path_guard = _hide_terminal_windows_for_path
    class _GuardMT5(_FakeMT5Init):
        def initialize(self, *args, **kwargs):
            self.guard_active_before_initialize = _guard_seen.wait(0.75)
            return super().initialize(*args, **kwargs)
    _guard_mt5 = _GuardMT5()
    _guard_probe = MT5Broker.__new__(MT5Broker)
    _guard_probe.mt5, _guard_probe.path, _guard_probe.terminal_process = _guard_mt5, "C:/MT5/terminal64.exe", None
    try:
        platform.system = lambda: "Windows"
        ensure_package = lambda module, package=None: object()
        _hide_terminal_windows_for_path = lambda path, psutil_module=None: (_guard_seen.set() or 0)
        _guard_probe.connect("123456", "test-password", "Broker-Demo", "demo")
        _window_guard_precedes_init = bool(_guard_mt5.guard_active_before_initialize)
    except Exception:
        _window_guard_precedes_init = False
    finally:
        platform.system = _old_platform_system_guard
        ensure_package = _old_ensure_package_guard
        _hide_terminal_windows_for_path = _old_hide_path_guard
    check("MT5 window suppression starts before terminal initialization", _window_guard_precedes_init)
    _sent_before = {"n": 0}
    _mt5_probe.account = lambda: {"login": "123456", "server": "Broker-Demo", "mode": "demo",
                                  "connected": True, "trade_allowed": False}
    _mt5_probe.mt5.order_send = lambda req: (_sent_before.__setitem__("n", _sent_before["n"] + 1))
    _permission_blocked = False
    try:
        _blocked_result = _mt5_probe.open("XAUUSDm", "BUY", 0.01, 1998.0, 2002.0, "test", {"trade_mode": 4})
        _permission_blocked = not _blocked_result["ok"]
    except FatalMismatch:
        _permission_blocked = True
    check("connector rechecks live terminal permission immediately before opening", _permission_blocked and _sent_before["n"] == 0)
    def mk(mode="demo", equity=100.0):
        d = tempfile.mkdtemp()
        b = SimBroker(mode, equity)
        e = AccountEngine(b, StateStore(os.path.join(d, "s.db")), "acc1", mode, "BOSSMODE98", dict(thresholds_validated=True, eval_interval_s=0, trail_start_r=0.5))
        e.start(); e.entries_allowed, e.lease_deadline = True, time.monotonic() + 60
        return b, e
    # STEP 10 PART 8: every action verification must use a complete broker
    # snapshot and the stable position identity, never ticket-only stale data.
    _identity_broker, _identity_engine = mk()
    for _ in range(3):
        _identity_broker.move(2000.0); _identity_engine.step()
    _identity_live = next(iter(_identity_broker.pos.values()))
    _identity_found = _identity_engine._find(dict(_identity_live))
    check("STEP 10 PART 8 verification finds the exact stable broker position identity",
          _identity_found is not None and
          str(_identity_found.get("identifier")) == str(_identity_live.get("identifier")) and
          str(_identity_found.get("time")) == str(_identity_live.get("time")))
    _identity_cached = dict(_identity_engine.cur)
    _identity_durable = dict(_identity_engine.pos)
    _identity_positions = _identity_broker.positions
    _identity_broker.positions = lambda _symbol: (_ for _ in ()).throw(ConnectionError("simulated verification IPC failure"))
    _identity_unknown = False
    try:
        _identity_engine._find(_identity_live)
    except UnknownOutcome:
        _identity_unknown = True
    check("STEP 10 PART 8 failed verification snapshot is UNKNOWN, not position-absent",
          _identity_unknown and not _identity_engine.broker_reconciled and
          _identity_engine._broker_snapshot_status == "UNKNOWN" and
          _identity_engine.cur == _identity_cached and _identity_engine.pos == _identity_durable)
    _identity_broker.positions = _identity_positions
    _identity_recovered = _identity_engine._find(_identity_live)
    check("STEP 10 PART 8 verification recovers after a complete broker snapshot returns",
          _identity_recovered is not None)
    _identity_reused = dict(_identity_live, identifier=int(_identity_live["identifier"])+999, time=int(_identity_live["time"])+999)
    check("STEP 10 PART 8 ticket reuse with a different stable identity is not mistaken for the old position",
          _identity_engine._find(_identity_reused) is None)
    _ticket_only_rejected = False
    _identity_reads_before = _identity_broker.positions
    try:
        _identity_engine._find(_identity_live["ticket"])
    except ValueError:
        _ticket_only_rejected = True
    check("STEP 10 PART 10 rejects ticket-only verification without reading broker state",
          _ticket_only_rejected and _identity_broker.positions is _identity_reads_before)
    _missing_identity_rejected = False
    try:
        _identity_engine._find({"ticket": _identity_live["ticket"], "identifier": _identity_live["identifier"]})
    except ValueError:
        _missing_identity_rejected = True
    check("STEP 10 PART 10 requires opening time as part of stable position identity",
          _missing_identity_rejected)
    # A status snapshot must never wait behind a broker operation holding the engine lock.
    _snap_broker, _snap_engine = mk()
    _lock_held, _release_lock = threading.Event(), threading.Event()
    def _hold_engine_lock():
        with _snap_engine.lock:
            _lock_held.set()
            _release_lock.wait(2.0)
    _lock_thread = threading.Thread(target=_hold_engine_lock, daemon=True)
    _lock_thread.start(); _lock_held.wait(1.0)
    _snap_started = time.monotonic()
    _fast_snap = _snap_engine.snapshot_fast()
    _snap_elapsed = time.monotonic() - _snap_started
    _release_lock.set(); _lock_thread.join(timeout=1.0)
    check("worker liveness snapshot never blocks behind an MT5/broker operation",
          _snap_elapsed < 0.1 and _fast_snap.get("snapshot_stale") is True)
    class _FakeMT5Retry(_FakeMT5Init):
        def __init__(self):
            super().__init__(); self.calls = 0; self.shutdown_calls = 0
        def initialize(self, *args, **kwargs):
            self.calls += 1; self.args, self.kwargs = args, kwargs
            return self.calls >= 3
        def last_error(self): return (-10005, "IPC timeout")
        def shutdown(self): self.shutdown_calls += 1
    _retry_mt5 = _FakeMT5Retry()
    _retry_probe = MT5Broker.__new__(MT5Broker)
    _retry_probe.mt5, _retry_probe.path, _retry_probe.terminal_process = _retry_mt5, "C:/MT5/terminal64.exe", None
    _retry_probe.expected_credentials, _retry_probe.expected_mode = None, None
    _old_sleep = time.sleep
    time.sleep = lambda _seconds: None
    try:
        _retry_probe.connect("123456", "test-password", "Broker-Demo", "demo")
    finally:
        time.sleep = _old_sleep
    check("MT5 IPC timeout receives bounded same-terminal retries", _retry_mt5.calls == 3 and _retry_mt5.shutdown_calls == 2)
    b_utc, e_utc = mk()
    e_utc.entries_allowed = False
    b_utc.move(2000.0); e_utc.step()
    _first_utc_open = e_utc.entry_candle_open
    b_utc.move(2000.3, dt=60.0); e_utc.step()
    check("entry candle open follows first midpoint of UTC minute", abs(_first_utc_open - 2000.1) < 1e-9 and abs(e_utc.entry_candle_open - 2000.4) < 1e-9)
    b, e = mk()
    for i in range(5): b.move(2000 + i * 0.01); e.step()
    check("entry engine runs with recovered original strategy", e.entry_block == "none" or bool(b.pos))
    # stub the slots for the test only
    original_raw_score = lambda ticks, mo: 5.0
    original_confidence = lambda s, t: 7
    original_dynamic_sl_tp = lambda side, ctx: (2.0, 2.2)
    original_lot_for_entry = lambda n, base, ctx: base
    original_add_position_ok = lambda side, t, last, ctx: abs(t["bid"] - last) >= 0.15
    # AccountEngine methods resolve strategy functions in the BOT module's globals;
    # patch that module too so these simulator tests exercise the intended stubs.
    _bot_engine.original_raw_score = original_raw_score
    _bot_engine.original_confidence = original_confidence
    _bot_engine.original_dynamic_sl_tp = original_dynamic_sl_tp
    _bot_engine.original_lot_for_entry = original_lot_for_entry
    _bot_engine.original_add_position_ok = original_add_position_ok
    for i in range(3): b.move(2000.0); e.step()
    check("entry only after broker confirmation, with signature", len(b.pos) == 1 and list(b.pos.values())[0]["comment"] == "BALANCED-SCALP-1 [BOSSMODE98]")
    p = list(b.pos.values())[0]
    check("original dynamic SL/TP distances are applied", 1.50 <= abs(p["price_open"] - p["sl"]) <= 3.00 and 1.80 <= abs(p["tp"] - p["price_open"]) <= 3.50)
    b.move(2000.0); e.step()
    check("3s cooldown prevents an immediate second entry", len(b.pos) == 1)
    # supervisor: stop only tightens
    e.last_entry_ts = time.time() + 1e6
    first_sl = p["sl"]
    for px in [2000.6, 2001.0, 2001.5, 2001.9, 2001.2]:
        b.move(px); e.step()
    sl_now = list(b.pos.values())[0]["sl"] if b.pos else None
    check("stop tightened once the trail threshold is reached", sl_now is not None and sl_now > first_sl)
    prev = sl_now
    for px in [2000.0, 2000.2]:
        b.move(px); e.step()
    cur = list(b.pos.values())[0]["sl"] if b.pos else prev
    check("stop never loosened", cur >= prev)
    # modify rejected -> state unchanged, rejection event recorded
    b2, e2 = mk(); e2.last_entry_ts = 0
    for i in range(3): b2.move(2000.0); e2.step()
    b2.none_next = True; e2.last_entry_ts = 0; before = len(b2.pos)
    e2.hold_until = 0
    for i in range(2): b2.move(2000.0); e2.step()
    check("unknown order outcome never double-sends (<=2 positions)", len(b2.pos) <= before + 1)
    # A malformed acknowledgement is not a definitive rejection: the request
    # may have reached the broker. Reconcile state and never submit it twice.
    b_malformed_ack, e_malformed_ack = mk()
    _malformed_open_calls = {"n": 0}
    def _open_then_malformed_ack(symbol, side, volume, sl, tp, comment, spec):
        _malformed_open_calls["n"] += 1
        tk = b_malformed_ack.next_ticket; b_malformed_ack.next_ticket += 1
        price = b_malformed_ack.bid + b_malformed_ack.spread if side == "BUY" else b_malformed_ack.bid
        b_malformed_ack.pos[tk] = dict(ticket=tk, identifier=tk, side=side, volume=volume,
            price_open=price, sl=sl, tp=tp, profit=0.0, swap=0.0, time=int(b_malformed_ack.t),
            price_current=price, comment=comment, symbol=symbol)
        return {"ok": "yes", "retcode": "bad"}
    b_malformed_ack.open = _open_then_malformed_ack
    for _ in range(3): b_malformed_ack.move(2000.0); e_malformed_ack.step()
    check("malformed entry acknowledgement reconciles broker-created position",
          _malformed_open_calls["n"] == 1 and len(b_malformed_ack.pos) == 1 and len(e_malformed_ack.pos) == 1)
    _malformed_before = _malformed_open_calls["n"]
    for _ in range(3): b_malformed_ack.move(2000.0); e_malformed_ack.step()
    check("malformed entry acknowledgement is never blindly resent",
          _malformed_open_calls["n"] == _malformed_before and len(b_malformed_ack.pos) == 1)
    b_malformed_no_position, e_malformed_no_position = mk()
    _malformed_no_position_calls = {"n": 0}
    def _malformed_no_position_ack(*args, **kwargs):
        _malformed_no_position_calls["n"] += 1
        return {"ok": 1, "retcode": None}
    b_malformed_no_position.open = _malformed_no_position_ack
    for _ in range(3): b_malformed_no_position.move(2000.0); e_malformed_no_position.step()
    check("malformed entry acknowledgement without broker evidence remains unresolved",
          _malformed_no_position_calls["n"] == 1 and not b_malformed_no_position.pos and
          e_malformed_no_position.hold_until > time.monotonic())
    # restart recovery: new engine over same store adopts positions as RECOVERED, not as new
    e3 = AccountEngine(b2, e2.store, "acc1", "demo", "BOSSMODE98", dict(thresholds_validated=True))
    e3.start()
    check("restart keeps positions + original context", len(e3.pos) == len(b2.pos) and all(not s["recovered"] for s in e3.pos.values()))
    check("confirmed-entry cooldown timestamp survives engine restart",
          e3.last_entry_ts > 0 and e3.last_entry_ts == e2.store.kv_get("last_confirmed_entry_ts"))
    check("restart duplicate-entry guard restores the last M1 entry bar",
          e3.restart_entry_block and e3.last_entry_bar > 0)
    d = tempfile.mkdtemp(); e4 = AccountEngine(b2, StateStore(os.path.join(d, "fresh.db")), "acc1", "demo", "K"); e4.start()
    check("positions found without saved state are marked RECOVERED", all(s["recovered"] for s in e4.pos.values()))
    # commands
    st, det = e2.handle_command("CLOSE_ALL")
    check("CLOSE_ALL verified against broker", st == "confirmed" and not b2.pos and det["remaining"] == [])
    b_close_amb, e_close_amb = mk()
    b_close_amb.pos[99] = dict(ticket=99, identifier=99, side="BUY", volume=0.02, price_open=2000.2,
                               sl=1998.2, tp=2002.4, profit=0.0, swap=0.0, time=int(b_close_amb.t),
                               price_current=2000.2, comment="test", symbol="XAUUSDm")
    _close_calls = {"n": 0}
    def _unknown_close(*args, **kwargs):
        _close_calls["n"] += 1
        raise UnknownOutcome("simulated delayed close response")
    b_close_amb.close = _unknown_close
    _amb_status, _amb_detail = e_close_amb.handle_command("CLOSE_ALL")
    check("ambiguous CLOSE_ALL never retries the same close request", _amb_status == "failed" and
          _amb_detail.get("execution_ambiguous") is True and _close_calls["n"] == 1)
    # Malformed broker snapshots must not be mistaken for a flat account.
    b_close_bad, e_close_bad = mk()
    b_close_bad.pos[100] = dict(ticket=100, identifier=100, side="BUY", volume=0.02, price_open=2000.2,
                                sl=1998.2, tp=2002.4, profit=0.0, swap=0.0, time=int(b_close_bad.t),
                                price_current=2000.2, comment="test", symbol="XAUUSDm")
    _close_bad_original_positions = b_close_bad.positions
    _close_bad_seeded = e_close_bad.sync_positions(initial=False)
    b_close_bad.positions = lambda symbol: None
    _bad_close_status, _bad_close_detail = e_close_bad.handle_command("CLOSE_ALL")
    check("CLOSE_ALL rejects malformed broker snapshot instead of claiming flat",
          _bad_close_status == "failed" and _bad_close_detail.get("broker_position_state") == "UNKNOWN" and
          _bad_close_detail.get("remaining") is None)
    check("CLOSE_ALL malformed snapshot preserves cached and durable position state",
          _close_bad_seeded and not e_close_bad.broker_reconciled and bool(e_close_bad.cur) and bool(e_close_bad.pos))
    b_close_bad.positions = _close_bad_original_positions
    _recovered_close_bad = e_close_bad.sync_positions(initial=False)
    check("CLOSE_ALL can reconcile after complete snapshot returns", _recovered_close_bad and e_close_bad.broker_reconciled)
    check("entries paused after CLOSE_ALL", e2.entry_block_reason() == "stopped_locally")
    b2.move(2000.0); e2.step()
    check("no re-entry after CLOSE_ALL", not b2.pos)
    st, det = e2.handle_command("STOP"); check("STOP confirmed", st == "confirmed")
    b_emergency, e_emergency = mk()
    for i in range(3): b_emergency.move(2000.0); e_emergency.step()
    _emergency_before = len(b_emergency.pos)
    _emergency_status, _emergency_detail = e_emergency.handle_command("EMERGENCY_STOP")
    check("EMERGENCY_STOP pauses entries without closing managed positions",
          _emergency_status == "confirmed" and len(b_emergency.pos) == _emergency_before and e_emergency.local_stop)
    # lease expiry blocks entries
    b5, e5 = mk(); e5.lease_deadline = time.monotonic() - 1; e5.last_entry_ts = 0
    for i in range(3): b5.move(2000.0); e5.step()
    check("expired lease blocks new entries", not b5.pos and e5.entry_block == "lease_expired")
    # account mode mismatch blocks
    b6, e6 = mk("live"); e6.mode = "demo"; e6.last_entry_ts = 0
    for i in range(3): b6.move(2000.0); e6.step()
    check("account mode mismatch blocks entries", not b6.pos and "mismatch" in e6.entry_block)
    # live account: supervisor advisory until thresholds validated
    d = tempfile.mkdtemp(); b7 = SimBroker("live"); e7 = AccountEngine(b7, StateStore(os.path.join(d, "x.db")), "a", "live", "K", dict(thresholds_validated=False, eval_interval_s=0, trail_start_r=0.5))
    e7.start(); e7.entries_allowed, e7.lease_deadline = True, time.monotonic() + 60
    for i in range(3): b7.move(2000.0); e7.step()
    sl0 = list(b7.pos.values())[0]["sl"]
    for px in [2000.6, 2001.0, 2001.5]: b7.move(px); e7.step()
    check("live supervisor is advisory until validated", list(b7.pos.values())[0]["sl"] == sl0)
    # partial close: once only, volume-valid
    d = tempfile.mkdtemp(); b8 = SimBroker("demo", 60.0)
    e8 = AccountEngine(b8, StateStore(os.path.join(d, "p.db")), "a", "demo", "K", dict(thresholds_validated=True, eval_interval_s=0, trail_start_r=99, partial_at_r=0.6, tp_extend_enabled=False))
    original_dynamic_sl_tp = lambda side, ctx: (2.0, 3.4)
    _bot_engine.original_dynamic_sl_tp = original_dynamic_sl_tp
    e8.start(); e8.entries_allowed, e8.lease_deadline = True, time.monotonic() + 60
    # Force a deterministic exhaustion context so the partial-close condition is tested,
    # rather than depending on the synthetic market classifier's incidental phase.
    e8.market.assess = lambda side: dict(phase="exhaustion", pressure=0.0, m5=0.0, m15=0.0, quality=1.0)
    for i in range(3): b8.move(2000.0); e8.step()
    e8.last_entry_ts = 1e12
    for px in [2001.2, 2001.4, 2001.5, 2001.6, 2001.7, 2001.8, 2002.0, 2002.2]: b8.move(px); e8.step()
    check("partial close executes exactly once", len([x for x in b8.sent if x[0] == "close"]) == 1)
    d = tempfile.mkdtemp(); b9 = SimBroker("demo", 3.0)
    e9 = AccountEngine(b9, StateStore(os.path.join(d, "q.db")), "a", "demo", "K", dict(thresholds_validated=True, eval_interval_s=0, trail_start_r=99, partial_at_r=0.6, tp_extend_enabled=False))
    e9.start(); e9.entries_allowed, e9.lease_deadline = True, time.monotonic() + 60
    for i in range(3): b9.move(2000.0); e9.step()
    for px in [2001.5, 2001.6, 2001.7]: b9.move(px); e9.step()
    check("0.01 lot is never split (no invalid volume sent)", not [x for x in b9.sent if x[0] == "close"])
    # Per-account state databases must never share position records.
    _iso = tempfile.mkdtemp()
    _sa = StateStore(os.path.join(_iso, "account-a.db")); _sb = StateStore(os.path.join(_iso, "account-b.db"))
    _sa.put_pos("same-ticket:1", {"account": "A"}); _sb.put_pos("same-ticket:1", {"account": "B"})
    check("separate account databases isolate identical ticket identifiers", _sa.all_pos()["same-ticket:1"]["account"] == "A" and _sb.all_pos()["same-ticket:1"]["account"] == "B")
    _sa.c.close(); _sb.c.close()
    # Coordinator must route each customer's assignment and commands to that account's own worker files.
    _old_data = os.environ.get("GS_DATA_DIR")
    _coord_dir = tempfile.mkdtemp(); os.environ["GS_DATA_DIR"] = _coord_dir
    _coord = Connector(); _coord.server_time = 1234567890.0
    class _Alive:
        def poll(self): return None
    _coord.runners = {"customer-A": _Alive(), "customer-B": _Alive()}
    _coord._write_assignment("customer-A", {"account_id": "customer-A", "entries_allowed": True, "lease_expires_at": 1234567990})
    _coord._dispatch_command({"account_id": "customer-A", "command_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                              "type": "START", "expires_at": 1234567990.0})
    _qa = json.load(open(os.path.join(_coord._account_dir("customer-A"), "commands.json")))
    _qbpath = os.path.join(_coord._account_dir("customer-B"), "commands.json")
    _aa = json.load(open(os.path.join(_coord._account_dir("customer-A"), "assignment.json")))
    check("multi-account coordinator isolates assignments and command routing", len(_qa) == 1 and _qa[0]["command_id"] == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" and not os.path.exists(_qbpath) and _aa["_server_time"] == 1234567890.0)
    _coord.engine_cfg = dict(_contract_good)
    _coord._persist_engine_config()
    _cached_cfg = json.load(open(os.path.join(_coord.dir, "engine_config.json"), encoding="utf-8"))
    check("account workers receive validated cached engine config without a startup Render request",
          _cached_cfg.get("hash") == _contract_good["hash"] and _cached_cfg.get("connector_engine_protocol") == BOT_ENGINE_PROTOCOL_REQUIRED)
    _coord.store.c.close()
    if _old_data is None: os.environ.pop("GS_DATA_DIR", None)
    else: os.environ["GS_DATA_DIR"] = _old_data
    # Low-RAM policy: 1.2 GiB available admits one account with a 512 MiB reserve;
    # less than the reserve admits none, while already-running workers are retained.
    _old_metrics_fn = _system_resource_metrics
    _old_find_fn = find_terminals
    _old_reserve = os.environ.get("GS_RAM_RESERVE_GB")
    _old_per_account = os.environ.get("GS_RAM_PER_ACCOUNT_GB")
    _old_disk_reserve = os.environ.get("GS_DISK_RESERVE_GB")
    _old_disk_per = os.environ.get("GS_DISK_PER_ACCOUNT_GB")
    _old_ready = os.environ.get("GS_MT5_API_READY")
    _old_gs_max_accounts = os.environ.get("GS_MAX_ACCOUNTS")
    try:
        os.environ["GS_MAX_ACCOUNTS"] = "32"
        os.environ["GS_RAM_RESERVE_GB"] = "0.5"
        os.environ["GS_RAM_PER_ACCOUNT_GB"] = "0.45"
        os.environ["GS_DISK_RESERVE_GB"] = "0.1"
        os.environ["GS_DISK_PER_ACCOUNT_GB"] = "0.1"
        os.environ["GS_MT5_API_READY"] = "1"
        _system_resource_metrics = lambda root: {"free_disk_bytes": 10 * 1024**3, "total_disk_bytes": 20 * 1024**3, "used_disk_bytes": 10 * 1024**3, "available_ram_bytes": int(1.2 * 1024**3), "total_ram_bytes": 8 * 1024**3, "used_ram_bytes": int(6.8 * 1024**3), "ram_free_percent": 15.0, "memory_percent": 85.0, "cpu_cores": 8, "cpu_percent": 10.0}
        # Model an installed terminal. A Windows host without MT5 must remain
        # draining; this test is specifically about low-resource capacity, not
        # about bypassing the terminal-readiness safety gate.
        _test_terminal_dir = tempfile.mkdtemp()
        _test_terminal_path = os.path.join(_test_terminal_dir, "terminal64.exe")
        find_terminals = lambda: [_test_terminal_path]
        _lowram = resource_report(tempfile.mkdtemp(), 0)
        check("low-RAM host is capped by measured RAM headroom", _lowram["effective_capacity"] == 1 and _lowram["available_account_slots"] == 1 and not _lowram["draining"])
        _system_resource_metrics = lambda root: {"free_disk_bytes": int(10 * 1024**3), "total_disk_bytes": 20 * 1024**3, "available_ram_bytes": int(0.89 * 1024**3), "total_ram_bytes": 8 * 1024**3, "cpu_cores": 8, "cpu_percent": 10.0}
        _prior_pc_ram = resource_report(tempfile.mkdtemp(), 0)
        check("low-RAM PC is not allocated beyond its safe measured capacity", _prior_pc_ram["effective_capacity"] == 0 and _prior_pc_ram["available_account_slots"] == 0 and _prior_pc_ram["draining"] and "LOW_AVAILABLE_RAM" in _prior_pc_ram["resource_warnings"])
        check("low-RAM resource pressure is advisory rather than a hard blocker", resource_capacity_blocker(_prior_pc_ram) is None)
        _system_resource_metrics = lambda root: {"free_disk_bytes": int(1.0 * 1024**3), "total_disk_bytes": 20 * 1024**3, "available_ram_bytes": int(1.2 * 1024**3), "total_ram_bytes": 8 * 1024**3, "cpu_cores": 8, "cpu_percent": 10.0}
        _lowdisk = resource_report(tempfile.mkdtemp(), 0)
        check("low-storage host is capped by measured disk headroom", _lowdisk["effective_capacity"] == 1 and _lowdisk["available_account_slots"] == 1 and not _lowdisk["draining"])
        _system_resource_metrics = lambda root: {"free_disk_bytes": int(0.4 * 1024**3), "total_disk_bytes": 20 * 1024**3, "available_ram_bytes": int(1.2 * 1024**3), "total_ram_bytes": 8 * 1024**3, "cpu_cores": 8, "cpu_percent": 10.0}
        _disk_too_low = resource_report(tempfile.mkdtemp(), 0)
        check("low-storage PC is capped by remaining disk headroom", _disk_too_low["effective_capacity"] == 0 and _disk_too_low["available_account_slots"] == 0 and _disk_too_low["draining"] and "LOW_DISK_SPACE" in _disk_too_low["resource_warnings"])
        _system_resource_metrics = lambda root: {"free_disk_bytes": 10 * 1024**3, "total_disk_bytes": 20 * 1024**3, "available_ram_bytes": int(0.4 * 1024**3), "total_ram_bytes": 8 * 1024**3, "cpu_cores": 8, "cpu_percent": 10.0}
        _too_low = resource_report(tempfile.mkdtemp(), 0)
        check("very low available RAM blocks new account admission", _too_low["effective_capacity"] == 0 and _too_low["draining"] and "LOW_AVAILABLE_RAM" in _too_low["resource_warnings"])
        _existing = resource_report(tempfile.mkdtemp(), 1)
        check("existing workers are preserved but no new account is admitted beyond safe capacity", _existing["effective_capacity"] == 1 and _existing["available_account_slots"] == 0 and _existing["draining"])
    finally:
        _system_resource_metrics = _old_metrics_fn; find_terminals = _old_find_fn
        for _key, _value in (("GS_RAM_RESERVE_GB", _old_reserve), ("GS_RAM_PER_ACCOUNT_GB", _old_per_account), ("GS_DISK_RESERVE_GB", _old_disk_reserve), ("GS_DISK_PER_ACCOUNT_GB", _old_disk_per), ("GS_MT5_API_READY", _old_ready), ("GS_MAX_ACCOUNTS", _old_gs_max_accounts)):
            if _value is None: os.environ.pop(_key, None)
            else: os.environ[_key] = _value
    # Resource-based capacity must not use the former fixed 12-account ceiling.
    _old_cap = os.environ.get("GS_MAX_ACCOUNTS")
    os.environ.pop("GS_MAX_ACCOUNTS", None)
    _rr = resource_report(tempfile.mkdtemp(), 0)
    check("resource scheduler reports capacity from disk/RAM/CPU rather than fixed 12", "effective_capacity" in _rr and "free_disk_bytes" in _rr and _rr["effective_capacity"] >= 0)
    os.environ["GS_MAX_ACCOUNTS"] = "1"
    check("resource scheduler marks a host at its configured ceiling as draining", resource_report(tempfile.mkdtemp(), 1)["draining"] is True)
    if _old_cap is not None: os.environ["GS_MAX_ACCOUNTS"] = _old_cap
    else: os.environ.pop("GS_MAX_ACCOUNTS", None)
    # Render scheduler must spread new accounts across healthy controllers by resource load.
    try:
        _old_web = os.environ.get("WEB_SHARED_SECRET"); _old_cred = os.environ.get("CREDENTIAL_KEY")
        _old_mw = os.environ.get("MAX_ACCOUNTS_PER_WORKER"); _old_enroll = os.environ.get("WORKER_ENROLL_KEY")
        _old_bridge_secret = os.environ.get("CENTRAL_BRIDGE_AUTH_SECRET")
        from cryptography.fernet import Fernet as _Fernet
        os.environ["WEB_SHARED_SECRET"] = "test-secret-for-scheduler-1234567890"
        os.environ["CREDENTIAL_KEY"] = _Fernet.generate_key().decode()
        os.environ["MAX_ACCOUNTS_PER_WORKER"] = "0"
        os.environ["WORKER_ENROLL_KEY"] = "connector-selftest-enrollment-key-0123456789"
        # BOT deployment validation now requires the shared bridge secret.
        # This test-only value is restored below and is never written to config.
        os.environ["CENTRAL_BRIDGE_AUTH_SECRET"] = "connector-selftest-central-bridge-secret-0123456789"
        _cfg = _bot_engine.Config(); _db = _bot_engine.DB("sqlite:///:memory:"); _bot = _bot_engine.Bot(_cfg, _db)
        _ts = _bot_engine.now()
        with _db.tx() as _tx:
            for _wid in ("worker-a", "worker-b"):
                _tx.exec("INSERT INTO workers(id,installation_id,token_hash,version,hostname,capacity,revoked,info,last_seen,created_at) VALUES(?,?,?,?,?,?,0,?,?,?)",
                         (_wid, _wid, "hash", VERSION, _wid, 2, json.dumps({"effective_capacity": 2, "available_account_slots": 2, "draining": False, "mt5_ready": True, "free_disk_bytes": 100000000000, "available_ram_bytes": 8000000000, "cpu_percent": 5.0}), _ts, _ts))
            _tx.exec("INSERT INTO users(id,is_active,created_at,updated_at) VALUES('scheduler-user',1,?,?)", (_ts, _ts))
            for _i in (1, 2):
                _tx.exec("INSERT INTO accounts(id,user_id,server,login,enc_password,mode,desired_state,mode_mismatch,is_active,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                         ("scheduler-account-%s" % _i, "scheduler-user", "DemoServer", str(7000 + _i), "encrypted", "demo", "RUNNING", 0, 1, _ts + _i))
            _tx.exec("INSERT INTO accounts(id,user_id,server,login,enc_password,mode,desired_state,mode_mismatch,is_active,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                     ("scheduler-account-stopped", "scheduler-user", "DemoServer", "7999", "encrypted", "demo", "STOPPED", 0, 1, _ts + 3))
            class _Req: pass
            _ra = _Req(); _ra.worker = _tx.one("SELECT * FROM workers WHERE id='worker-a'")
            _ra.json = {"version": VERSION, "heartbeat_sequence": 1, "worker_info": {"effective_capacity": 2, "available_account_slots": 2, "draining": False, "mt5_ready": True, "free_disk_bytes": 100000000000, "available_ram_bytes": 8000000000, "cpu_percent": 5.0}, "holding": [], "accounts": [], "events": []}
            _placed_a = _bot.heartbeat(_tx, _ra)
        with _db.tx() as _tx:
            _rb = _Req(); _rb.worker = _tx.one("SELECT * FROM workers WHERE id='worker-b'")
            _rb.json = {"version": VERSION, "heartbeat_sequence": 1, "worker_info": {"effective_capacity": 2, "available_account_slots": 2, "draining": False, "mt5_ready": True, "free_disk_bytes": 100000000000, "available_ram_bytes": 8000000000, "cpu_percent": 5.0}, "holding": [], "accounts": [], "events": []}
            _placed_b = _bot.heartbeat(_tx, _rb)
        _assigned_ids = [x["account_id"] for x in (_placed_a.get("assignments") or []) + (_placed_b.get("assignments") or [])]
        check("Render resource scheduler distributes RUNNING accounts and does not dispatch saved STOPPED accounts",
              len(_assigned_ids) == 2 and len(set(_assigned_ids)) == 2 and "scheduler-account-stopped" not in _assigned_ids)
        _db.conn.close()
        for _name, _old in (("WEB_SHARED_SECRET", _old_web), ("CREDENTIAL_KEY", _old_cred), ("MAX_ACCOUNTS_PER_WORKER", _old_mw), ("WORKER_ENROLL_KEY", _old_enroll), ("CENTRAL_BRIDGE_AUTH_SECRET", _old_bridge_secret)):
            if _old is None: os.environ.pop(_name, None)
            else: os.environ[_name] = _old
    except Exception as _e:
        check("Render resource scheduler distributes customers across two controllers", False)
        log.exception("scheduler self-test failed: %s", _e)
    # secret redaction
    Redactor.secrets.add("hunter2xx"); r = logging.LogRecord("x", 20, "", 0, "login password=hunter2xx ok hunter2xx", (), None); Redactor().filter(r)
    check("secrets redacted from logs", "hunter2xx" not in r.msg)
    # BOT-authoritative trial licensing policy (including revoked activations).
    try:
        _tdb = _bot_engine.DB("sqlite:///:memory:"); _tdb.init()
        with _tdb.tx() as _tx:
            _bot_engine.enforce_trial_activation_policy(_tx, "trial-user", "trial-1", 1000000)
            _tx.exec("INSERT INTO entitlements(id,user_id,ref,code,kind,activated_at,expires_at,revoked,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                     ("t1", "trial-user", "trial-1", "BOSSMODE01D", "trial", 1000000, 1086400, 0, 1000000))
            _bot_engine.enforce_trial_activation_policy(_tx, "trial-user", "trial-1", 1000000)
            _cooldown_blocked = False
            try: _bot_engine.enforce_trial_activation_policy(_tx, "trial-user", "trial-2", 1000000 + 95*3600)
            except _bot_engine.HttpError: _cooldown_blocked = True
            _tx.exec("INSERT INTO entitlements(id,user_id,ref,code,kind,activated_at,expires_at,revoked,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                     ("t2", "trial-user", "trial-2", "BOSSMODE01D", "trial", 1000000 + 96*3600, 1000000 + 97*3600, 1, 1000000 + 96*3600))
            _max_blocked = False
            try: _bot_engine.enforce_trial_activation_policy(_tx, "trial-user", "trial-3", 1000000 + 192*3600)
            except _bot_engine.HttpError: _max_blocked = True
        check("trial policy: 96-hour cooldown and max two activations incl revoked", _cooldown_blocked and _max_blocked)
    except Exception:
        check("trial policy: 96-hour cooldown and max two activations incl revoked", False)
    # Part 4: action validation is strict and remains non-executing.
    _stager_payload = {"symbol":"XAUUSDm", "side":"BUY", "volume":0.01, "sl":1998.0, "tp":2002.0}
    _stager_payload_digest = hashlib.sha256(json.dumps(_stager_payload, separators=(",", ":"),
        sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()
    _stager_action = {"id":"action-test-1", "worker_id":"worker-stager-test",
        "account_id":"account-test", "lease_id":"lease-test",
        "action_type":"OPEN", "idempotency_key":"idem-test-1", "expires_at":time.time()+30,
        "payload":_stager_payload, "payload_sha256":_stager_payload_digest}
    try:
        _stager_verdict = CentralBridgeActionStager.validate(_stager_action, "account-test", "lease-test")
        check("central action validator accepts valid OPEN without enabling execution",
              _stager_verdict["payload_valid"] and _stager_verdict["execution_enabled"] is False)
        _worker_binding_rejected = False
        try:
            CentralBridgeActionStager.validate(_stager_action, "account-test", "lease-test",
                                               expected_worker_id="another-worker")
        except ValueError as _worker_binding_exc:
            _worker_binding_rejected = "worker" in str(_worker_binding_exc).lower()
        check("TASK 5.14.3.66 direct stager rejects an action assigned to another worker",
              _worker_binding_rejected)
        _missing_worker_rejected = False
        try:
            CentralBridgeActionStager.validate(dict(_stager_action, worker_id=""),
                                               "account-test", "lease-test")
        except ValueError as _missing_worker_exc:
            _missing_worker_rejected = "worker" in str(_missing_worker_exc).lower()
        check("TASK 5.14.3.66 direct stager rejects a missing worker identity",
              _missing_worker_rejected)
        _oversized_stager_action = dict(_stager_action, payload=dict(_stager_action["payload"], note="x" * 16385))
        _oversized_stager_rejected = False
        try: CentralBridgeActionStager.validate(_oversized_stager_action, "account-test", "lease-test")
        except ValueError as _oversized_exc: _oversized_stager_rejected = "16 KiB" in str(_oversized_exc)
        check("TASK 61 connector stager independently rejects oversized payloads", _oversized_stager_rejected)
        _unicode_stager_payload = dict(_stager_action["payload"], note="gold ✓")
        _unicode_stager_digest = hashlib.sha256(json.dumps(_unicode_stager_payload, separators=(",", ":"),
            sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()
        _unicode_stager_action = dict(_stager_action, payload=_unicode_stager_payload, payload_sha256=_unicode_stager_digest)
        _unicode_stager_accepted = False
        try: _unicode_stager_accepted = CentralBridgeActionStager.validate(_unicode_stager_action, "account-test", "lease-test")["payload_valid"]
        except ValueError: pass
        check("TASK 61 connector accepts valid UTF-8 payloads within the shared byte limit", _unicode_stager_accepted)
        _missing_stager_digest_rejected = False
        try:
            _missing_digest_action = dict(_stager_action)
            _missing_digest_action.pop("payload_sha256", None)
            CentralBridgeActionStager.validate(_missing_digest_action, "account-test", "lease-test")
        except ValueError as _missing_stager_digest_exc:
            _missing_stager_digest_rejected = "digest" in str(_missing_stager_digest_exc).lower()
        check("TASK 5.14.3.63 direct stager rejects an action with no immutable payload digest",
              _missing_stager_digest_rejected)
        _tampered_stager_digest_rejected = False
        try:
            _tampered_stager_action = dict(_stager_action, payload=dict(_stager_payload, volume=0.02))
            CentralBridgeActionStager.validate(_tampered_stager_action, "account-test", "lease-test")
        except ValueError as _tampered_stager_digest_exc:
            _tampered_stager_digest_rejected = "digest verification" in str(_tampered_stager_digest_exc).lower()
        check("TASK 5.14.3.63 direct stager rejects payload tampering despite valid action shape",
              _tampered_stager_digest_rejected)
    except Exception:
        check("central action validator accepts valid OPEN without enabling execution", False)
    _bad_action = dict(_stager_action); _bad_action["lease_id"] = "another-lease"
    try: CentralBridgeActionStager.validate(_bad_action, "account-test", "lease-test"); _lease_rejected=False
    except ValueError: _lease_rejected=True
    check("central action validator rejects cross-lease action", _lease_rejected)
    _bad_action = dict(_stager_action); _bad_action["expires_at"] = time.time()-1
    try: CentralBridgeActionStager.validate(_bad_action, "account-test", "lease-test"); _expiry_rejected=False
    except ValueError: _expiry_rejected=True
    check("central action validator rejects expired action", _expiry_rejected)
    _bad_action = dict(_stager_action); _bad_action["payload"] = dict(_stager_action["payload"], volume=float("nan"))
    try: CentralBridgeActionStager.validate(_bad_action, "account-test", "lease-test"); _nan_rejected=False
    except ValueError: _nan_rejected=True
    check("central action validator rejects non-finite volume", _nan_rejected)
    _bad_action = dict(_stager_action); _bad_action["payload"] = dict(_stager_action["payload"], password="sentinel")
    try: CentralBridgeActionStager.validate(_bad_action, "account-test", "lease-test"); _secret_rejected=False
    except ValueError: _secret_rejected=True
    check("central action validator rejects credential fields", _secret_rejected)
    check("central action stager is separate from MT5 broker adapter", not hasattr(CentralBridgeActionStager(None, "account-test", "lease-test"), "broker"))
    try:
        _handoff_path = os.path.join(os.path.abspath(os.getcwd()), ".central_action_handoff_selftest_%s.sqlite" % uuid.uuid4().hex)
        _handoff_store = StateStore(_handoff_path)
        _handoff_action = {"id":"handoff-test", "account_id":"handoff-account", "lease_id":"handoff-lease",
                           "worker_id":"handoff-worker", "action_type":"OPEN", "payload":{"symbol":"XAUUSD"}}
        _handoff_auth = {"action_id":"handoff-test", "account_id":"handoff-account", "lease_id":"handoff-lease",
                         "worker_id":"handoff-worker", "approved":True, "strategy":"tick_momentum",
                         "momentum_signal_id":"selftest-signal"}
        _handoff_state, _handoff_new = _handoff_store.save_central_action_handoff(
            _handoff_action, _handoff_auth, "c"*64, "handoff-account", "handoff-lease", "handoff-worker")
        _handoff_store.c.close()
        _handoff_store = StateStore(_handoff_path)  # restart durability check
        _handoff_rows = _handoff_store.pending_central_action_handoffs(
            "handoff-account", "handoff-lease", "handoff-worker")
        _handoff_replay, _handoff_replay_new = _handoff_store.save_central_action_handoff(
            _handoff_action, _handoff_auth, "c"*64, "handoff-account", "handoff-lease", "handoff-worker")
        _handoff_conflict = False
        try:
            _changed = dict(_handoff_action); _changed["payload"] = {"symbol":"XAGUSD"}
            _handoff_store.save_central_action_handoff(
                _changed, _handoff_auth, "c"*64, "handoff-account", "handoff-lease", "handoff-worker")
        except ValueError:
            _handoff_conflict = True
        check("TASK 2B8A durable handoff survives restart and rejects conflicting replay",
              _handoff_state == "queued" and _handoff_new and len(_handoff_rows) == 1
              and _handoff_rows[0]["action"] == _handoff_action
              and _handoff_rows[0]["authorization"] == _handoff_auth
              and _handoff_replay == "queued" and not _handoff_replay_new and _handoff_conflict)
        _handoff_store.c.close()
        try: os.remove(_handoff_path)
        except OSError: pass
    except Exception as _handoff_exc:
        check("TASK 2B8A durable handoff survives restart and rejects conflicting replay", False)
        log.warning("central action handoff selftest failed: %s", _safe_diagnostic(_handoff_exc))
    try:
        _journal_path = os.path.join(os.path.abspath(os.getcwd()), ".central_action_journal_selftest_%s.sqlite" % uuid.uuid4().hex)
        _journal = StateStore(_journal_path)
        _journal_state, _journal_result = _journal.prepare_central_action(
            "action-journal-test", "idem-journal-test", "a"*64, "account-test", "lease-test",
            {"execution_enabled": False}, "worker-origin-test")
        _journal.mark_central_action_reported("action-journal-test", {"action_id":"action-journal-test","status":"staged","idempotent":False})
        _journal.c.close()
        _journal = StateStore(_journal_path)  # simulate connector process restart
        _journal_state2, _journal_result2 = _journal.prepare_central_action(
            "action-journal-test", "idem-journal-test", "a"*64, "account-test", "lease-test",
            {"execution_enabled": False}, "worker-origin-test")
        check("connector persists staged action acknowledgement across journal reuse",
              _journal_state == "prepared" and _journal_state2 == "reported" and _journal_result2.get("execution_enabled") is False)
        _exec_fp = "b" * 64
        _exec_state, _exec_saved = _journal.prepare_central_action(
            "action-submit-ack-test", "idem-submit-ack-test", _exec_fp,
            "account-submit-test", "lease-test", {"execution_enabled": False}, "worker-origin-test")
        _claim_ok = _journal.mark_central_action_execution_started(
            "action-submit-ack-test", _exec_fp, "account-submit-test", "lease-test")
        _journal.record_central_action_execution_result(
            "action-submit-ack-test", _exec_fp, "account-submit-test", "lease-test",
            {"status":"submitted", "execution_attempted":True, "retry_allowed":False})
        _submission_ack = {"action_id":"action-submit-ack-test", "status":"submitted", "idempotent":False}
        _ack_saved = _journal.record_central_action_submission_ack("action-submit-ack-test", _submission_ack)
        _ack_replay = _journal.record_central_action_submission_ack("action-submit-ack-test", _submission_ack)
        _submit_row = _journal.c.execute(
            "SELECT state,server_ack_json FROM central_action_journal WHERE action_id='action-submit-ack-test'").fetchone()
        check("TASK 2B5 submission acknowledgement is durable but leaves execution unresolved",
              _claim_ok and _ack_saved and not _ack_replay and _submit_row[0] == "recovery_required"
              and json.loads(_submit_row[1]).get("status") == "submitted")
        _bad_confirm_ack = False
        try:
            _journal.record_central_action_submission_ack(
                "action-submit-ack-test", {"action_id":"action-submit-ack-test", "status":"confirmed"})
        except ValueError:
            _bad_confirm_ack = True
        _bad_replay_ack = False
        try:
            _journal.record_central_action_submission_ack(
                "action-submit-ack-test", {"action_id":"action-submit-ack-test", "status":"ambiguous"})
        except ValueError:
            _bad_replay_ack = True
        check("TASK 2B5 rejects confirmation claims and conflicting acknowledgement replay",
              _bad_confirm_ack and _bad_replay_ack)
        _bad_ack_rejected = False
        try:
            _journal.prepare_central_action("action-ack-test", "idem-ack-test", "d"*64,
                "account-ack-test", "lease-test", {"execution_enabled":False}, "worker-origin-test")
            _journal.mark_central_action_reported("action-ack-test", {"action_id":"different-action","status":"staged"})
        except ValueError:
            _bad_ack_rejected = True
        _ack_state = _journal.c.execute("SELECT state FROM central_action_journal WHERE action_id='action-ack-test'").fetchone()[0]
        check("journal refuses to mark reported on mismatched server acknowledgement", _bad_ack_rejected and _ack_state == "prepared")
        _good_ack = {"action_id":"action-ack-test","status":"staged","idempotent":False}
        check("journal advances only after exact staged server acknowledgement",
              _journal.mark_central_action_reported("action-ack-test", _good_ack) is True)
        _ack_replay_rejected = False
        try:
            _journal.mark_central_action_reported("action-ack-test", {"action_id":"action-ack-test","status":"failed"})
        except ValueError:
            _ack_replay_rejected = True
        check("journal rejects conflicting acknowledgement replay", _ack_replay_rejected)
        class _AckBridge:
            def __init__(self, store, ack):
                self.store, self.worker_id, self.ack = store, "worker-origin-test", ack
            def poll_actions(self, account_id, lease_id):
                _ack_payload = {"symbol":"XAUUSDm","side":"BUY","volume":0.01,"sl":1998.0,"tp":2002.0}
                _ack_digest = hashlib.sha256(json.dumps(_ack_payload, separators=(",", ":"),
                    sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()
                return [{"id":"action-stager-ack-test", "worker_id":self.worker_id,
                         "account_id":account_id, "lease_id":lease_id,
                         "action_type":"OPEN", "idempotency_key":"idem-stager-ack-test",
                         "expires_at":time.time()+60, "payload":_ack_payload, "payload_sha256":_ack_digest,
                         "authorization":{"schema":1,"action_id":"action-stager-ack-test",
                             "approved":True,"strategy":"tick_momentum",
                             "momentum_signal_id":"selftest-momentum"}}]
            def report_action_result(self, account_id, lease_id, action_id, status, result=None):
                return self.ack
        _stager_bad_bridge = _AckBridge(_journal, {"action_id":"wrong-action","status":"staged"})
        _stager_bad = CentralBridgeActionStager(_stager_bad_bridge, "account-stager-test", "lease-test")
        _stager_ack_blocked = False
        try: _stager_bad.poll_and_stage()
        except RuntimeError: _stager_ack_blocked = True
        _stager_state = _journal.c.execute("SELECT state FROM central_action_journal WHERE action_id='action-stager-ack-test'").fetchone()[0]
        _stager_handoff_rows = _journal.pending_central_action_handoffs(
            "account-stager-test", "lease-test", "worker-origin-test")
        check("stager persists validated action and authorization before mismatched BOT acknowledgement",
              _stager_ack_blocked and _stager_state == "prepared"
              and len(_stager_handoff_rows) == 1
              and _stager_handoff_rows[0]["action"]["id"] == "action-stager-ack-test"
              and _stager_handoff_rows[0]["authorization"]["momentum_signal_id"] == "selftest-momentum")
        _recovery_rows = _journal.central_action_recovery_records("account-test")
        check("connector recovery export contains immutable identity but no credentials or action payload",
              len(_recovery_rows) == 1 and _recovery_rows[0].get("action_id") == "action-journal-test"
              and "password" not in _recovery_rows[0] and "payload" not in _recovery_rows[0])
        check("connector journal preserves original worker identity for cross-worker recovery",
              len(_recovery_rows) == 1 and _recovery_rows[0].get("origin_worker_id") == "worker-origin-test")
        _journal_conflict = False
        try:
            _journal.prepare_central_action("action-journal-test", "idem-journal-test", "b"*64,
                "account-test", "lease-test", {"execution_enabled": False})
        except ValueError:
            _journal_conflict = True
        check("connector journal rejects action ID reuse with changed fingerprint", _journal_conflict)
        _idem_conflict = False
        try:
            _journal.prepare_central_action("action-journal-other", "idem-journal-test", "c"*64,
                "account-test", "lease-test", {"execution_enabled": False}, "worker-origin-test")
        except Exception:
            _idem_conflict = True
        check("connector journal enforces account-scoped idempotency uniqueness", _idem_conflict)
        # Recovery paging: after one fully acknowledged page, the next oldest
        # unresolved page must become visible instead of retrying page one forever.
        _recovery_store_path = os.path.join(os.path.abspath(os.getcwd()), ".central_recovery_page_selftest_%s.sqlite" % uuid.uuid4().hex)
        _recovery_store = StateStore(_recovery_store_path)
        _recovery_records = []
        for _ri in range(105):
            _rid = "recovery-page-%03d" % _ri
            _recovery_store.prepare_central_action(_rid, "recovery-idem-%03d" % _ri,
                hashlib.sha256(_rid.encode()).hexdigest(), "recovery-account", "origin-lease",
                {"execution_enabled":False}, "origin-worker")
        _page1 = _recovery_store.central_action_recovery_records("recovery-account", "current-lease", 100)
        _ack1 = {"message_id":"recovery-msg-1", "worker_id":"origin-worker",
                 "account_id":"recovery-account", "lease_id":"current-lease",
                 "kind":"recovery_snapshot", "sequence":1,
                 "accepted_count":100, "rejected_count":0,
                 "execution_enabled":False, "automatic_retry":False}
        _ack1["records_fingerprint"] = recovery_page_fingerprint(validate_recovery_records_for_transport(_page1))
        _ack1["_submitted_message_identity"] = {k:_ack1[k] for k in
            ("message_id","worker_id","account_id","lease_id","kind","sequence")}
        _recovery_store.mark_central_recovery_acknowledged("current-lease", _page1, _ack1)
        _conflicting_ack51 = dict(_ack1, message_id="different-recovery-message", sequence=2)
        _conflicting_ack51["_submitted_message_identity"] = {k:_conflicting_ack51[k] for k in
            ("message_id","worker_id","account_id","lease_id","kind","sequence")}
        _conflicting_ack_blocked51 = False
        try:
            _recovery_store.mark_central_recovery_acknowledged("current-lease", _page1, _conflicting_ack51)
        except ValueError:
            _conflicting_ack_blocked51 = True
        _stored_ack51 = _recovery_store.c.execute(
            "SELECT ack_json FROM central_action_recovery_acks WHERE action_id=? AND current_lease_id=?",
            (_page1[0]["action_id"], "current-lease")).fetchone()
        check("TASK 5.14.3.51 journal rejects conflicting acknowledgement replay for an already acknowledged lease",
              _conflicting_ack_blocked51 and _stored_ack51 is not None
              and json.loads(_stored_ack51[0])["message_id"] == "recovery-msg-1")
        _page2 = _recovery_store.central_action_recovery_records("recovery-account", "current-lease", 100)
        check("connector recovery pagination advances past acknowledged first 100 actions",
              len(_page1) == 100 and len(_page2) == 5 and
              not (set(x["action_id"] for x in _page1) & set(x["action_id"] for x in _page2)))
        _bad_recovery_ack = dict(_ack1, accepted_count=99)
        _bad_recovery_blocked = False
        try: _recovery_store.mark_central_recovery_acknowledged("current-lease", _page2, _bad_recovery_ack)
        except ValueError: _bad_recovery_blocked = True
        check("connector retains recovery page when server acknowledgement is incomplete", _bad_recovery_blocked and
              len(_recovery_store.central_action_recovery_records("recovery-account", "current-lease", 100)) == 5)
        _identity_ack_base = dict(_ack1, accepted_count=len(_page2),
                                  records_fingerprint=recovery_page_fingerprint(validate_recovery_records_for_transport(_page2)))
        _bad_identity_recovery_acks = []
        for _field, _value in (("account_id", "foreign-account"), ("lease_id", "old-lease"),
                               ("worker_id", ""), ("kind", "action_result"),
                               ("sequence", True), ("sequence", 0)):
            _candidate_ack = dict(_identity_ack_base, **{_field: _value})
            try:
                _recovery_store.mark_central_recovery_acknowledged("current-lease", _page2, _candidate_ack)
            except ValueError:
                _bad_identity_recovery_acks.append(_field)
        check("TASK 5.14.3.47 persistent recovery journal independently rejects wrong account, lease, worker, kind and invalid sequence acknowledgements",
              len(_bad_identity_recovery_acks) == 6 and
              len(_recovery_store.central_action_recovery_records("recovery-account", "current-lease", 100)) == 5)
        _wrong_message_ack48 = dict(_identity_ack_base, message_id="different-message")
        _wrong_message_ack48["_submitted_message_identity"] = {k:_identity_ack_base[k] for k in
            ("message_id","worker_id","account_id","lease_id","kind","sequence")}
        _wrong_message_blocked48 = False
        try:
            _recovery_store.mark_central_recovery_acknowledged("current-lease", _page2, _wrong_message_ack48)
        except ValueError:
            _wrong_message_blocked48 = True
        check("TASK 5.14.3.48 recovery journal refuses an acknowledgement for a different submitted message ID",
              _wrong_message_blocked48 and
              len(_recovery_store.central_action_recovery_records("recovery-account", "current-lease", 100)) == 5)
        _missing_identity_ack48 = dict(_identity_ack_base)
        _missing_identity_ack48.pop("_submitted_message_identity", None)
        _missing_identity_blocked48 = False
        try:
            _recovery_store.mark_central_recovery_acknowledged("current-lease", _page2, _missing_identity_ack48)
        except ValueError:
            _missing_identity_blocked48 = True
        check("TASK 5.14.3.48 recovery journal refuses direct unbound acknowledgements",
              _missing_identity_blocked48)
        _recovery_store.c.close()
        try: os.remove(_recovery_store_path)
        except OSError: pass
        _journal.c.close()
        for _suffix in ("", "-wal", "-shm"):
            try: os.remove(_journal_path + _suffix)
            except OSError: pass
        # Section 13: filesystem account-directory collision resistance.
        _isolation_root = tempfile.mkdtemp(prefix="gs-account-dir-isolation-")
        _isolation_connector = Connector.__new__(Connector)
        _isolation_connector.dir = _isolation_root
        _path_slash = _isolation_connector._account_dir("customer/account")
        _path_underscore = _isolation_connector._account_dir("customer_account")
        _path_repeat = _isolation_connector._account_dir("customer/account")
        check("different account IDs that sanitize alike receive different isolated directories",
              _path_slash != _path_underscore and os.path.basename(_path_slash) != os.path.basename(_path_underscore))
        check("same account ID resolves to its stable directory across restart",
              _path_slash == _path_repeat)
        _normal_id_path = _isolation_connector._account_dir("0123456789abcdef0123456789abcdef")
        check("normal server-issued account UUID keeps its legacy directory name",
              os.path.basename(_normal_id_path) == "0123456789abcdef0123456789abcdef")
        try:
            _isolation_connector._account_dir("")
            _empty_id_rejected = False
        except ValueError:
            _empty_id_rejected = True
        check("empty account identity cannot resolve to a shared connector data directory", _empty_id_rejected)
    except Exception:
        check("connector durable central action journal", False)
    # TASK 58 proportion 1: validate account-scoped command identity and central dispatch.
    _task58_base_command = {"command_id":"0123456789abcdef0123456789abcdef",
        "account_id":"acct-task58", "type":"START", "expires_at":time.time()+60}
    _task58_valid_command = validate_account_control_command(_task58_base_command, "acct-task58")
    check("TASK 58 valid account control command passes exact identity validation",
          _task58_valid_command["type"] == "START" and _task58_valid_command["account_id"] == "acct-task58")
    _task58_wrong_account_rejected = False
    try: validate_account_control_command(_task58_base_command, "acct-other")
    except ValueError: _task58_wrong_account_rejected = True
    check("TASK 58 command for another account is rejected before routing", _task58_wrong_account_rejected)
    _task58_unknown_type_rejected = False
    try: validate_account_control_command(dict(_task58_base_command, type="DELETE_ACCOUNT"), "acct-task58")
    except ValueError: _task58_unknown_type_rejected = True
    check("TASK 58 unknown command type is rejected before dispatch", _task58_unknown_type_rejected)
    _task58_bad_id_rejected = False
    try: validate_account_control_command(dict(_task58_base_command, command_id="../escape"), "acct-task58")
    except ValueError: _task58_bad_id_rejected = True
    check("TASK 58 malformed command identity is rejected before local file routing", _task58_bad_id_rejected)
    _task58_expired_rejected = False
    try: validate_account_control_command(dict(_task58_base_command, expires_at=time.time()-1), "acct-task58", time.time())
    except ValueError: _task58_expired_rejected = True
    check("TASK 58 expired command is rejected before queueing", _task58_expired_rejected)
    class _Task58DispatchEngine:
        def __init__(self): self.calls = []
        def handle_command(self, command_type):
            self.calls.append(command_type)
            return "confirmed", {"command":command_type}
    _task58_dispatch_engine = _Task58DispatchEngine()
    _task58_dispatch_result = dispatch_account_control_command(_task58_dispatch_engine, "STOP")
    _task58_unknown_dispatch = dispatch_account_control_command(_task58_dispatch_engine, "UNKNOWN")
    check("TASK 58 central dispatcher routes allowlisted commands exactly once",
          _task58_dispatch_result[0] == "confirmed" and _task58_dispatch_engine.calls == ["STOP"])
    check("TASK 58 central dispatcher rejects unsupported commands without calling engine",
          _task58_unknown_dispatch[0] == "rejected" and _task58_dispatch_engine.calls == ["STOP"])
    _stage7_control_types = ("START", "STOP", "CLOSE_ALL", "EMERGENCY_STOP", "RESET")
    _stage7_matrix_engine = _Task58DispatchEngine()
    _stage7_matrix_results = [dispatch_account_control_command(_stage7_matrix_engine, _kind)
                              for _kind in _stage7_control_types]
    check("STAGE 7 connector dispatcher supports all five dashboard controls in the canonical allowlist",
          ACCOUNT_CONTROL_COMMAND_TYPES == frozenset(_stage7_control_types) and
          _stage7_matrix_engine.calls == list(_stage7_control_types) and
          all(_item[0] == "confirmed" for _item in _stage7_matrix_results))
    # A CLOSE_ALL must publish the central pause fence before the engine begins
    # broker close requests, so central Position Manager actions cannot race it.
    class _Stage7FenceEngine:
        lease_deadline = time.monotonic() + 300
        def __init__(self): self.closing_all = False; self.calls = []; self.lock = threading.RLock()
        def handle_command(self, command_type):
            self.calls.append((command_type, self.closing_all))
            self.closing_all = False
            return "confirmed", {"remaining": []}
    class _Stage7FenceClient:
        def call(self, *args, **kwargs):
            return {"command_id":"0123456789abcdef0123456789abcdef",
                    "status":"acknowledged","expires_at":time.time()+120,"idempotent":False}
    class _Stage7FenceConn:
        server_time = time.time()
        client = _Stage7FenceClient()
        store = type("Store", (), {"mark_account_control_command": lambda *a: None})()
        def __init__(self): self.finished=[]
        def finish_command(self, *args): self.finished.append(args)
    class _Stage7FenceRunner:
        def __init__(self):
            self.conn = _Stage7FenceConn(); self.engine = _Stage7FenceEngine()
            self.active_broker = object(); self.bridge = object()
            self.cmds = queue.Queue(); self.cmds.put(("0123456789abcdef0123456789abcdef","CLOSE_ALL",time.time()+120))
            self.pending_command_ids = {"0123456789abcdef0123456789abcdef"}
            self.pending_command_lock = threading.Lock(); self.fence_events=[]
        def _publish_central_snapshots(self, broker, engine):
            self.fence_events.append(("central_pause_snapshot", bool(engine.closing_all)))
    _stage7_fence_runner = _Stage7FenceRunner()
    AccountRunner._drain_commands(_stage7_fence_runner)
    check("STAGE 7 CLOSE_ALL publishes the central management pause before broker close dispatch",
          _stage7_fence_runner.fence_events == [("central_pause_snapshot", True)] and
          _stage7_fence_runner.engine.calls == [("CLOSE_ALL", True)] and
          len(_stage7_fence_runner.conn.finished) == 1 and
          _stage7_fence_runner.conn.finished[0][1] == "confirmed")
    # TASK 58 proportion 2: local queue delivery is FIFO and command IDs are
    # immutable across retries; conflicting replays must not mutate queued work.
    _task58_dispatch_data_dir = data_dir
    with tempfile.TemporaryDirectory() as _task58_dispatch_tmp:
        try:
            data_dir = lambda: _task58_dispatch_tmp
            _task58_coordinator = Connector()
            _task58_coordinator.server_time = time.time()
            class _Task58LiveRunner:
                def poll(self): return None
            _task58_coordinator.runners["acct-task58"] = _Task58LiveRunner()
            _task58_first = dict(_task58_base_command, expires_at=time.time()+90)
            _task58_second = dict(_task58_base_command,
                command_id="1123456789abcdef0123456789abcdef", type="STOP", expires_at=time.time()+90)
            _task58_first_ok = _task58_coordinator._dispatch_command(_task58_first)
            _task58_exact_replay = _task58_coordinator._dispatch_command(dict(_task58_first))
            _task58_second_ok = _task58_coordinator._dispatch_command(_task58_second)
            _task58_conflict = _task58_coordinator._dispatch_command(dict(_task58_first, type="CLOSE_ALL"))
            _task58_queue_path = os.path.join(_task58_coordinator._account_dir("acct-task58"), "commands.json")
            with open(_task58_queue_path, "r", encoding="utf-8") as _task58_queue_file:
                _task58_queued = json.load(_task58_queue_file)
            check("TASK 58 exact command redelivery is idempotent and does not add a duplicate",
                  _task58_first_ok and _task58_exact_replay and len(_task58_queued) == 2)
            check("TASK 58 reused command ID with a different command type is rejected",
                  not _task58_conflict and _task58_queued[0]["type"] == "START")
            check("TASK 58 queued commands retain FIFO order across dispatches",
                  _task58_second_ok and [x["command_id"] for x in _task58_queued] ==
                  [_task58_first["command_id"], _task58_second["command_id"]])
            _task58_expiry_conflict = _task58_coordinator._dispatch_command(
                dict(_task58_first, expires_at=_task58_first["expires_at"]+10))
            check("TASK 58 reused command ID with changed expiry is rejected", not _task58_expiry_conflict)
            _task58_coordinator.store.c.close()
        finally:
            data_dir = _task58_dispatch_data_dir
    # Command ACK/result responses must be exact before commands execute or local results clear.
    _good_command_ack = {"command_id":"cmd-35","status":"acknowledged","expires_at":1900000000.0,"idempotent":False}
    check("worker command ACK accepts exact server acknowledgement",
          validate_worker_command_ack(_good_command_ack, "cmd-35") is _good_command_ack)
    _bad_command_ack = dict(_good_command_ack, command_id="other-command")
    _command_ack_rejected = False
    try: validate_worker_command_ack(_bad_command_ack, "cmd-35")
    except RuntimeError: _command_ack_rejected = True
    check("worker command ACK rejects a different command identity", _command_ack_rejected)
    _bad_command_ack = dict(_good_command_ack, expires_at=float("nan"))
    _command_ack_expiry_rejected = False
    try: validate_worker_command_ack(_bad_command_ack, "cmd-35")
    except RuntimeError: _command_ack_expiry_rejected = True
    check("worker command ACK rejects invalid expiry", _command_ack_expiry_rejected)
    _good_result_ack = {"command_id":"cmd-35","status":"confirmed","idempotent":False}
    check("worker command result ACK accepts exact terminal result",
          validate_worker_command_result_ack(_good_result_ack, "cmd-35", "confirmed") is _good_result_ack)
    _bad_result_ack = dict(_good_result_ack, status="failed")
    _result_ack_rejected = False
    try: validate_worker_command_result_ack(_bad_result_ack, "cmd-35", "confirmed")
    except RuntimeError: _result_ack_rejected = True
    check("worker command result ACK rejects conflicting terminal status", _result_ack_rejected)

    # TASK 58 proportion 4: ACK transport/identity failures must retain the
    # command without executing it or creating a terminal result.
    class _Task58AckEngine:
        lease_deadline = time.monotonic() + 300
        def __init__(self): self.calls = []
        def handle_command(self, command_type):
            self.calls.append(command_type)
            return "confirmed", {"command": command_type}
    class _Task58AckClient:
        def __init__(self, outcome): self.outcome = outcome
        def call(self, *args, **kwargs):
            if isinstance(self.outcome, Exception): raise self.outcome
            return self.outcome
    class _Task58AckConnector:
        server_time = time.time()
        def __init__(self, outcome):
            self.client = _Task58AckClient(outcome)
            self.store = type("Store", (), {"mark_account_control_command": lambda *a: None})()
            self.finished = []
        def finish_command(self, *args): self.finished.append(args)
    class _Task58AckRunner:
        def __init__(self, outcome):
            self.conn = _Task58AckConnector(outcome)
            self.engine = _Task58AckEngine()
            self.cmds = queue.Queue()
            self.cmds.put(("task58-ack-command", "STOP", time.time() + 120))
            self.pending_command_ids = {"task58-ack-command"}
            self.pending_command_lock = threading.Lock()
    _task58_ack_network_runner = _Task58AckRunner(ConnectionError("offline"))
    AccountRunner._drain_commands(_task58_ack_network_runner)
    _task58_ack_network_retained = (
        _task58_ack_network_runner.cmds.qsize() == 1 and
        _task58_ack_network_runner.engine.calls == [] and
        _task58_ack_network_runner.conn.finished == [] and
        "task58-ack-command" in _task58_ack_network_runner.pending_command_ids)
    check("TASK 58 ACK network failure retains command without execution or terminal result",
          _task58_ack_network_retained)
    _task58_ack_mismatch_runner = _Task58AckRunner(dict(_good_command_ack, command_id="different-command"))
    AccountRunner._drain_commands(_task58_ack_mismatch_runner)
    _task58_ack_mismatch_retained = (
        _task58_ack_mismatch_runner.cmds.qsize() == 1 and
        _task58_ack_mismatch_runner.engine.calls == [] and
        _task58_ack_mismatch_runner.conn.finished == [] and
        "task58-ack-command" in _task58_ack_mismatch_runner.pending_command_ids)
    check("TASK 58 mismatched ACK retains command without execution or terminal result",
          _task58_ack_mismatch_retained)
    _task58_ack_exact_runner = _Task58AckRunner(dict(_good_command_ack, command_id="task58-ack-command"))
    AccountRunner._drain_commands(_task58_ack_exact_runner)
    check("TASK 58 exact ACK permits dispatch and result persistence",
          _task58_ack_exact_runner.engine.calls == ["STOP"] and
          len(_task58_ack_exact_runner.conn.finished) == 1 and
          _task58_ack_exact_runner.conn.finished[0][0] == "task58-ack-command" and
          _task58_ack_exact_runner.conn.finished[0][1] == "confirmed")

    # TASK 58 proportion 3: command acceptance survives worker restart and
    # commands.json cleanup only occurs after durable local persistence.
    with tempfile.TemporaryDirectory() as _task58_p3_tmp:
        _task58_p3_store = StateStore(os.path.join(_task58_p3_tmp,"state.db"))
        _task58_p3_cmd = {"command_id":"abcdef0123456789abcdef0123456789",
            "account_id":"acct-task58-p3","type":"STOP","expires_at":time.time()+120}
        _task58_p3_state = _task58_p3_store.enqueue_account_control_command(_task58_p3_cmd)
        _task58_p3_reopened = StateStore(os.path.join(_task58_p3_tmp,"state.db"))
        _task58_p3_pending = _task58_p3_reopened.pending_account_control_commands("acct-task58-p3")
        check("TASK 58 durable command acceptance survives StateStore reconstruction",
              _task58_p3_state=="queued" and len(_task58_p3_pending)==1 and _task58_p3_pending[0]["command_id"]==_task58_p3_cmd["command_id"])
        _task58_p3_exact = _task58_p3_reopened.enqueue_account_control_command(dict(_task58_p3_cmd))
        _task58_p3_conflict=False
        try: _task58_p3_reopened.enqueue_account_control_command(dict(_task58_p3_cmd,type="RESET"))
        except ValueError: _task58_p3_conflict=True
        check("TASK 58 durable queue accepts exact replay but rejects changed command identity",
              _task58_p3_exact=="queued" and _task58_p3_conflict)
        _task58_p3_reopened.finish_account_control_command(_task58_p3_cmd["command_id"],
            {"status":"confirmed","detail":{},"created_at":time.time()})
        _task58_p3_result = _task58_p3_reopened.kv_get("command_result:"+_task58_p3_cmd["command_id"])
        check("TASK 58 command result and queue terminalization persist together",
              _task58_p3_result.get("status")=="confirmed" and
              _task58_p3_reopened.pending_account_control_commands("acct-task58-p3")==[])
        _task58_p3_reopened.mark_account_control_command(_task58_p3_cmd["command_id"],"completed")
        _task58_p3_completed = _task58_p3_reopened.enqueue_account_control_command(dict(_task58_p3_cmd))
        check("TASK 58 completed command replay cannot re-enter the execution queue",
              _task58_p3_completed=="completed" and
              _task58_p3_reopened.pending_account_control_commands("acct-task58-p3")==[])
        _task58_p3_store.c.close(); _task58_p3_reopened.c.close()

    # TASK 58: duplicate idempotency keys across different action IDs must
    # reject the whole batch before any action result is reported.
    class _DuplicateIdempotencyBridge:
        worker_id = "worker-task58"
        store = None
        def __init__(self): self.reported = []
        def poll_actions(self, account_id, lease_id):
            base = {"account_id":account_id,"lease_id":lease_id,"action_type":"CLOSE_ALL",
                    "payload":{"symbol":"XAUUSDm"},"expires_at":time.time()+60}
            return [dict(base,id="action-a",idempotency_key="same-key"),
                    dict(base,id="action-b",idempotency_key="same-key")]
        def report_action_result(self, *args, **kwargs):
            self.reported.append(args)
            return {"action_id":args[2],"status":args[3]}
    _dup_idem_bridge = _DuplicateIdempotencyBridge()
    _dup_idem_stager = CentralBridgeActionStager(_dup_idem_bridge,"acct-task58","lease-task58")
    _dup_idem_rejected = False
    try: _dup_idem_stager.poll_and_stage()
    except RuntimeError as _dup_idem_exc:
        _dup_idem_rejected = "duplicate action idempotency keys" in str(_dup_idem_exc)
    check("TASK 58 rejects duplicate idempotency keys before staging or reporting any action",
          _dup_idem_rejected and not _dup_idem_bridge.reported)
    # TASK 59: duplicate action IDs are also a batch-level identity conflict.
    class _DuplicateActionIdBridge(_DuplicateIdempotencyBridge):
        def poll_actions(self, account_id, lease_id):
            base = {"account_id":account_id,"lease_id":lease_id,"action_type":"CLOSE_ALL",
                    "payload":{"symbol":"XAUUSDm"},"expires_at":time.time()+60,
                    "idempotency_key":"unique-key"}
            return [dict(base,id="duplicate-action-id"), dict(base,id="duplicate-action-id")]
    _dup_id_bridge = _DuplicateActionIdBridge()
    _dup_id_stager = CentralBridgeActionStager(_dup_id_bridge,"acct-task59","lease-task59")
    _dup_id_rejected = False
    try: _dup_id_stager.poll_and_stage()
    except RuntimeError as _dup_id_exc:
        _dup_id_rejected = "duplicate action IDs" in str(_dup_id_exc)
    check("TASK 59 rejects duplicate action IDs before staging or reporting any action",
          _dup_id_rejected and not _dup_id_bridge.reported)
    # TASK 5.6: bounded jitter prevents synchronized reconnect storms while preserving
    # a fixed authorization wait and strict input validation.
    check("TASK 5.6 reconnect delay clamps lower and upper backoff bounds",
          bounded_reconnect_delay(0, jitter_factor=1.0) == 2.0 and
          bounded_reconnect_delay(999, jitter_factor=1.0) == 30.0)
    check("TASK 5.6 reconnect delay applies bounded jitter",
          bounded_reconnect_delay(10, jitter_factor=0.8) == 8.0 and
          bounded_reconnect_delay(10, jitter_factor=1.2) == 12.0)
    check("TASK 5.6 authentication failures use stable operator-recovery delay",
          bounded_reconnect_delay(2, 401, jitter_factor=1.0) == 60.0 and
          bounded_reconnect_delay(30, 403, jitter_factor=1.0) == 60.0)
    _bad_retry_inputs = []
    for _bad_retry in (float("nan"), float("inf"), True, "5"):
        try: bounded_reconnect_delay(_bad_retry); _bad_retry_inputs.append(False)
        except ValueError: _bad_retry_inputs.append(True)
    check("TASK 5.6 reconnect delay rejects invalid backoff inputs", all(_bad_retry_inputs))
    # TASK 5.14.3.44: recovery reports use the same durable per-account bridge
    # sequence allocator as every other bridge message kind.
    try:
        _recovery_seq_source44 = inspect.getsource(CentralBridgeTransport.report_recovery)
        check("TASK 5.14.3.44 connector recovery reports carry a durable ordered recovery_snapshot sequence",
              'self._next_sequence(account_id,"recovery_snapshot")' in _recovery_seq_source44
              and 'central_bridge_envelope("recovery_snapshot"' in _recovery_seq_source44)
    except Exception:
        check("TASK 5.14.3.44 connector recovery sequence contract", False)

    # TASK 5.14.3.43: heartbeat sequence is durable and never reused after restart.
    with tempfile.TemporaryDirectory() as _hb_seq_tmp:
        _old_data_dir43 = data_dir
        try:
            data_dir = lambda: _hb_seq_tmp
            _hb_seq_conn1 = Connector()
            _hb_seq_1 = _hb_seq_conn1._next_heartbeat_sequence()
            _hb_seq_2 = _hb_seq_conn1._next_heartbeat_sequence()
            _hb_seq_conn1.store.c.close()
            _hb_seq_conn2 = Connector()
            _hb_seq_3 = _hb_seq_conn2._next_heartbeat_sequence()
            check("TASK 5.14.3.43 connector persists monotonic heartbeat sequence across restart",
                  0 < _hb_seq_1 < _hb_seq_2 < _hb_seq_3)
            _hb_seq_conn2.store.c.close()
        finally:
            data_dir = _old_data_dir43
    # TASK 5.14.3.46: recovery acknowledgements are bound to message identity,
    # bounded record counts, and explicit non-execution guarantees.
    _recovery_records46 = [{"action_id":"a1", "origin_worker_id":"origin-worker",
                            "origin_lease_id":"origin-lease", "journal_state":"prepared", "fingerprint":"a"*64},
                           {"action_id":"a2", "origin_worker_id":"origin-worker",
                            "origin_lease_id":"origin-lease", "journal_state":"prepared", "fingerprint":"b"*64}]
    _recovery_fingerprint46 = recovery_page_fingerprint(_recovery_records46)
    _recovery_msg46 = {"message_id":str(uuid.uuid4()),"worker_id":"worker-test",
                       "account_id":"account-test","lease_id":"lease-test",
                       "kind":"recovery_snapshot","sequence":9,
                       "payload":{"records":_recovery_records46, "records_fingerprint":_recovery_fingerprint46}}
    _recovery_ack46 = {"message_id":_recovery_msg46["message_id"],"worker_id":"worker-test",
                       "account_id":"account-test","lease_id":"lease-test",
                       "kind":"recovery_snapshot","sequence":9,"accepted_count":1,
                       "rejected_count":1,"execution_enabled":False,"automatic_retry":False,
                       "records_fingerprint":_recovery_fingerprint46}
    check("TASK 5.14.3.46 valid recovery acknowledgement is accepted",
          validate_recovery_ack(_recovery_ack46, _recovery_msg46) is _recovery_ack46)
    _bad_recovery_ack46 = []
    for _field, _value in (("message_id",str(uuid.uuid4())),("worker_id","foreign-worker"),
                           ("account_id","foreign-account"),("lease_id","old-lease"),
                           ("kind","action_result"),("sequence",8),
                           ("accepted_count",True),("rejected_count",101),
                           ("execution_enabled",True),("automatic_retry",True)):
        _candidate = dict(_recovery_ack46); _candidate[_field] = _value
        try: validate_recovery_ack(_candidate, _recovery_msg46)
        except RuntimeError: _bad_recovery_ack46.append(_field)
    check("TASK 5.14.3.46 recovery acknowledgement rejects mismatched identity, invalid counts and execution permissions",
          len(_bad_recovery_ack46) == 10)
    _recovery_ack_source46 = inspect.getsource(CentralBridgeTransport.report_recovery)
    check("TASK 5.14.3.46 connector validates the complete recovery acknowledgement before returning",
          'validate_recovery_ack(response, msg)' in _recovery_ack_source46)
    _hb_ack_source45 = inspect.getsource(Connector._heartbeat)
    check("TASK 5.14.3.45 connector validates heartbeat acknowledgement against the exact sent sequence",
          'validate_heartbeat_ack(r, self.cfg.get("worker_id"), heartbeat_sequence)' in _hb_ack_source45)
    # TASK 5.14.3.52: malformed local recovery records fail before transport.
    _valid_recovery_record52 = {"action_id":"recovery-action-52", "origin_worker_id":"origin-worker-52",
                                "origin_lease_id":"origin-lease-52", "journal_state":"prepared",
                                "fingerprint":"a"*64}
    _valid_recovery_page52 = validate_recovery_records_for_transport([_valid_recovery_record52])
    check("TASK 5.14.3.52 valid local recovery identity is preserved for transport",
          _valid_recovery_page52 == [_valid_recovery_record52])
    _bad_recovery_record_cases52 = []
    for _field52, _value52 in (("action_id", ""), ("action_id", "x"*129),
                               ("origin_worker_id", ""), ("origin_lease_id", ""),
                               ("journal_state", "unknown"), ("fingerprint", "A"*64),
                               ("fingerprint", "short")):
        _candidate52 = dict(_valid_recovery_record52, **{_field52:_value52})
        try: validate_recovery_records_for_transport([_candidate52])
        except ValueError: _bad_recovery_record_cases52.append(_field52)
    try: validate_recovery_records_for_transport([_valid_recovery_record52, dict(_valid_recovery_record52)])
    except ValueError: _bad_recovery_record_cases52.append("duplicate_action_id")
    try: validate_recovery_records_for_transport([_valid_recovery_record52] * 101)
    except ValueError: _bad_recovery_record_cases52.append("oversized_page")
    try: validate_recovery_records_for_transport([None])
    except ValueError: _bad_recovery_record_cases52.append("non_object_record")
    check("TASK 5.14.3.52 local recovery preflight rejects malformed, duplicate and oversized records",
          len(_bad_recovery_record_cases52) == 10)
    _recovery_transport_source52 = inspect.getsource(CentralBridgeTransport.report_recovery)
    check("TASK 5.14.3.52 recovery preflight runs before sequence allocation and network submission",
          _recovery_transport_source52.index("validate_recovery_records_for_transport(records)") <
          _recovery_transport_source52.index('self._next_sequence(account_id,"recovery_snapshot")') <
          _recovery_transport_source52.index('self.client.call("POST", "/api/v1/workers/bridge/recovery"'))
    # TASK 5.14.3.53: page fingerprint is deterministic, order-sensitive,
    # required in the acknowledgement, and checked again before journal commit.
    _page53 = [_valid_recovery_record52]
    _digest53 = recovery_page_fingerprint(_page53)
    check("TASK 5.14.3.53 recovery page fingerprint is stable and SHA-256 shaped",
          _digest53 == recovery_page_fingerprint(_page53) and bool(re.fullmatch(r"[0-9a-f]{64}", _digest53)))
    _message53 = {"message_id":"recovery-53", "worker_id":"worker-53", "account_id":"account-53",
                  "lease_id":"lease-53", "kind":"recovery_snapshot", "sequence":53,
                  "payload":{"records":_page53, "records_fingerprint":_digest53}}
    _ack53 = {"message_id":"recovery-53", "worker_id":"worker-53", "account_id":"account-53",
              "lease_id":"lease-53", "kind":"recovery_snapshot", "sequence":53,
              "accepted_count":1, "rejected_count":0, "execution_enabled":False,
              "automatic_retry":False, "records_fingerprint":_digest53}
    check("TASK 5.14.3.53 exact recovery page fingerprint is accepted",
          validate_recovery_ack(_ack53, _message53) is _ack53)
    _bad_digest53 = dict(_ack53, records_fingerprint="0"*64)
    try: validate_recovery_ack(_bad_digest53, _message53); _bad_digest_rejected53 = False
    except RuntimeError: _bad_digest_rejected53 = True
    check("TASK 5.14.3.53 altered or mismatched page fingerprint is rejected", _bad_digest_rejected53)
    _missing_digest53 = dict(_ack53); _missing_digest53.pop("records_fingerprint")
    try: validate_recovery_ack(_missing_digest53, _message53); _missing_digest_rejected53 = False
    except RuntimeError: _missing_digest_rejected53 = True
    check("TASK 5.14.3.53 missing page fingerprint is rejected", _missing_digest_rejected53)
    _altered_page53 = [dict(_valid_recovery_record52, fingerprint="b"*64)]
    _second_record53 = dict(_valid_recovery_record52, action_id="recovery-action-53-second")
    _ordered_page53 = [_valid_recovery_record52, _second_record53]
    check("TASK 5.14.3.53 altered recovery record produces a different page fingerprint",
          recovery_page_fingerprint(_altered_page53) != _digest53)
    check("TASK 5.14.3.53 recovery page fingerprint binds record order",
          recovery_page_fingerprint(_ordered_page53) != recovery_page_fingerprint(list(reversed(_ordered_page53))))
    _store_commit_source53 = inspect.getsource(StateStore.mark_central_recovery_acknowledged)
    check("TASK 5.14.3.53 journal commit independently verifies the recovery page fingerprint",
          "_expected_page_fingerprint" in _store_commit_source53 and "_ack_page_fingerprint" in _store_commit_source53)
    _recovery_transport_source53 = inspect.getsource(CentralBridgeTransport.report_recovery)
    check("TASK 5.14.3.53 connector sends the page fingerprint before network submission",
          _recovery_transport_source53.index("recovery_page_fingerprint(safe)") <
          _recovery_transport_source53.index('self.client.call("POST", "/api/v1/workers/bridge/recovery"'))
    # STEP 12 PART 2: M1/M5/M15 telemetry validation.
    _mtf_valid = {"timeframes":{"M1":1,"M5":1,"M15":-1}, "available_count":3,
                  "agreement":1/3, "status":"mixed", "descriptive_only":True, "entry_authorization":False}
    check("STEP 12 PART 2 valid M1 M5 M15 telemetry is descriptive only",
          validate_multi_timeframe_context(_mtf_valid)["valid"] is True)
    _mtf_bad = dict(_mtf_valid, timeframes={"M1":1,"M5":2,"M15":-1})
    check("STEP 12 PART 2 invalid timeframe direction is rejected",
          validate_multi_timeframe_context(_mtf_bad)["valid"] is False)
    _mtf_gate = dict(_mtf_valid, entry_authorization=True)
    check("STEP 12 PART 2 telemetry cannot authorize entries",
          validate_multi_timeframe_context(_mtf_gate)["valid"] is False)
    _mtf_incomplete = {"timeframes":{"M1":0,"M5":0,"M15":0}, "available_count":0,
                       "agreement":0.0, "status":"incomplete", "descriptive_only":True, "entry_authorization":False}
    check("STEP 12 PART 2 missing timeframe samples remain neutral",
          validate_multi_timeframe_context(_mtf_incomplete)["status"] == "incomplete")
    # STEP 12 PART 3: market-data quality telemetry contract.
    _quality_context = {"status":"healthy", "quality":1.0, "sample_count":2, "issues":[],
                        "descriptive_only":True, "entry_authorization":False}
    check("STEP 12 PART 3 healthy market-data quality context is accepted",
          validate_market_data_quality_context(_quality_context)["valid"] is True)
    _quality_bad_context = dict(_quality_context, quality=1.5)
    check("STEP 12 PART 3 impossible quality score is rejected",
          validate_market_data_quality_context(_quality_bad_context)["valid"] is False)
    _quality_gate_context = dict(_quality_context, entry_authorization=True)
    check("STEP 12 PART 3 quality telemetry cannot authorize or gate entries",
          validate_market_data_quality_context(_quality_gate_context)["valid"] is False)
    _quality_degraded = dict(_quality_context, status="degraded", issues=["stale_timestamp"], quality=0.5)
    check("STEP 12 PART 3 degraded feed is represented without entry authorization",
          validate_market_data_quality_context(_quality_degraded)["status"] == "degraded")
    _fill_full = classify_broker_fill_result(0.10,0.10,10009)
    _fill_part = classify_broker_fill_result(0.10,0.04,10010)
    _fill_zero = classify_broker_fill_result(0.10,0.0,10010)
    _fill_bad = classify_broker_fill_result(0.10,0.12,10010)
    _fill_reject = classify_broker_fill_result(0.10,0.04,10006)
    check("STEP 14 PART 4 classifies MT5 full fill", _fill_full["state"]=="FULL" and _fill_full["broker_confirmed"])
    check("STEP 14 PART 4 classifies MT5 partial fill and remaining quantity", _fill_part["state"]=="PARTIAL" and abs(_fill_part["remaining_volume"]-0.06)<1e-9 and _fill_part["retry_allowed"] is False)
    check("STEP 14 PART 4 represents confirmed zero fill", _fill_zero["state"]=="UNFILLED")
    check("STEP 14 PART 4 rejects excess fill quantity", _fill_bad["state"]=="UNKNOWN")
    check("STEP 14 PART 4 rejects non-fill retcodes as unconfirmed", _fill_reject["state"]=="UNKNOWN")
    _profit_contract = {"state":"MOMENTUM_FADING","harvest_trigger_r":1.5,"harvest_fraction":0.35,"sample_count":8,"tick_momentum_primary":True,"descriptive_only":True,"entry_authorization":False,"execution_authorization":False,"position_action_authorization":False}
    check("STEP 14 PART 5 connector accepts descriptive tick profit-capture context", validate_tick_profit_capture_context(_profit_contract)["valid"] is True)
    check("STEP 14 PART 5 connector rejects profit context claiming action authority", validate_tick_profit_capture_context(dict(_profit_contract,position_action_authorization=True))["valid"] is False)
    check("STEP 14 PART 5 connector rejects invalid harvest fraction", validate_tick_profit_capture_context(dict(_profit_contract,harvest_fraction=1.2))["valid"] is False)
    check("STEP 14 PART 5 connector accepts UNKNOWN profit context", validate_tick_profit_capture_context({"state":"UNKNOWN","tick_momentum_primary":True,"descriptive_only":True,"entry_authorization":False,"execution_authorization":False,"position_action_authorization":False})["valid"] is True)
    _epm_contract = {"execution_quality_state":"ADVERSE_SLIPPAGE", "spread_cost_state":"MEASURED", "fill_state":"PARTIAL", "profit_capture_state":"RUNNER_CONTINUATION", "requested_volume":0.10, "filled_volume":0.04, "remaining_volume":0.06, "fill_ratio":0.4, "execution_latency_ms":85.0, "tick_momentum_primary":True, "descriptive_only":True, "entry_authorization":False, "execution_authorization":False, "position_action_authorization":False}
    check("STEP 14 PART 6 connector accepts joined descriptive execution-manager telemetry", validate_execution_position_manager_context(_epm_contract)["valid"] is True)
    check("STEP 14 PART 6 connector rejects action-authority claims", validate_execution_position_manager_context(dict(_epm_contract, position_action_authorization=True))["valid"] is False)
    check("STEP 14 PART 6 connector rejects impossible fill ratios", validate_execution_position_manager_context(dict(_epm_contract, fill_ratio=1.5))["valid"] is False)
    check("STEP 14 PART 6 connector rejects unknown state labels", validate_execution_position_manager_context(dict(_epm_contract, fill_state="RETRY"))["valid"] is False)
    # STEP 15 PART 2 - end-to-end paired-component contract checks.
    # Reuse the pristine paired readiness probe captured before selftest mutates fixtures.
    _integration_report = _paired_report
    check("STEP 15 PART 2 paired BOT/connector release passes full readiness probe",
          _integration_report.get("release_candidate_ready") is True and
          not _integration_report.get("missing_connector_engine_api") and
          not _integration_report.get("strategy_gaps"))
    check("STEP 15 PART 2 paired readiness retains tick momentum primacy on both layers",
          _integration_report.get("tick_momentum_entry_primary") is True and
          _integration_report.get("tick_momentum_position_manager_primary") is True)
    check("STEP 15 PART 2 readiness report cannot authorize entries, execution or position actions",
          _integration_report.get("descriptive_only") is True and
          _integration_report.get("entry_authorization") is False and
          _integration_report.get("execution_authorization") is False and
          _integration_report.get("position_action_authorization") is False)
    _integration_envelope = central_bridge_envelope("tick_batch", "worker-integration", "account-integration",
        "lease-integration", 1, {"samples": [{"bid":2000.0,"ask":2000.2,"ts":100.0}],
        "tick_momentum_primary": True, "descriptive_only": True, "entry_authorization": False,
        "execution_authorization": False, "position_action_authorization": False},
        message_id="12345678-1234-4234-8234-123456789abc", sent_at=100.0)
    check("STEP 15 PART 2 tick-batch bridge envelope validates end-to-end", validate_central_bridge_envelope(_integration_envelope) is True)
    _integration_bad_envelope = dict(_integration_envelope, protocol=CENTRAL_BRIDGE_PROTOCOL + 1)
    try:
        validate_central_bridge_envelope(_integration_bad_envelope)
        _integration_bad_rejected = False
    except ValueError:
        _integration_bad_rejected = True
    check("STEP 15 PART 2 incompatible bridge protocol is rejected before integration", _integration_bad_rejected)
    _integration_fill = classify_broker_fill_result(0.10, 0.04, 10010)
    check("STEP 15 PART 2 broker-confirmed partial fill remains reconciled without retry", 
          _integration_fill.get("state") == "PARTIAL" and _integration_fill.get("retry_allowed") is False)

    # TASK 5.7: connection diagnostics survive process reconstruction.
    with tempfile.TemporaryDirectory() as _connection_tmp:
        _original_data_dir = data_dir
        try:
            data_dir = lambda: _connection_tmp
            _conn_first = Connector()
            _conn_first.set_runtime(stage="reconnecting", stage_detail="Temporary network interruption",
                                    last_error="connection timed out")
            _persisted_connection = _conn_first.store.kv_get("connection_diagnostics", {})
            _conn_second = Connector()
            check("TASK 5.7 connection transition and bounded error persist across restart",
                  _persisted_connection.get("stage") == "reconnecting" and
                  "timed out" in _persisted_connection.get("last_error", "") and
                  _conn_second.runtime.get("previous_stage") == "reconnecting")
            check("TASK 5.7 connector restart counter increments from persisted diagnostics",
                  _conn_second.runtime.get("restart_count") == 2)
            _conn_second.set_runtime(stage="healthy", stage_detail="Authenticated heartbeat succeeded", last_error=None)
            _recovered_connection = _conn_second.store.kv_get("connection_diagnostics", {})
            check("TASK 5.7 successful reconnection persists healthy transition",
                  _recovered_connection.get("stage") == "healthy" and
                  _recovered_connection.get("stage_changed_at") is not None)
            _secret_marker = "TASK57_SECRET_MARKER_DO_NOT_PERSIST"
            Redactor.secrets.add(_secret_marker)
            _conn_second.set_runtime(stage="error", stage_detail=_secret_marker, last_error=_secret_marker)
            _safe_connection = _conn_second.store.kv_get("connection_diagnostics", {})
            check("TASK 5.7 persisted diagnostics redact secret-like values",
                  _secret_marker not in json.dumps(_safe_connection, sort_keys=True))
        finally:
            # Windows refuses to remove state.db while either SQLite handle is open.
            # Close both reconstructed Connector stores before TemporaryDirectory exits.
            for _connection_owner in (_conn_second, _conn_first):
                _connection_store = getattr(_connection_owner, "store", None) if _connection_owner is not None else None
                if _connection_store is not None:
                    _connection_store.close()
            data_dir = _original_data_dir

    # STAGE 7 / PROPORTION 1: reject malformed broker identity before worker launch.
    _stage7_valid_assignment = {"account_id":"stage7-account", "login":"001234", "server":"Broker-Demo", "mode":"demo"}
    _stage7_identity = validate_broker_assignment_identity(_stage7_valid_assignment)
    check("STAGE 7 broker assignment accepts a complete numeric login and explicit mode",
          _stage7_identity == {"login":"001234", "server":"Broker-Demo", "mode":"demo"})
    for _stage7_bad in (
        dict(_stage7_valid_assignment, login="12x"),
        dict(_stage7_valid_assignment, login=""),
        dict(_stage7_valid_assignment, server=""),
        dict(_stage7_valid_assignment, server="Broker\nInjected"),
        dict(_stage7_valid_assignment, mode="LIVE"),
        dict(_stage7_valid_assignment, login=True),
    ):
        _stage7_rejected = False
        try:
            validate_broker_assignment_identity(_stage7_bad)
        except ValueError:
            _stage7_rejected = True
        check("STAGE 7 malformed broker assignment identity is rejected", _stage7_rejected)

    # TASK 59: assignment and command routing must remain bound to one account.
    _task59_a = {"account_id":"acct-task59-a", "login":"1001", "server":"Demo"}
    _task59_b = {"account_id":"acct-task59-b", "login":"2002", "server":"Demo"}
    check("TASK 59 valid account assignment retains its exact account identity",
          validate_account_assignment_identity(_task59_a, "acct-task59-a") == "acct-task59-a")
    _task59_cross_assignment_rejected = False
    try:
        validate_account_assignment_identity(_task59_b, "acct-task59-a")
    except ValueError:
        _task59_cross_assignment_rejected = True
    check("TASK 59 cross-account assignment is rejected before worker configuration", _task59_cross_assignment_rejected)
    _task59_duplicate_rejected = False
    try:
        validate_account_assignment_batch([_task59_a, dict(_task59_a)])
    except ValueError:
        _task59_duplicate_rejected = True
    check("TASK 59 duplicate account assignments are rejected as a batch", _task59_duplicate_rejected)
    _task59_command = {"command_id":"a"*32, "account_id":"acct-task59-b", "type":"STOP", "expires_at":time.time()+60}
    _task59_foreign_command_rejected = False
    try:
        validate_account_control_command(_task59_command, expected_account_id="acct-task59-a")
    except ValueError:
        _task59_foreign_command_rejected = True
    check("TASK 59 command for another account cannot enter this account worker queue", _task59_foreign_command_rejected)
    _task59_batch = validate_account_assignment_batch([_task59_a, _task59_b])
    check("TASK 59 independent account assignments remain separately addressable",
          set(_task59_batch) == {"acct-task59-a", "acct-task59-b"} and
          _task59_batch["acct-task59-a"]["login"] != _task59_batch["acct-task59-b"]["login"])
    check("TASK 59 account directory mapping is stable for normal account IDs",
          account_directory_component("acct-task59-a") == "acct-task59-a")
    check("TASK 59 sanitized account IDs cannot collide after path normalization",
          account_directory_component("a/b") != account_directory_component("a_b"))
    _task59_bad_component_rejected = False
    try:
        account_directory_component("x" * 513)
    except ValueError:
        _task59_bad_component_rejected = True
    check("TASK 59 oversized account IDs are rejected before filesystem routing", _task59_bad_component_rejected)
    _task59_root = os.path.join(tempfile.gettempdir(), "gs-task59-root")
    _task59_expected_dir = os.path.join(_task59_root, "accounts", "acct-task59-a")
    check("TASK 59 worker accepts only its own account-specific storage directory",
          validate_account_worker_directory("acct-task59-a", _task59_root, _task59_expected_dir) == os.path.realpath(_task59_expected_dir))
    _task59_wrong_storage_rejected = False
    try:
        validate_account_worker_directory("acct-task59-a", _task59_root,
                                          os.path.join(_task59_root, "accounts", "acct-task59-b"))
    except ValueError:
        _task59_wrong_storage_rejected = True
    check("TASK 59 worker cannot open another account's local database directory", _task59_wrong_storage_rejected)

    # TASK 56.7/56.8: deterministic reconnect schedules and failure classification.
    check("TASK 56.7 account reconnect delay is bounded and jittered",
          account_reconnect_delay(1, 1.0) == 2.0 and
          account_reconnect_delay(999, 1.0) == 60.0 and
          account_reconnect_delay(10, 0.8) == 8.0 and
          account_reconnect_delay(10, 1.2) == 12.0)
    check("TASK 56.7 account process restart delay backs off and caps safely",
          account_process_restart_delay(1, 1.0) == 10.0 and
          account_process_restart_delay(2, 1.0) == 20.0 and
          account_process_restart_delay(5, 1.0) == 120.0 and
          account_process_restart_delay(6, 1.0) == 120.0)
    _task56_bad_reconnect = []
    for _value in (True, float("nan"), float("inf"), "4"):
        try: account_reconnect_delay(_value); _task56_bad_reconnect.append(False)
        except ValueError: _task56_bad_reconnect.append(True)
    check("TASK 56.8 account reconnect rejects malformed backoff values", all(_task56_bad_reconnect))
    _task56_bad_restart = []
    for _value in (True, 0, -1, 1.5, "2"):
        try: account_process_restart_delay(_value); _task56_bad_restart.append(False)
        except ValueError: _task56_bad_restart.append(True)
    check("TASK 56.8 process restart rejects invalid attempt counters", all(_task56_bad_restart))
    _task56_future = classify_heartbeat_freshness(130.0, now=121.0, heartbeat_interval=5.0)
    check("TASK 56.8 future-dated heartbeat cannot be classified fresh",
          _task56_future.get("status") == "UNKNOWN" and
          _task56_future.get("reason") == "invalid_heartbeat_timestamp")
    _task56_bad_ack_rejected = False
    try: validate_heartbeat_ack(dict(_good_hb_ack, heartbeat_sequence=78), "worker-test", 77)
    except RuntimeError: _task56_bad_ack_rejected = True
    check("TASK 56.8 mismatched heartbeat acknowledgement is rejected", _task56_bad_ack_rejected)
    check("TASK 56.7 live account worker retains lease during temporary stale broker telemetry",
          _lease_hold_eligible(True, True, False, 999.0) is True and
          _lease_hold_eligible(True, False, True, 10.0) is True)
    check("TASK 56.8 dead or unverified account worker cannot retain a lease",
          _lease_hold_eligible(False, True, False, 10.0) is False and
          _lease_hold_eligible(True, False, False, WORKER_STARTUP_GRACE_SECONDS + 1) is False)
    _task56_runner_source = inspect.getsource(AccountRunner.run)
    _task56_spawn_source = inspect.getsource(Connector._spawn_account)
    check("TASK 56.7 account worker recovery uses bounded backoff and stable-session reset",
          "account_reconnect_delay(backoff)" in _task56_runner_source and
          "time.monotonic() - connected_at >= 30.0" in _task56_runner_source)
    check("TASK 56.7 coordinator recovery uses restart backoff and refuses duplicate workers",
          "account_process_restart_delay(attempts)" in _task56_spawn_source and
          "refusing duplicate process" in _task56_spawn_source)
    check("STAGE 5 proportion 1 watchdog timeout uses bounded configuration",
          "GS_WORKER_PROGRESS_TIMEOUT" in _task56_spawn_source and
          "_bounded_env_number" in _task56_spawn_source)
    check("STAGE 5 proportion 2 persists per-account recovery transitions",
          "_set_account_recovery_state" in _task56_spawn_source and
          "worker_progress_stalled" in _task56_spawn_source and
          "worker_status_stale_or_missing" in _task56_spawn_source)
    _task56_recovery_source = inspect.getsource(Connector._set_account_recovery_state)
    check("STAGE 5 proportion 2 recovery state is bounded and excludes secret fields",
          all(x in _task56_recovery_source for x in ("HEALTHY", "RECOVERING", "EXITED", "status_age_seconds")) and
          "worker_token" not in _task56_recovery_source and "password" not in _task56_recovery_source)

    _guard_source = inspect.getsource(Connector._worker_restart_guard)
    _record_guard_source = inspect.getsource(Connector._record_worker_restart_attempt)
    _clear_guard_source = inspect.getsource(Connector._clear_worker_restart_guard)
    _spawn_guard_source = inspect.getsource(Connector._spawn_account)
    check("STAGE 5 proportion 4 persists bounded per-account restart guard",
          "account_restart_guard:" in _guard_source and
          "GS_WORKER_RESTART_BURST_LIMIT" in _record_guard_source and
          "GS_WORKER_RESTART_COOLDOWN" in _record_guard_source)
    check("STAGE 5 proportion 4 crash-loop cooldown blocks automatic worker restart",
          "worker_crash_loop_cooldown" in _spawn_guard_source and
          "blocked_until" in _spawn_guard_source)
    check("STAGE 5 proportion 4 healthy worker clears durable restart guard",
          "account_restart_guard:" in _clear_guard_source and
          "_clear_worker_restart_guard(aid)" in _spawn_guard_source)

    # TASK 60: execution permission and risk validation (offline only).
    _task60_permission_account = {
        "login": "123456", "server": "Broker-Demo", "mode": "demo",
        "connected": True, "trade_allowed": True, "margin_free": 1000.0,
        "broker_readiness": {
            "account_authenticated": True, "terminal_connected": True,
            "trade_permissions": {
                "terminal_connected": True, "account_trade_allowed": True,
                "account_expert_trading_allowed": True, "terminal_trade_allowed": True,
                "terminal_api_not_disabled": True,
            },
        },
    }
    check("TASK 60 valid broker permission snapshot authorizes assigned OPEN",
          validate_execution_permission_snapshot(_task60_permission_account, "OPEN", True).get("valid") is True)
    check("TASK 60 server entry denial blocks OPEN",
          validate_execution_permission_snapshot(_task60_permission_account, "OPEN", False).get("valid") is False)
    check("TASK 60 entry denial does not itself block risk-reducing CLOSE",
          validate_execution_permission_snapshot(_task60_permission_account, "CLOSE", False).get("valid") is True)
    check("TASK 60 missing connection evidence fails closed",
          validate_execution_permission_snapshot(dict(_task60_permission_account, connected=None), "OPEN", True).get("valid") is False)
    check("TASK 60 disabled broker trading permission fails closed",
          validate_execution_permission_snapshot(dict(_task60_permission_account, trade_allowed=False), "OPEN", True).get("valid") is False)
    check("TASK 60 contest or unknown account mode is not eligible",
          validate_execution_permission_snapshot(dict(_task60_permission_account, mode="contest"), "OPEN", True).get("valid") is False)
    _task60_bad_readiness = dict(_task60_permission_account, broker_readiness={"account_authenticated": True,
        "terminal_connected": True, "trade_permissions": {"terminal_connected": True}})
    check("TASK 60 incomplete terminal permission evidence fails closed",
          validate_execution_permission_snapshot(_task60_bad_readiness, "OPEN", True).get("valid") is False)
    _task60_spec = {"volume_min": 0.01, "volume_max": 10.0, "volume_step": 0.01}
    _task60_risk_good = validate_open_execution_risk(0.02, _task60_spec, [], _task60_permission_account, 5.0)
    check("TASK 60 valid volume, position snapshot and margin pass risk validation",
          _task60_risk_good.get("valid") is True)
    check("TASK 60 off-grid volume is rejected",
          validate_open_execution_risk(0.025, _task60_spec, [], _task60_permission_account, 5.0).get("valid") is False)
    _task60_full_positions = [{"ticket": i + 1, "symbol": "XAUUSD", "side": "BUY", "volume": 0.01, "magic": MAGIC} for i in range(18)]
    check("TASK 60 eighteenth managed position blocks another OPEN",
          validate_open_execution_risk(0.01, _task60_spec, _task60_full_positions, _task60_permission_account, 1.0).get("valid") is False)
    check("TASK 60 insufficient free margin blocks OPEN",
          validate_open_execution_risk(0.02, _task60_spec, [], _task60_permission_account, 1001.0).get("valid") is False)
    check("TASK 60 unknown broker position snapshot blocks OPEN",
          validate_open_execution_risk(0.02, _task60_spec, None, _task60_permission_account, 1.0).get("valid") is False)
    check("TASK 60 malformed broker volume specification blocks OPEN",
          validate_open_execution_risk(0.02, dict(_task60_spec, volume_step=float("nan")), [], _task60_permission_account, 1.0).get("valid") is False)

    class _Task60OfflineBroker:
        def __init__(self, margin=5.0):
            self.margin = margin
            self.open_calls = 0
        def assert_assigned_identity(self): return True
        def account(self): return dict(_task60_permission_account)
        def spec(self, symbol):
            return dict(digits=2, point=0.01, tick_size=0.01, volume_min=0.01,
                        volume_max=10.0, volume_step=0.01, trade_mode=4)
        def tick(self, symbol):
            return dict(ts=time.time(), bid=2000.0, ask=2000.2)
        def positions_all(self): return []
        def margin_required(self, symbol, side, volume, price): return self.margin
        def open(self, symbol, side, volume, sl, tp, comment, spec):
            self.open_calls += 1
            return dict(ok=True, retcode=10009, comment="offline fake accepted")
    _task60_action = {"id":"task60-offline-action", "account_id":"acct-task60", "worker_id":"worker-task60",
                      "lease_id":"lease-task60", "action_type":"OPEN",
                      "payload":{"symbol":"XAUUSD", "side":"BUY", "volume":0.02, "sl":1998.0, "tp":2002.2}}
    _task60_auth = {"action_id":"task60-offline-action", "account_id":"acct-task60", "worker_id":"worker-task60",
                    "lease_id":"lease-task60", "approved":True, "strategy":"tick_momentum",
                    "momentum_signal_id":"offline-signal"}
    _task60_denied_broker = _Task60OfflineBroker()
    _task60_denied_executor = CentralBridgeActionExecutor(_task60_denied_broker, "acct-task60", "lease-task60",
        "worker-task60", authorization_validator=lambda _a, _z: True, entries_allowed=False,
        authority_validator=lambda: {"state":"ACTIVE","routing_allowed":True,"selected_provider":"connector"})
    _task60_denied_executor.lease_deadline = time.monotonic() + 60.0
    _task60_denied_result = _task60_denied_executor.execute(_task60_action, _task60_auth)
    check("TASK 60 execution path denies OPEN when server assignment disables entries",
          _task60_denied_result.get("status") == "rejected" and _task60_denied_broker.open_calls == 0)
    _task60_margin_broker = _Task60OfflineBroker(margin=1001.0)
    _task60_margin_executor = CentralBridgeActionExecutor(_task60_margin_broker, "acct-task60", "lease-task60",
        "worker-task60", authorization_validator=lambda _a, _z: True, entries_allowed=True,
        authority_validator=lambda: {"state":"ACTIVE","routing_allowed":True,"selected_provider":"connector"})
    _task60_margin_executor.lease_deadline = time.monotonic() + 60.0
    _task60_margin_result = _task60_margin_executor.execute(_task60_action, _task60_auth)
    check("TASK 60 execution path blocks OPEN before broker call when margin is insufficient",
          _task60_margin_result.get("status") == "rejected" and _task60_margin_broker.open_calls == 0)
    _task60_valid_broker = _Task60OfflineBroker(margin=5.0)
    _task60_valid_executor = CentralBridgeActionExecutor(_task60_valid_broker, "acct-task60", "lease-task60",
        "worker-task60", authorization_validator=lambda _a, _z: True, entries_allowed=True,
        authority_validator=lambda: {"state":"ACTIVE","routing_allowed":True,"selected_provider":"connector"})
    _task60_valid_executor.lease_deadline = time.monotonic() + 60.0
    _task60_valid_result = _task60_valid_executor.execute(_task60_action, _task60_auth)
    check("TASK 60 fully approved offline OPEN reaches only the fake broker adapter",
          _task60_valid_result.get("status") == "submitted" and _task60_valid_broker.open_calls == 1)

    # TASK 62: protective-only MODIFY execution. These fakes never connect to MT5.
    class _Task62OfflineBroker:
        def __init__(self, *, quote_age=0.0, identity=True, positions_ok=True, response=None, uncertain=False):
            self.modify_calls = 0
            self.uncertain = uncertain
            self.response = response if response is not None else {"ok": True, "retcode": 10009, "comment": "offline fake modify accepted"}
            self._quote_age = quote_age
            self._identity = identity
            self._positions_ok = positions_ok
            self.position = {"ticket": 62001, "identifier": 72001, "time": 1730000000,
                "symbol": "XAUUSD", "side": "BUY", "volume": 0.02,
                "sl": 1998.0, "tp": 2002.0, "magic": MAGIC}
            if not identity:
                self.position.pop("identifier", None)
            self.symbol_spec = {"point": 0.01, "tick_size": 0.1, "digits": 1,
                "stops_level": 10, "freeze_level": 10, "volume_min": 0.01,
                "volume_max": 100.0, "volume_step": 0.01}
        def assert_assigned_identity(self): return True
        def account(self):
            return {"connected": True, "trade_allowed": True, "login": "demo-620",
                    "server": "Offline-Demo", "mode": "demo"}
        def positions_all(self):
            if not self._positions_ok: return None
            return [dict(self.position)]
        def spec(self, symbol): return dict(self.symbol_spec)
        def tick(self, symbol):
            return {"bid": 2000.0, "ask": 2000.2, "ts": time.time() - self._quote_age}
        def modify(self, symbol, position, sl, tp):
            self.modify_calls += 1
            if self.uncertain:
                raise UnknownOutcome("offline fake uncertain modify response")
            return self.response

    _task62_action = {"id":"task62-modify-action", "account_id":"acct-task62", "worker_id":"worker-task62",
        "lease_id":"lease-task62", "action_type":"MODIFY",
        "payload":{"symbol":"XAUUSD", "ticket":62001, "sl":1999.0, "tp":2002.4}}
    _task62_auth = {"action_id":"task62-modify-action", "account_id":"acct-task62", "worker_id":"worker-task62",
        "lease_id":"lease-task62", "approved":True}
    def _task62_executor(fake):
        executor = CentralBridgeActionExecutor(fake, "acct-task62", "lease-task62", "worker-task62",
            authorization_validator=lambda _action, _auth: True, entries_allowed=False,
            authority_validator=lambda: {"state":"ACTIVE","routing_allowed":True,"selected_provider":"connector"})
        executor.lease_deadline = time.monotonic() + 60.0
        return executor
    _task62_good_broker = _Task62OfflineBroker()
    _task62_good_result = _task62_executor(_task62_good_broker).execute(_task62_action, _task62_auth)
    check("TASK 62 approved protective MODIFY succeeds with entries disabled and full identity",
          _task62_good_result.get("status") == "submitted" and _task62_good_broker.modify_calls == 1)
    _task62_bound_payload = dict(_task62_action["payload"], identifier="72001", opened_at=1730000000)
    _task62_bound_action = dict(_task62_action, payload=_task62_bound_payload)
    _task62_bound_broker = _Task62OfflineBroker()
    _task62_bound_result = _task62_executor(_task62_bound_broker).execute(_task62_bound_action, _task62_auth)
    check("TASK 62 central action verifies exact identifier and opening-time identity",
          _task62_bound_result.get("status") == "submitted" and _task62_bound_broker.modify_calls == 1)
    _task62_wrong_identifier = dict(_task62_bound_action,
        payload=dict(_task62_bound_payload, identifier="72002"))
    _task62_wrong_identifier_broker = _Task62OfflineBroker()
    _task62_wrong_identifier_result = _task62_executor(_task62_wrong_identifier_broker).execute(
        _task62_wrong_identifier, _task62_auth)
    check("TASK 62 central action rejects a reused ticket with a different position identifier",
          _task62_wrong_identifier_result.get("status") == "rejected" and
          _task62_wrong_identifier_broker.modify_calls == 0)
    _task62_wrong_opened = dict(_task62_bound_action,
        payload=dict(_task62_bound_payload, opened_at=1730000002))
    _task62_wrong_opened_broker = _Task62OfflineBroker()
    _task62_wrong_opened_result = _task62_executor(_task62_wrong_opened_broker).execute(
        _task62_wrong_opened, _task62_auth)
    check("TASK 62 central action rejects a mismatched broker opening-time identity",
          _task62_wrong_opened_result.get("status") == "rejected" and
          _task62_wrong_opened_broker.modify_calls == 0)
    _task62_stale_broker = _Task62OfflineBroker(quote_age=10.0)
    _task62_stale_result = _task62_executor(_task62_stale_broker).execute(_task62_action, _task62_auth)
    check("TASK 62 stale quote blocks MODIFY before broker call",
          _task62_stale_result.get("status") == "rejected" and _task62_stale_broker.modify_calls == 0)
    _task62_weak_action = dict(_task62_action, payload=dict(_task62_action["payload"], sl=1997.0))
    _task62_weak_broker = _Task62OfflineBroker()
    _task62_weak_result = _task62_executor(_task62_weak_broker).execute(_task62_weak_action, _task62_auth)
    check("TASK 62 refuses to loosen an existing BUY stop loss",
          _task62_weak_result.get("status") == "rejected" and _task62_weak_broker.modify_calls == 0)
    _task62_wrong_side_action = dict(_task62_action, payload=dict(_task62_action["payload"], sl=2000.1))
    _task62_wrong_side_broker = _Task62OfflineBroker()
    _task62_wrong_side_result = _task62_executor(_task62_wrong_side_broker).execute(_task62_wrong_side_action, _task62_auth)
    check("TASK 62 rejects protective prices on the wrong side of market",
          _task62_wrong_side_result.get("status") == "rejected" and _task62_wrong_side_broker.modify_calls == 0)
    _task62_no_identity_broker = _Task62OfflineBroker(identity=False)
    _task62_no_identity_result = _task62_executor(_task62_no_identity_broker).execute(_task62_action, _task62_auth)
    check("TASK 62 rejects ticket-only position identity",
          _task62_no_identity_result.get("status") == "rejected" and _task62_no_identity_broker.modify_calls == 0)
    _task62_unknown_broker = _Task62OfflineBroker(uncertain=True)
    _task62_unknown_result = _task62_executor(_task62_unknown_broker).execute(_task62_action, _task62_auth)
    check("TASK 62 reports uncertain broker MODIFY outcome as UNKNOWN without retry permission",
          _task62_unknown_result.get("status") == "unknown" and _task62_unknown_result.get("retry_allowed") is False and _task62_unknown_broker.modify_calls == 1)
    _task62_reject_broker = _Task62OfflineBroker(response={"ok":False, "retcode":10016, "comment":"offline fake rejected"})
    _task62_reject_result = _task62_executor(_task62_reject_broker).execute(_task62_action, _task62_auth)
    check("TASK 62 preserves definitive broker MODIFY rejection",
          _task62_reject_result.get("status") == "rejected" and _task62_reject_broker.modify_calls == 1)
    _task62_missing_broker = _Task62OfflineBroker(positions_ok=False)
    _task62_missing_result = _task62_executor(_task62_missing_broker).execute(_task62_action, _task62_auth)
    check("TASK 62 treats unavailable broker position snapshot as UNKNOWN and sends nothing",
          _task62_missing_result.get("status") == "unknown" and _task62_missing_broker.modify_calls == 0)
    _task62_grid_broker = _Task62OfflineBroker()
    _task62_grid_action = dict(_task62_action, payload=dict(_task62_action["payload"], tp=2002.45))
    _task62_grid_result = _task62_executor(_task62_grid_broker).execute(_task62_grid_action, _task62_auth)
    check("TASK 62 rejects off-grid SL/TP values before broker call",
          _task62_grid_result.get("status") == "rejected" and _task62_grid_broker.modify_calls == 0)
    _task62_entries_denied = _task62_good_result.get("status") == "submitted"
    check("TASK 62 management action remains available when server disables new entries", _task62_entries_denied)
    _task62_sell_broker = _Task62OfflineBroker()
    _task62_sell_broker.position.update({"side":"SELL", "sl":2002.0, "tp":1998.0})
    _task62_sell_action = dict(_task62_action, payload=dict(_task62_action["payload"], sl=2001.0, tp=1997.5))
    _task62_sell_result = _task62_executor(_task62_sell_broker).execute(_task62_sell_action, _task62_auth)
    check("TASK 62 protective MODIFY validates SELL-side direction and tightening", 
          _task62_sell_result.get("status") == "submitted" and _task62_sell_broker.modify_calls == 1)
    _task62_freeze_broker = _Task62OfflineBroker()
    _task62_freeze_broker.symbol_spec["freeze_level"] = 150
    _task62_freeze_result = _task62_executor(_task62_freeze_broker).execute(_task62_action, _task62_auth)
    check("TASK 62 broker freeze distance blocks too-close protective modification",
          _task62_freeze_result.get("status") == "rejected" and _task62_freeze_broker.modify_calls == 0)
    _task62_noop_broker = _Task62OfflineBroker()
    _task62_noop_action = dict(_task62_action, payload=dict(_task62_action["payload"], sl=1998.0, tp=2002.0))
    _task62_noop_result = _task62_executor(_task62_noop_broker).execute(_task62_noop_action, _task62_auth)
    check("TASK 62 no-op protective modification is rejected without broker call",
          _task62_noop_result.get("status") == "rejected" and _task62_noop_broker.modify_calls == 0)
    _task62_auth_broker = _Task62OfflineBroker()
    _task62_bad_auth = dict(_task62_auth, approved=False)
    _task62_auth_result = _task62_executor(_task62_auth_broker).execute(_task62_action, _task62_bad_auth)
    check("TASK 62 unapproved MODIFY cannot reach broker adapter",
          _task62_auth_result.get("status") == "rejected" and _task62_auth_broker.modify_calls == 0)
    print("TASK 62: offline MODIFY execution checks passed")

    # TASK 63: managed CLOSE and PARTIAL_CLOSE. All requests use this offline fake only.
    class _Task63OfflineBroker:
        def __init__(self, *, positions_ok=True, identity=True, magic=MAGIC, quote_age=0.0, response=None, uncertain=False):
            self.close_calls = []
            self.positions_ok = positions_ok
            self.response = response if response is not None else {"ok":True, "retcode":10009, "comment":"offline fake close accepted"}
            self.uncertain = uncertain
            self.position = {"ticket":63001, "identifier":73001, "time":1730000000,
                "symbol":"XAUUSD", "side":"BUY", "volume":0.05, "sl":1998.0,
                "tp":2002.0, "magic":magic}
            if not identity:
                self.position.pop("identifier", None)
            self.specification = {"point":0.01, "tick_size":0.1, "digits":1,
                "stops_level":10, "freeze_level":10, "volume_min":0.01,
                "volume_max":100.0, "volume_step":0.01}
            self.quote_age = quote_age
        def assert_assigned_identity(self): return True
        def account(self):
            return {"connected":True, "trade_allowed":True, "login":"demo-630",
                    "server":"Offline-Demo", "mode":"demo"}
        def positions_all(self):
            if not self.positions_ok: return None
            return [dict(self.position)]
        def spec(self, symbol): return dict(self.specification)
        def tick(self, symbol): return {"bid":2000.0, "ask":2000.2, "ts":time.time()-self.quote_age}
        def close(self, symbol, position, volume, comment, spec):
            self.close_calls.append((symbol, dict(position), volume, comment))
            if self.uncertain: raise UnknownOutcome("offline fake close response uncertain")
            return self.response

    _task63_base_action = {"id":"task63-close-action", "account_id":"acct-task63", "worker_id":"worker-task63",
        "lease_id":"lease-task63", "action_type":"CLOSE",
        "payload":{"symbol":"XAUUSD", "ticket":63001, "volume":0.05}}
    _task63_auth = {"action_id":"task63-close-action", "account_id":"acct-task63", "worker_id":"worker-task63",
        "lease_id":"lease-task63", "approved":True}
    def _task63_executor(fake):
        executor = CentralBridgeActionExecutor(fake, "acct-task63", "lease-task63", "worker-task63",
            authorization_validator=lambda _action, _auth: True, entries_allowed=False,
            authority_validator=lambda: {"state":"ACTIVE","routing_allowed":True,"selected_provider":"connector"})
        executor.lease_deadline = time.monotonic() + 60.0
        return executor
    _task63_full_broker = _Task63OfflineBroker()
    _task63_full_result = _task63_executor(_task63_full_broker).execute(_task63_base_action, _task63_auth)
    check("TASK 63 approved full CLOSE reaches only offline broker once",
          _task63_full_result.get("status") == "submitted" and len(_task63_full_broker.close_calls) == 1
          and _task63_full_broker.close_calls[0][2] == 0.05)

    _task63_partial_action = dict(_task63_base_action, id="task63-partial-action", action_type="PARTIAL_CLOSE",
        payload=dict(_task63_base_action["payload"], volume=0.02))
    _task63_partial_auth = dict(_task63_auth, action_id="task63-partial-action")
    _task63_partial_broker = _Task63OfflineBroker()
    _task63_partial_result = _task63_executor(_task63_partial_broker).execute(_task63_partial_action, _task63_partial_auth)
    check("TASK 63 valid PARTIAL_CLOSE preserves a broker-valid remainder",
          _task63_partial_result.get("status") == "submitted" and len(_task63_partial_broker.close_calls) == 1
          and abs(_task63_partial_broker.position["volume"] - 0.05) < 1e-9)

    _task63_overclose_broker = _Task63OfflineBroker()
    _task63_overclose_action = dict(_task63_partial_action, payload=dict(_task63_partial_action["payload"], volume=0.06))
    _task63_overclose_result = _task63_executor(_task63_overclose_broker).execute(_task63_overclose_action, _task63_partial_auth)
    check("TASK 63 over-close is rejected before broker call",
          _task63_overclose_result.get("status") == "rejected" and not _task63_overclose_broker.close_calls)

    _task63_equal_broker = _Task63OfflineBroker()
    _task63_equal_action = dict(_task63_partial_action, payload=dict(_task63_partial_action["payload"], volume=0.05))
    _task63_equal_result = _task63_executor(_task63_equal_broker).execute(_task63_equal_action, _task63_partial_auth)
    check("TASK 63 PARTIAL_CLOSE cannot silently become full CLOSE",
          _task63_equal_result.get("status") == "rejected" and not _task63_equal_broker.close_calls)

    _task63_wrong_full_broker = _Task63OfflineBroker()
    _task63_wrong_full_action = dict(_task63_base_action, payload=dict(_task63_base_action["payload"], volume=0.02))
    _task63_wrong_full_result = _task63_executor(_task63_wrong_full_broker).execute(_task63_wrong_full_action, _task63_auth)
    check("TASK 63 CLOSE requires exact full fresh position volume",
          _task63_wrong_full_result.get("status") == "rejected" and not _task63_wrong_full_broker.close_calls)

    _task63_grid_broker = _Task63OfflineBroker()
    _task63_grid_action = dict(_task63_partial_action, payload=dict(_task63_partial_action["payload"], volume=0.015))
    _task63_grid_result = _task63_executor(_task63_grid_broker).execute(_task63_grid_action, _task63_partial_auth)
    check("TASK 63 off-grid partial volume is rejected before broker call",
          _task63_grid_result.get("status") == "rejected" and not _task63_grid_broker.close_calls)

    _task63_dust_broker = _Task63OfflineBroker()
    _task63_dust_action = dict(_task63_partial_action, payload=dict(_task63_partial_action["payload"], volume=0.045))
    _task63_dust_result = _task63_executor(_task63_dust_broker).execute(_task63_dust_action, _task63_partial_auth)
    check("TASK 63 partial close cannot leave below-minimum remainder",
          _task63_dust_result.get("status") == "rejected" and not _task63_dust_broker.close_calls)

    _task63_stale_broker = _Task63OfflineBroker(quote_age=10.0)
    _task63_stale_result = _task63_executor(_task63_stale_broker).execute(_task63_base_action, _task63_auth)
    check("TASK 63 stale close quote blocks broker call",
          _task63_stale_result.get("status") == "rejected" and not _task63_stale_broker.close_calls)

    _task63_identity_broker = _Task63OfflineBroker(identity=False)
    _task63_identity_result = _task63_executor(_task63_identity_broker).execute(_task63_base_action, _task63_auth)
    check("TASK 63 ticket-only position identity cannot be closed",
          _task63_identity_result.get("status") == "rejected" and not _task63_identity_broker.close_calls)

    _task63_unmanaged_broker = _Task63OfflineBroker(magic=MAGIC+1)
    _task63_unmanaged_result = _task63_executor(_task63_unmanaged_broker).execute(_task63_base_action, _task63_auth)
    check("TASK 63 refuses to close a position owned by another magic number",
          _task63_unmanaged_result.get("status") == "rejected" and not _task63_unmanaged_broker.close_calls)

    _task63_missing_broker = _Task63OfflineBroker(positions_ok=False)
    _task63_missing_result = _task63_executor(_task63_missing_broker).execute(_task63_base_action, _task63_auth)
    check("TASK 63 unavailable complete position snapshot blocks close",
          _task63_missing_result.get("status") == "unknown" and not _task63_missing_broker.close_calls)

    _task63_uncertain_broker = _Task63OfflineBroker(uncertain=True)
    _task63_uncertain_result = _task63_executor(_task63_uncertain_broker).execute(_task63_base_action, _task63_auth)
    check("TASK 63 uncertain close result is UNKNOWN and never retryable",
          _task63_uncertain_result.get("status") == "unknown" and _task63_uncertain_result.get("retry_allowed") is False
          and len(_task63_uncertain_broker.close_calls) == 1)

    _task63_reject_broker = _Task63OfflineBroker(response={"ok":False, "retcode":10016, "comment":"offline fake rejected"})
    _task63_reject_result = _task63_executor(_task63_reject_broker).execute(_task63_base_action, _task63_auth)
    check("TASK 63 definitive broker close rejection is preserved",
          _task63_reject_result.get("status") == "rejected" and len(_task63_reject_broker.close_calls) == 1)

    _task63_auth_broker = _Task63OfflineBroker()
    _task63_bad_auth = dict(_task63_auth, approved=False)
    _task63_auth_result = _task63_executor(_task63_auth_broker).execute(_task63_base_action, _task63_bad_auth)
    check("TASK 63 unapproved close cannot reach broker adapter",
          _task63_auth_result.get("status") == "rejected" and not _task63_auth_broker.close_calls)

    _task63_entry_disabled_broker = _Task63OfflineBroker()
    _task63_entry_disabled_result = _task63_executor(_task63_entry_disabled_broker).execute(_task63_base_action, _task63_auth)
    check("TASK 63 risk-reducing close remains available with entries disabled",
          _task63_entry_disabled_result.get("status") == "submitted")

    _task63_volume_plan = CentralBridgeActionExecutor._validate_close_execution_plan(
        _Task63OfflineBroker().position, 0.02, _Task63OfflineBroker().specification,
        {"bid":2000.0,"ask":2000.2,"ts":time.time()})
    check("TASK 63 close validator reports remaining volume and fresh quote",
          _task63_volume_plan.get("valid") is True and abs(_task63_volume_plan.get("remaining_volume", 0)-0.03)<1e-9)

    print("TASK 63: offline CLOSE and PARTIAL_CLOSE execution checks passed")

    # TASK 64: managed CLOSE_ALL. Every broker interaction below uses local fakes.
    class _Task64OfflineBroker:
        def __init__(self, *, positions=None, positions_ok=True, missing_magic=False,
                     stale_symbol=None, uncertain_ticket=None, reject_ticket=None,
                     mutate_after_close=False):
            self.positions_ok = positions_ok
            self.positions = [dict(x) for x in (positions if positions is not None else [
                {"ticket":64001,"identifier":74001,"time":1730000101,"symbol":"XAUUSD",
                 "side":"BUY","volume":0.05,"magic":MAGIC},
                {"ticket":64002,"identifier":74002,"time":1730000102,"symbol":"EURUSD",
                 "side":"SELL","volume":0.03,"magic":MAGIC},
                {"ticket":64999,"identifier":74999,"time":1730000199,"symbol":"XAUUSD",
                 "side":"BUY","volume":0.02,"magic":123456}])]
            if missing_magic and self.positions:
                self.positions[0].pop("magic", None)
            self.close_calls=[]
            self.stale_symbol=stale_symbol
            self.uncertain_ticket=uncertain_ticket
            self.reject_ticket=reject_ticket
            self.mutate_after_close=mutate_after_close
        def assert_assigned_identity(self): return True
        def account(self):
            return {"connected":True,"trade_allowed":True,"login":"demo-640",
                    "server":"Offline-Demo","mode":"demo"}
        def positions_all(self):
            if not self.positions_ok: return None
            return [dict(x) for x in self.positions]
        def spec(self, symbol):
            return {"point":0.01,"tick_size":0.1,"digits":1,"stops_level":10,
                    "freeze_level":10,"volume_min":0.01,"volume_max":100.0,"volume_step":0.01}
        def tick(self, symbol):
            age=10.0 if symbol==self.stale_symbol else 0.0
            return {"bid":2000.0,"ask":2000.2,"ts":time.time()-age}
        def close(self, symbol, position, volume, comment, spec):
            self.close_calls.append((symbol,dict(position),volume,comment))
            ticket=position["ticket"]
            if ticket==self.uncertain_ticket: raise UnknownOutcome("offline fake ambiguous close")
            if ticket==self.reject_ticket: return {"ok":False,"retcode":10016,"comment":"offline rejection"}
            self.positions=[x for x in self.positions if x["ticket"]!=ticket]
            if self.mutate_after_close and self.positions:
                self.positions[0]["volume"] += 0.01
            return {"ok":True,"retcode":10009,"comment":"offline fake accepted"}

    _task64_action={"id":"task64-close-all","account_id":"acct-task63","worker_id":"worker-task63",
        "lease_id":"lease-task63","action_type":"CLOSE_ALL","payload":{}}
    _task64_auth={"action_id":"task64-close-all","account_id":"acct-task63",
        "worker_id":"worker-task63","lease_id":"lease-task63","approved":True}
    def _task64_executor(fake):
        executor = CentralBridgeActionExecutor(fake,"acct-task63","lease-task63","worker-task63",
            authorization_validator=lambda _action,_auth: True,entries_allowed=False,
            authority_validator=lambda: {"state":"ACTIVE","routing_allowed":True,"selected_provider":"connector"})
        executor.lease_deadline = time.monotonic() + 60.0
        return executor

    _task64_good=_Task64OfflineBroker()
    _task64_good_result=_task64_executor(_task64_good).execute(_task64_action,_task64_auth)
    check("TASK 64 closes every managed position but never another EA/manual position",
          _task64_good_result.get("status")=="submitted" and len(_task64_good.close_calls)==2
          and all(call[1].get("magic")==MAGIC for call in _task64_good.close_calls)
          and _task64_good_result.get("target_count")==2)

    _task64_symbol=_Task64OfflineBroker()
    _task64_symbol_action=dict(_task64_action,id="task64-symbol",payload={"symbol":"XAUUSD"})
    _task64_symbol_auth=dict(_task64_auth,action_id="task64-symbol")
    _task64_symbol_result=_task64_executor(_task64_symbol).execute(_task64_symbol_action,_task64_symbol_auth)
    check("TASK 64 symbol-filtered CLOSE_ALL only targets matching managed symbol",
          _task64_symbol_result.get("status")=="submitted" and len(_task64_symbol.close_calls)==1
          and _task64_symbol.close_calls[0][0]=="XAUUSD")

    _task64_empty=_Task64OfflineBroker(positions=[{"ticket":64999,"identifier":74999,"time":1730000199,
        "symbol":"XAUUSD","side":"BUY","volume":0.02,"magic":123456}])
    _task64_empty_result=_task64_executor(_task64_empty).execute(_task64_action,_task64_auth)
    check("TASK 64 returns completed without broker calls when no managed positions exist",
          _task64_empty_result.get("status")=="completed" and not _task64_empty.close_calls)

    _task64_no_magic=_Task64OfflineBroker(missing_magic=True)
    _task64_no_magic_result=_task64_executor(_task64_no_magic).execute(_task64_action,_task64_auth)
    check("TASK 64 missing ownership metadata blocks the entire batch before any close",
          _task64_no_magic_result.get("status")=="rejected" and not _task64_no_magic.close_calls)

    _task64_stale=_Task64OfflineBroker(stale_symbol="EURUSD")
    _task64_stale_result=_task64_executor(_task64_stale).execute(_task64_action,_task64_auth)
    check("TASK 64 preflights every target so a stale later quote prevents all closes",
          _task64_stale_result.get("status")=="rejected" and not _task64_stale.close_calls)

    _task64_bad_identity_positions=[{"ticket":64001,"time":1730000101,"symbol":"XAUUSD",
        "side":"BUY","volume":0.05,"magic":MAGIC}]
    _task64_bad_identity=_Task64OfflineBroker(positions=_task64_bad_identity_positions)
    _task64_bad_identity_result=_task64_executor(_task64_bad_identity).execute(_task64_action,_task64_auth)
    check("TASK 64 ticket-only identity blocks CLOSE_ALL before any broker call",
          _task64_bad_identity_result.get("status")=="rejected" and not _task64_bad_identity.close_calls)

    _task64_unknown_snapshot=_Task64OfflineBroker(positions_ok=False)
    _task64_unknown_snapshot_result=_task64_executor(_task64_unknown_snapshot).execute(_task64_action,_task64_auth)
    check("TASK 64 unknown account position snapshot blocks all broker calls",
          _task64_unknown_snapshot_result.get("status")=="unknown" and not _task64_unknown_snapshot.close_calls)

    _task64_uncertain=_Task64OfflineBroker(uncertain_ticket=64002)
    _task64_uncertain_result=_task64_executor(_task64_uncertain).execute(_task64_action,_task64_auth)
    check("TASK 64 stops on uncertain broker result and forbids retries",
          _task64_uncertain_result.get("status")=="unknown" and
          _task64_uncertain_result.get("retry_allowed") is False and len(_task64_uncertain.close_calls)==2)

    _task64_reject=_Task64OfflineBroker(reject_ticket=64002)
    _task64_reject_result=_task64_executor(_task64_reject).execute(_task64_action,_task64_auth)
    check("TASK 64 preserves a definitive rejection and reports earlier accepted closes",
          _task64_reject_result.get("status")=="partial" and len(_task64_reject.close_calls)==2
          and _task64_reject_result.get("retry_allowed") is False)

    _task64_unapproved=_Task64OfflineBroker()
    _task64_bad_auth=dict(_task64_auth,approved=False)
    _task64_unapproved_result=_task64_executor(_task64_unapproved).execute(_task64_action,_task64_bad_auth)
    check("TASK 64 unapproved CLOSE_ALL cannot reach broker adapter",
          _task64_unapproved_result.get("status")=="rejected" and not _task64_unapproved.close_calls)

    _task64_entries_off=_Task64OfflineBroker()
    _task64_entries_off_result=_task64_executor(_task64_entries_off).execute(_task64_action,_task64_auth)
    check("TASK 64 risk-reducing CLOSE_ALL remains available when new entries are disabled",
          _task64_entries_off_result.get("status")=="submitted")

    _task64_mutate=_Task64OfflineBroker(mutate_after_close=True)
    _task64_mutate_result=_task64_executor(_task64_mutate).execute(_task64_action,_task64_auth)
    check("TASK 64 changed target volume after first close stops remaining batch",
          _task64_mutate_result.get("status")=="unknown" and len(_task64_mutate.close_calls)==1
          and _task64_mutate_result.get("retry_allowed") is False)

    class _Task64DisappearingBroker(_Task64OfflineBroker):
        def __init__(self):
            super().__init__()
            self.snapshot_count=0
        def positions_all(self):
            self.snapshot_count += 1
            if self.snapshot_count == 3:
                # Simulate a target disappearing outside this action after the first
                # accepted close; the connector must stop rather than guess.
                self.positions=[x for x in self.positions if x["ticket"]!=64002]
            return super().positions_all()
    _task64_disappearing=_Task64DisappearingBroker()
    _task64_disappearing_result=_task64_executor(_task64_disappearing).execute(_task64_action,_task64_auth)
    check("TASK 64 target disappearing after a prior close stops the batch as UNKNOWN",
          _task64_disappearing_result.get("status")=="unknown"
          and len(_task64_disappearing.close_calls)==1
          and _task64_disappearing_result.get("retry_allowed") is False)

    _task64_post_snapshot=_Task64OfflineBroker()
    _task64_post_snapshot_result=_task64_executor(_task64_post_snapshot).execute(_task64_action,_task64_auth)
    check("TASK 64 accepted close requests are reported SUBMITTED rather than falsely confirmed flat",
          _task64_post_snapshot_result.get("status")=="submitted"
          and _task64_post_snapshot_result.get("submitted_count")==2
          and _task64_post_snapshot_result.get("remaining")==[])

    print("TASK 64: offline managed CLOSE_ALL execution checks passed")

    # TASK 65: an already-expired assignment must not consume the durable
    # one-shot execution claim. execute() still checks again after a live claim.
    _lease_fence_action = {"id":"lease-fence-action", "account_id":"lease-fence-account",
        "lease_id":"lease-fence-lease", "worker_id":"lease-fence-worker",
        "action_type":"CLOSE", "payload":{}}
    _lease_fence_auth = {"action_id":"lease-fence-action", "account_id":"lease-fence-account",
        "lease_id":"lease-fence-lease", "worker_id":"lease-fence-worker", "approved":True}
    _lease_fence_executor = CentralBridgeActionExecutor(
        object(), "lease-fence-account", "lease-fence-lease", "lease-fence-worker",
        authorization_validator=lambda _action, _authorization: True,
        authority_validator=lambda: {"state":"ACTIVE","routing_allowed":True,"selected_provider":"connector"})
    _lease_fence_executor.lease_deadline = time.monotonic() - 1.0
    class _LeaseFenceJournal:
        def __init__(self): self.claim_calls = 0
        def claim_central_action_handoff_execution(self, *args):
            self.claim_calls += 1
            return True
        def record_central_action_execution_result(self, *args): return True
    _lease_fence_journal = _LeaseFenceJournal()
    _lease_fence_result = _lease_fence_executor.execute_once_with_journal(
        _lease_fence_action, _lease_fence_auth, _lease_fence_journal, "a" * 64)
    check("expired account lease is rejected before consuming the durable one-shot action claim",
          _lease_fence_result.get("status") == "rejected" and
          _lease_fence_result.get("execution_attempted") is False and
          _lease_fence_journal.claim_calls == 0)

    # TASK 65: durable idempotency and crash/uncertain-outcome protection.
    _t65_path = os.path.join(os.path.abspath(os.getcwd()), ".task65_idempotency_%s.sqlite" % uuid.uuid4().hex)
    _t65_store = StateStore(_t65_path)
    _t65_fp = "e" * 64
    _t65_action = {"action_id":"task65-action", "status":"staged", "execution_enabled":False}
    _t65_state, _t65_saved = _t65_store.prepare_central_action(
        "task65-action", "task65-idem-key", _t65_fp, "task65-account", "task65-lease", _t65_action, "task65-worker")
    _t65_replay_state, _t65_replay = _t65_store.prepare_central_action(
        "task65-action", "task65-idem-key", _t65_fp, "task65-account", "task65-lease", _t65_action, "task65-worker")
    check("TASK 65 exact action redelivery returns the original journal record without creating a second action",
          _t65_state == "prepared" and _t65_replay_state == "prepared" and _t65_replay == _t65_action
          and _t65_store.c.execute("SELECT COUNT(*) FROM central_action_journal WHERE action_id='task65-action'").fetchone()[0] == 1)
    _t65_conflict = False
    try:
        _t65_store.prepare_central_action("task65-action-reused", "task65-idem-key", "f"*64,
            "task65-account", "task65-lease", _t65_action, "task65-worker")
    except ValueError:
        _t65_conflict = True
    check("TASK 65 same-account idempotency key cannot be rebound to a different action ID", _t65_conflict)
    _t65_other_account = _t65_store.prepare_central_action("task65-other-account", "task65-idem-key", "f"*64,
        "task65-account-2", "task65-lease-2", _t65_action, "task65-worker-2")
    check("TASK 65 idempotency uniqueness is isolated by account", _t65_other_account[0] == "prepared")
    _t65_claim_1 = _t65_store.mark_central_action_execution_started(
        "task65-action", _t65_fp, "task65-account", "task65-lease")
    _t65_claim_2 = _t65_store.mark_central_action_execution_started(
        "task65-action", _t65_fp, "task65-account", "task65-lease")
    check("TASK 65 atomic execution latch grants one claim and permanently denies a duplicate claim",
          _t65_claim_1 is True and _t65_claim_2 is False)
    _t65_unknown = {"status":"unknown", "execution_attempted":True, "retry_allowed":False,
                    "reason":"offline simulated lost broker response"}
    _t65_saved_once = _t65_store.record_central_action_execution_result(
        "task65-action", _t65_fp, "task65-account", "task65-lease", _t65_unknown)
    _t65_saved_replay = _t65_store.record_central_action_execution_result(
        "task65-action", _t65_fp, "task65-account", "task65-lease", _t65_unknown)
    check("TASK 65 identical UNKNOWN outcome persistence is idempotent",
          _t65_saved_once is True and _t65_saved_replay is False)
    _t65_conflicting_outcome = False
    try:
        _t65_store.record_central_action_execution_result(
            "task65-action", _t65_fp, "task65-account", "task65-lease",
            {"status":"submitted", "execution_attempted":True, "retry_allowed":False})
    except ValueError:
        _t65_conflicting_outcome = True
    check("TASK 65 conflicting broker outcomes are rejected for reconciliation", _t65_conflicting_outcome)
    _t65_store.c.close()
    _t65_store = StateStore(_t65_path)
    _t65_recovered = _t65_store.get_central_action_execution_result("task65-action")
    check("TASK 65 process restart recovers UNKNOWN evidence and recovery-required latch",
          _t65_recovered is not None and _t65_recovered.get("journal_state") == "recovery_required"
          and _t65_recovered.get("execution_result", {}).get("status") == "unknown")
    _t65_store.c.close()
    for _t65_suffix in ("", "-wal", "-shm"):
        try: os.remove(_t65_path + _t65_suffix)
        except OSError: pass
    print("TASK 65: offline idempotency and uncertain-execution checks passed")

    # TASK 66: independent broker-result reconciliation. These checks use only
    # synthetic deal-history snapshots; they never call a live broker adapter.
    _t66_action={"id":"task66-open","payload":{"symbol":"XAUUSDm","volume":0.10}}
    _t66_result={"status":"submitted","execution_attempted":True,
                 "broker_result":{"order":6601,"deal":6602}}
    _t66_base={"scope":"account_trade_deals","complete":True,
        "window_start":1699999900.0,"window_end":1700000100.0,
        "observed_at":1700000100.0,"count":2,"deals":[
        {"deal_ticket":"6602","order_ticket":"6601","position_id":"6610",
         "symbol":"XAUUSDm","magic":MAGIC,"type":0,"entry":0,"reason":0,
         "volume":0.04,"price":2000.0,"profit":0.0,"commission":0.0,"swap":0.0,"time":1700000000.0},
        {"deal_ticket":"6603","order_ticket":"6601","position_id":"6610",
         "symbol":"XAUUSDm","magic":MAGIC,"type":0,"entry":0,"reason":0,
         "volume":0.06,"price":2000.1,"profit":0.0,"commission":0.0,"swap":0.0,"time":1700000001.0}]}
    _t66_full=reconcile_central_action_against_deals(_t66_action,_t66_result,_t66_base)
    check("TASK 66 multiple exact order fills aggregate to confirmed full volume",
          _t66_full.get("state")=="CONFIRMED_FULL" and abs(_t66_full.get("filled_volume",0)-0.10)<1e-9
          and _t66_full.get("matched_deal_tickets")==["6602","6603"])
    _t66_partial_snapshot=dict(_t66_base,count=1,deals=[dict(_t66_base["deals"][0])])
    _t66_partial=reconcile_central_action_against_deals(_t66_action,_t66_result,_t66_partial_snapshot)
    check("TASK 66 incomplete quantity against requested volume is confirmed partial, not full",
          _t66_partial.get("state")=="CONFIRMED_PARTIAL" and abs(_t66_partial.get("filled_volume",0)-0.04)<1e-9)
    _t66_wrong_symbol=dict(_t66_base,deals=[dict(_t66_base["deals"][0],symbol="EURUSD")])
    _t66_wrong_symbol["count"]=1
    _t66_wrong_magic=dict(_t66_base,deals=[dict(_t66_base["deals"][0],magic=MAGIC+1)])
    _t66_wrong_magic["count"]=1
    check("TASK 66 exact ticket with wrong symbol or magic cannot confirm an execution",
          reconcile_central_action_against_deals(_t66_action,_t66_result,_t66_wrong_symbol)["state"]=="NO_MATCH_UNKNOWN"
          and reconcile_central_action_against_deals(_t66_action,_t66_result,_t66_wrong_magic)["state"]=="NO_MATCH_UNKNOWN")
    _t66_no_ids=reconcile_central_action_against_deals(_t66_action,{"status":"unknown"},_t66_base)
    check("TASK 66 missing broker identifiers remain UNKNOWN without inferred rejection",
          _t66_no_ids.get("state")=="NO_MATCH_UNKNOWN" and "no broker identifiers" in _t66_no_ids.get("reason",""))
    _t66_incomplete_rejected=False
    try: reconcile_central_action_against_deals(_t66_action,_t66_result,dict(_t66_base,complete=False))
    except ValueError: _t66_incomplete_rejected=True
    check("TASK 66 incomplete broker history is rejected rather than interpreted as no fill",_t66_incomplete_rejected)
    _t66_duplicate_rejected=False
    try:
        _t66_dup=dict(_t66_base,deals=[dict(_t66_base["deals"][0]),dict(_t66_base["deals"][0])],count=2)
        reconcile_central_action_against_deals(_t66_action,_t66_result,_t66_dup)
    except ValueError: _t66_duplicate_rejected=True
    check("TASK 66 duplicate deal tickets invalidate the broker evidence snapshot",_t66_duplicate_rejected)
    _t66_unrelated=dict(_t66_base,deals=[dict(_t66_base["deals"][0],order_ticket="9999",deal_ticket="9998")],count=1)
    _t66_unrelated_result=reconcile_central_action_against_deals(_t66_action,_t66_result,_t66_unrelated)
    check("TASK 66 complete history with no exact matching order/deal remains NO_MATCH_UNKNOWN",
          _t66_unrelated_result.get("state")=="NO_MATCH_UNKNOWN" and "no retry" in _t66_unrelated_result.get("reason",""))
    _t66_overfill=dict(_t66_base,deals=[dict(_t66_base["deals"][0],volume=0.20)],count=1)
    _t66_overfill_result=reconcile_central_action_against_deals(_t66_action,_t66_result,_t66_overfill)
    check("TASK 66 overfill is quarantined as invalid evidence for manual review",
          _t66_overfill_result.get("state")=="EVIDENCE_INVALID" and _t66_overfill_result.get("filled_volume",0)>_t66_overfill_result.get("requested_volume",0))
    print("TASK 66: offline broker-result reconciliation checks passed")

    # TASK 67: restart recovery and end-to-end durability. SQLite-only fixtures;
    # no MT5 adapter, network transport, or broker order is invoked.
    _t67_fd, _t67_path = tempfile.mkstemp(prefix="gold_scalper_task67_", suffix=".db")
    os.close(_t67_fd)
    try:
        _t67_store = StateStore(_t67_path)
        _t67_fp = "a" * 64
        _t67_action = {"action_id":"task67-restart-action", "status":"staged", "execution_enabled":False}
        _t67_prepared = _t67_store.prepare_central_action(
            "task67-restart-action", "task67-restart-idem", _t67_fp,
            "task67-account", "task67-old-lease", _t67_action, "task67-worker")
        _t67_claimed = _t67_store.mark_central_action_execution_started(
            "task67-restart-action", _t67_fp, "task67-account", "task67-old-lease")
        _t67_unknown = {"status":"unknown", "execution_attempted":True,
                        "retry_allowed":False, "reason":"simulated process interruption"}
        _t67_store.record_central_action_execution_result(
            "task67-restart-action", _t67_fp, "task67-account", "task67-old-lease", _t67_unknown)
        _t67_store.c.close()
        _t67_store = StateStore(_t67_path)
        _t67_recovered = _t67_store.get_central_action_execution_result("task67-restart-action")
        check("TASK 67 restart restores an interrupted action and its UNKNOWN execution evidence",
              _t67_prepared[0] == "prepared" and _t67_claimed is True
              and _t67_recovered is not None
              and _t67_recovered.get("journal_state") == "recovery_required"
              and _t67_recovered.get("execution_result", {}).get("retry_allowed") is False)
        _t67_duplicate_claim = _t67_store.mark_central_action_execution_started(
            "task67-restart-action", _t67_fp, "task67-account", "task67-old-lease")
        check("TASK 67 restart cannot reclaim or replay a previously attempted broker action",
              _t67_duplicate_claim is False)
        _t67_old_lease_rows = _t67_store.central_action_recovery_records(
            "task67-account", "task67-new-lease", limit=10)
        check("TASK 67 new lease receives the unresolved prior-lease action for recovery",
              len(_t67_old_lease_rows) == 1
              and _t67_old_lease_rows[0].get("action_id") == "task67-restart-action"
              and _t67_old_lease_rows[0].get("origin_lease_id") == "task67-old-lease")
        _t67_store.c.close()
    finally:
        for _t67_suffix in ("", "-wal", "-shm"):
            try: os.remove(_t67_path + _t67_suffix)
            except OSError: pass

    _t67_good_report = {"state":"READY_FOR_IDENTITY_RECONCILIATION",
        "descriptive_only":True, "entry_authorization":False,
        "execution_authorization":False, "position_action_authorization":False,
        "historical_momentum_inferred":False, "tick_history_available":False,
        "fresh_ticks_required":True, "saved_position_count":2,
        "broker_position_count":2, "pending_action_count":1,
        "evidence_complete":True, "count_match":True}
    _t67_report_check = validate_restart_recovery_report(_t67_good_report)
    check("TASK 67 restart readiness report is descriptive-only and never grants trading authority",
          _t67_report_check.get("valid") is True
          and _t67_report_check.get("entry_authorization") is False
          and _t67_report_check.get("execution_authorization") is False
          and _t67_report_check.get("position_action_authorization") is False)
    _t67_bad_report = dict(_t67_good_report, execution_authorization=True)
    check("TASK 67 restart report with any execution authority is quarantined",
          validate_restart_recovery_report(_t67_bad_report).get("valid") is False
          and validate_restart_recovery_report(_t67_bad_report).get("state") == "QUARANTINED")
    _t67_count_mismatch = dict(_t67_good_report, broker_position_count=3)
    check("TASK 67 mismatched saved and broker position counts cannot reach recovery-ready state",
          validate_restart_recovery_report(_t67_count_mismatch).get("valid") is False)
    _t67_missing_ticks = dict(_t67_good_report, fresh_ticks_required=False)
    check("TASK 67 restart cannot infer historical momentum and requires fresh ticks",
          validate_restart_recovery_report(_t67_missing_ticks).get("valid") is False)
    _t67_quarantine = dict(_t67_good_report, state="QUARANTINED", evidence_complete=False, count_match=False)
    check("TASK 67 incomplete restart evidence remains safely quarantined",
          validate_restart_recovery_report(_t67_quarantine).get("valid") is True
          and validate_restart_recovery_report(_t67_quarantine).get("state") == "QUARANTINED")
    print("TASK 67: offline restart-recovery and end-to-end durability checks passed")

    # TASK 68: exact, typed, outcome-bound action-result acknowledgement.
    _t68_fd, _t68_path = tempfile.mkstemp(prefix="gold_scalper_task68_", suffix=".db")
    os.close(_t68_fd)
    try:
        _t68_store = StateStore(_t68_path)
        _t68_fp = "e" * 64
        _t68_store.prepare_central_action("task68-exact-ack", "task68-exact-idem", _t68_fp,
            "task68-account", "task68-lease", {"action_type":"CLOSE"}, "task68-worker")
        _t68_store.mark_central_action_execution_started("task68-exact-ack", _t68_fp,
            "task68-account", "task68-lease")
        _t68_store.record_central_action_execution_result("task68-exact-ack", _t68_fp,
            "task68-account", "task68-lease", {"status":"submitted", "execution_attempted":True,
            "retry_allowed":False})
        _t68_valid_ack = {"action_id":"task68-exact-ack", "status":"submitted", "idempotent":False}
        _t68_saved = _t68_store.record_central_action_submission_ack("task68-exact-ack", _t68_valid_ack)
        _t68_exact_replay = _t68_store.record_central_action_submission_ack("task68-exact-ack", _t68_valid_ack)
        _t68_state = _t68_store.c.execute("SELECT state,server_ack_json FROM central_action_journal WHERE action_id=?",
            ("task68-exact-ack",)).fetchone()
        check("TASK 68 exact action-result acknowledgement is saved once and exact replay is idempotent",
            _t68_saved is True and _t68_exact_replay is False and _t68_state[0] == "recovery_required"
            and json.loads(_t68_state[1]) == _t68_valid_ack)
        _t68_invalid = [
            {"action_id":123, "status":"submitted", "idempotent":False},
            {"action_id":"task68-exact-ack", "status":"confirmed", "idempotent":False},
            {"action_id":"task68-exact-ack", "status":"ambiguous", "idempotent":False},
            {"action_id":"task68-exact-ack", "status":"submitted", "idempotent":"false"},
            {"action_id":"other-action", "status":"submitted", "idempotent":False},
        ]
        _t68_rejected = 0
        for _t68_candidate in _t68_invalid:
            try:
                _t68_store.record_central_action_submission_ack("task68-exact-ack", _t68_candidate)
            except (ValueError, TypeError):
                _t68_rejected += 1
        check("TASK 68 acknowledgement rejects wrong action, wrong outcome, confirmation claims and type coercion",
            _t68_rejected == len(_t68_invalid))
        _t68_conflict_rejected = False
        try:
            _t68_store.record_central_action_submission_ack("task68-exact-ack",
                {"action_id":"task68-exact-ack", "status":"submitted", "idempotent":True})
        except ValueError:
            _t68_conflict_rejected = True
        check("TASK 68 conflicting idempotency acknowledgement replay is rejected without overwriting the first receipt",
            _t68_conflict_rejected and json.loads(_t68_store.c.execute(
                "SELECT server_ack_json FROM central_action_journal WHERE action_id=?",
                ("task68-exact-ack",)).fetchone()[0]) == _t68_valid_ack)
        _t68_store.c.close()
        _t68_store = StateStore(_t68_path)
        _t68_after_restart = _t68_store.get_central_action_execution_result("task68-exact-ack")
        _t68_ack_after_restart = _t68_store.c.execute(
            "SELECT server_ack_json,state FROM central_action_journal WHERE action_id=?",
            ("task68-exact-ack",)).fetchone()
        check("TASK 68 exact server receipt survives SQLite reopen and never resolves broker reconciliation",
            _t68_after_restart is not None and _t68_after_restart.get("journal_state") == "recovery_required"
            and json.loads(_t68_ack_after_restart[0]) == _t68_valid_ack
            and _t68_ack_after_restart[1] == "recovery_required")
        _t68_store.c.close()
    finally:
        for _t68_suffix in ("", "-wal", "-shm"):
            try: os.remove(_t68_path + _t68_suffix)
            except OSError: pass
    print("TASK 68: exact action-result acknowledgement checks passed")

    # STAGE 2 STEP 5: broker-authoritative margin evidence adapter.
    class _MarginEvidenceBroker:
        def __init__(self):
            self.calls = []
        def margin_required(self, symbol, side, volume, price):
            self.calls.append((symbol, side, volume, price))
            return volume * 125.0
    _margin_broker = _MarginEvidenceBroker()
    _margin_evidence = build_broker_margin_evidence(
        _margin_broker, "XAUUSDm", "BUY", 2000.25, [0.01, 0.02, 0.03], observed_at=1700000000.0)
    check("STAGE 2 STEP 5 margin evidence uses broker calculation for every exact requested candidate",
          _margin_evidence.get("margin_required_by_volume") == {"0.01":1.25,"0.02":2.5,"0.03":3.75}
          and len(_margin_broker.calls) == 3
          and all(call[0] == "XAUUSDm" and call[1] == "BUY" and call[3] == 2000.25 for call in _margin_broker.calls))
    check("STAGE 2 STEP 5 margin evidence is timestamped and grants no trading authority",
          _margin_evidence.get("observed_at") == 1700000000.0
          and _margin_evidence.get("broker_calculated") is True
          and _margin_evidence.get("entry_authorized") is False
          and _margin_evidence.get("broker_action_created") is False)
    _margin_invalid_rejected = 0
    for _margin_bad in ([0.01, 0.01], [0.01, float("nan")], [], [0.01] * 65):
        try:
            build_broker_margin_evidence(_margin_broker, "XAUUSDm", "BUY", 2000.25, _margin_bad, observed_at=1700000000.0)
        except ValueError:
            _margin_invalid_rejected += 1
    check("STAGE 2 STEP 5 margin evidence rejects duplicates, non-finite, empty and oversized candidate sets",
          _margin_invalid_rejected == 4)
    class _BadMarginEvidenceBroker:
        def margin_required(self, *args): return float("nan")
    _margin_bad_result_rejected = False
    try:
        build_broker_margin_evidence(_BadMarginEvidenceBroker(), "XAUUSDm", "SELL", 2000.0, [0.01], observed_at=1700000000.0)
    except RuntimeError:
        _margin_bad_result_rejected = True
    check("STAGE 2 STEP 5 invalid broker margin result fails closed", _margin_bad_result_rejected)

    # STAGE 2 STEP 9: connector request verification, broker calculation and durable retry.
    _margin_now = time.time()
    _margin_req = {"request_id":"margin-step9-request-0001", "account_id":"acct-step9",
                   "worker_id":"worker-step9", "lease_id":"lease-step9", "symbol":"XAUUSDm",
                   "side":"BUY", "price":2000.25, "candidate_volumes":[0.01,0.02],
                   "requested_at":_margin_now-1, "expires_at":_margin_now+30}
    _margin_req_wire = json.dumps(_margin_req, sort_keys=True, separators=(",",":"), allow_nan=False).encode("utf-8")
    _margin_req_digest = hashlib.sha256(_margin_req_wire).hexdigest()
    class _Step9MarginClient:
        def __init__(self, row): self.row=row; self.posts=[]
        def call(self, method, path, payload=None, timeout=None):
            if method == "GET" and path.startswith("/api/v1/workers/bridge/margin-requests"):
                return {"requests":[dict(self.row, candidate_volumes=list(self.row["candidate_volumes"]))],
                        "server_time":_margin_now, "batch_limit":16,
                        "entry_authorized":False, "broker_actions_created":False}
            if method == "POST" and path == "/api/v1/workers/bridge/margin-results":
                self.posts.append(payload)
                return {"accepted":True,"idempotent":False,"request_id":payload["request_id"],
                        "entry_authorized":False,"broker_action_created":False}
            raise AssertionError("unexpected Step 9 fake API call")
    _margin_row = dict(_margin_req, request_sha256=_margin_req_digest)
    _margin_client = _Step9MarginClient(_margin_row)
    _margin_tmp = tempfile.mkdtemp(prefix="gs-step9-margin-")
    _margin_store = StateStore(os.path.join(_margin_tmp,"state.db"))
    try:
        _margin_transport = CentralBridgeTransport(_margin_client,"worker-step9",_margin_store)
        _margin_polled, _margin_server_time = _margin_transport.poll_margin_requests("acct-step9","lease-step9")
        check("STAGE 2 STEP 9 connector verifies exact request identity, lease, quote and canonical digest",
              len(_margin_polled)==1 and _margin_polled[0]["request_sha256"]==_margin_req_digest and _margin_server_time==_margin_now)
        _margin_fake_broker = _MarginEvidenceBroker()
        _margin_evidence_step9 = build_broker_margin_evidence(_margin_fake_broker,"XAUUSDm","BUY",2000.25,[0.01,0.02],observed_at=_margin_now)
        _margin_ack_step9 = _margin_transport.submit_margin_result("acct-step9","lease-step9",_margin_req["request_id"],_margin_req_digest,_margin_evidence_step9)
        check("STAGE 2 STEP 9 connector submits exact broker evidence and requires evidence-only acknowledgement",
              _margin_ack_step9.get("accepted") is True and len(_margin_client.posts)==1
              and _margin_client.posts[0]["evidence"]==_margin_evidence_step9)
        _margin_cross_client = _Step9MarginClient(dict(_margin_row,account_id="acct-other"))
        _margin_cross_rejected = False
        try: CentralBridgeTransport(_margin_cross_client,"worker-step9",_margin_store).poll_margin_requests("acct-step9","lease-step9")
        except RuntimeError: _margin_cross_rejected = True
        check("STAGE 2 STEP 9 connector rejects cross-account margin requests",_margin_cross_rejected)
        _margin_tampered_client = _Step9MarginClient(dict(_margin_row,price=2001.0))
        _margin_tampered_rejected = False
        try: CentralBridgeTransport(_margin_tampered_client,"worker-step9",_margin_store).poll_margin_requests("acct-step9","lease-step9")
        except RuntimeError: _margin_tampered_rejected = True
        check("STAGE 2 STEP 9 connector rejects tampered quote/fingerprint",_margin_tampered_rejected)
        _margin_saved_key = "central_margin_result:acct-step9:" + _margin_req["request_id"]
        _margin_store.kv_set(_margin_saved_key,{"request_sha256":_margin_req_digest,"account_id":"acct-step9",
            "worker_id":"worker-step9","lease_id":"lease-step9","evidence":_margin_evidence_step9})
        _margin_store.c.close()
        _margin_store_reopened = StateStore(os.path.join(_margin_tmp,"state.db"))
        _margin_recovered = _margin_store_reopened.kv_get(_margin_saved_key)
        check("STAGE 2 STEP 9 exact broker evidence survives connector restart for idempotent resubmission",
              isinstance(_margin_recovered,dict) and _margin_recovered.get("request_sha256")==_margin_req_digest
              and _margin_recovered.get("evidence")==_margin_evidence_step9)
        _margin_store_reopened.c.close()
        # Exercise the actual AccountRunner processing method: first pass
        # calculates and persists; a retry submits the saved evidence unchanged.
        _processor_tmp = tempfile.mkdtemp(prefix="gs-step9-processor-")
        _processor_store = StateStore(os.path.join(_processor_tmp,"state.db"))
        class _Step9ProcessorBridge:
            worker_id = "worker-step9"
            def __init__(self): self.submissions=[]
            def poll_margin_requests(self, account_id, lease_id): return ([dict(_margin_req, request_sha256=_margin_req_digest)], _margin_now)
            def submit_margin_result(self, account_id, lease_id, request_id, digest, evidence):
                self.submissions.append(evidence)
                return {"accepted":True,"idempotent":len(self.submissions)>1,"request_id":request_id,
                        "entry_authorized":False,"broker_action_created":False}
        _processor_bridge = _Step9ProcessorBridge()
        _processor_broker = _MarginEvidenceBroker()
        _processor_runner = AccountRunner.__new__(AccountRunner)
        _processor_runner.bridge = _processor_bridge
        _processor_runner.bridge_last_margin_poll = 0.0
        _processor_runner.a = {"account_id":"acct-step9","lease_id":"lease-step9"}
        _processor_runner.conn = type("_Conn",(),{"store":_processor_store})()
        _processor_runner._process_central_margin_requests(_processor_broker)
        _first_calls = len(_processor_broker.calls)
        _processor_runner.bridge_last_margin_poll = 0.0
        _processor_runner._process_central_margin_requests(_processor_broker)
        check("STAGE 2 STEP 9 AccountRunner processes requests and retries saved evidence without recalculation",
              _first_calls==2 and len(_processor_broker.calls)==_first_calls
              and len(_processor_bridge.submissions)==2
              and _processor_bridge.submissions[0]==_processor_bridge.submissions[1])
        _processor_store.c.close()
        for _processor_suffix in ("","-wal","-shm"):
            try: os.remove(os.path.join(_processor_tmp,"state.db")+_processor_suffix)
            except OSError: pass
        try: os.rmdir(_processor_tmp)
        except OSError: pass
    finally:
        for _margin_suffix in ("","-wal","-shm"):
            try: os.remove(os.path.join(_margin_tmp,"state.db")+_margin_suffix)
            except OSError: pass
        try: os.rmdir(_margin_tmp)
        except OSError: pass

    print("RESULT:", "ALL PASSED" if not fails else "FAILED: %s" % fails)
    return 0 if not fails else 1

# =============================================================================
# SECTION 9 - CLI
# =============================================================================
def main(argv=None):
    ap = argparse.ArgumentParser(prog="gold_scalper_connector")
    sub = ap.add_subparsers(dest="cmd")
    en = sub.add_parser("enroll"); en.add_argument("--url", default=None)
    re = sub.add_parser("reenroll", help="preserve unreadable local credentials and perform a fresh enrollment")
    re.add_argument("--url", default=None)
    re.add_argument("--confirm-reset-local-credentials", action="store_true")
    for n in ("run", "desktop", "background", "status", "install-startup", "uninstall-startup", "selftest", "release-check"):
        sub.add_parser(n)
    ex = sub.add_parser("export-held-reconciliation", help="export held old-lease evidence for the BOT E7A admin quarantine import; export only, never upload or replay")
    ex.add_argument("--account", default=None, help="optional exact account ID filter")
    ex.add_argument("--output", required=True, help="destination JSON file; existing file will be replaced")
    ex.add_argument("--limit", type=int, default=500)
    aw = sub.add_parser("account-worker")
    aw.add_argument("--account", required=True); aw.add_argument("--root", required=True); aw.add_argument("--dir", required=True); aw.add_argument("--terminal")
    a = ap.parse_args(argv)
    a.cmd = a.cmd or ("desktop" if platform.system() == "Windows" else "run")
    if a.cmd not in ("account-worker", "selftest", "release-check", "install-startup", "uninstall-startup"):
        recovery = recover_interrupted_update(__file__)
        if recovery.get("recovered"):
            print("An interrupted connector update was safely rolled back to the previous version.")
    if a.cmd == "selftest":
        return selftest()
    if a.cmd == "release-check":
        report = final_release_validation()
        print(json.dumps(report, indent=2, sort_keys=True))
        return release_validation_exit_code(report)
    if a.cmd == "desktop":
        return desktop_app(start_hidden=False)
    if a.cmd == "background":
        return desktop_app(start_hidden=True)
    if a.cmd == "account-worker":
        account_worker_main(a.account, a.root, a.dir, a.terminal)
        return 0
    if a.cmd == "install-startup": return startup(True)
    if a.cmd == "uninstall-startup": return startup(False)
    setup_logging()
    c = Connector()
    if a.cmd == "enroll":
        c.enroll(a.url or connector_backend_urls({}))
    elif a.cmd == "reenroll":
        if not a.confirm_reset_local_credentials:
            raise SystemExit("Refusing re-enrollment without --confirm-reset-local-credentials")
        backup = c.secrets.quarantine_for_reenrollment(confirm=True)
        if backup:
            print("Preserved previous protected credential file:", os.path.basename(backup))
        # A recovered installation must never reuse the old installation ID with
        # a newly generated token: Render correctly treats that as a credential
        # conflict (or a revoked installation). Start a distinct registration.
        enrollment_urls = a.url or connector_backend_urls({})
        enrollment_primary = enrollment_urls[0] if isinstance(enrollment_urls, (list, tuple)) else enrollment_urls
        c.cfg = fresh_reenrollment_config(c.cfg, enrollment_primary)
        atomic_write(c.cfg_path, json.dumps(c.cfg, separators=(",", ":")).encode())
        secure_local_path(c.cfg_path, is_dir=False)
        print("Fresh installation identity created. Ask an administrator to revoke the previous worker registration if it still exists.")
        c.enroll(enrollment_urls)
    elif a.cmd == "export-held-reconciliation":
        bundle = c.store.export_held_central_reconciliation_bundle(a.account, a.limit)
        target = os.path.abspath(a.output)
        atomic_write(target, json.dumps(bundle,separators=(",",":"),sort_keys=True,allow_nan=False).encode("utf-8"))
        secure_local_path(target, is_dir=False)
        print(json.dumps({"exported":bundle["bundle"]["record_count"],
                          "bundle_sha256":bundle["bundle_sha256"],
                          "output":target,"read_only":True,"uploaded":False},indent=2))
    elif a.cmd == "status":
        print(json.dumps(dict(version=VERSION, enrolled=bool(c.cfg.get("url")), data_dir=c.dir, terminals=find_terminals(),
                              strategy_gaps=strategy_gaps(), open_state_positions=sum(len(StateStore(os.path.join(c._account_dir(a), "state.db")).all_pos()) for a in os.listdir(c._account_dirs()) if os.path.exists(os.path.join(c._account_dir(a), "state.db")))), indent=2))
    else:
        lock = SingleInstance(os.path.join(c.dir, "connector.lock"))
        try:
            c.run()
        except KeyboardInterrupt:
            c.stop_evt.set()

if __name__ == "__main__":
    sys.exit(main() or 0)
