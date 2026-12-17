#!/usr/bin/env python3
"""
GOLD SCALPER AI - CONNECTOR (Windows, single file)

Runs next to a MetaTrader 5 terminal (MetaTrader5 Python package is Windows-only).
Talks to the BOT (Render) over outbound HTTPS and loads the BOT-owned trading engine module
from GoldScalperAI_BOT.py. Owns only MT5 adapter, local persistence/secret store, heartbeat,
lease, command transport, broker execution and broker-result verification. It contains no strategy policy.

WINDOWS USE (64-bit Windows, Python 3.9+ installed once):
  1. Install/run the paired release with connector.py and bot.py (or the bundled
     GoldScalperAI_BOT.py) together. The connector validates the BOT engine protocol
     and required API before any account worker can start. An optional remote engine
     source must be explicitly pinned to an immutable 40-character Git commit URL.
  2. Run: python connector.py
  3. The dashboard reports Render registration/heartbeat, MT5 terminal, account workers and diagnostics.
     Use Run in background to hide the dashboard while the bridge keeps running; reopen it
     from the Gold Scalper AI notification-area icon.
  The connector installs its missing Python dependencies, detects an existing official MT5 terminal (it does not install MT5), registers this PC
  directly with the BOT Render API using an owner-issued enrollment key, and registers itself to start at Windows logon.
  Broker account credentials are retrieved securely from the BOT when the WEB account is assigned.
Other commands: status | install-startup | uninstall-startup | selftest

One connector installation supervises isolated account workers. Render schedules accounts across all registered computers using reported RAM, disk and CPU headroom. Each account worker has its own MT5 terminal copy, engine instance and SQLite state database.

"""
import argparse, base64, collections, ctypes, datetime, hashlib, json, logging, math, os, platform, queue
import re, socket, sqlite3, subprocess, sys, threading, time, uuid, shutil, secrets

VERSION = "5.9.7"
# Release labels are diagnostic only. Runtime compatibility is determined by the
# stable connector protocol, config schema, and required engine API.
BOT_ENGINE_PROTOCOL_REQUIRED = 1
BACKEND_CONFIG_SCHEMA_REQUIRED = 1
REQUIRED_BACKEND_CAPABILITIES = frozenset({
    "worker_bearer_auth_v1", "worker_register_v1", "worker_heartbeat_v1",
    "engine_config_v1", "worker_command_ack_v1", "worker_command_result_v1",
    "worker_account_credentials_v1", "worker_log_ingest_v1",
    "account_assignment_v1", "account_telemetry_v1", "position_events_v1",
    "worker_lease_v1", "worker_heartbeat_ack_v2",
})
# Runtime fallback is deliberately opt-in. The installer bundles the paired BOT
# engine; silently falling back to a moving main-branch URL can load stale code.
# Set GS_BOT_ENGINE_URL only when operating an unbundled/source installation.
BOT_ENGINE_SOURCE_URL = os.environ.get("GS_BOT_ENGINE_URL", "").strip()

BOT_URL = os.environ.get("GS_BOT_URL", "https://gold-trading-bot-1-15n5.onrender.com").strip().rstrip("/")  # Gold Scalper AI BOT on Render
AUTO_INSTALL_MT5 = False  # The connector must use an already-installed MT5 terminal; it never installs a second MT5 product.
MT5_SETUP_URL = os.environ.get("GS_MT5_SETUP_URL", "").strip()  # Optional installer URL; no language/runtime dependency.

# =============================================================================
# SECTION 2 - utilities, logging with redaction, DPAPI secret store, state store
# =============================================================================
def data_dir():
    base = os.environ.get("GS_DATA_DIR") or os.path.join(
        os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or os.environ.get("PROGRAMDATA") or os.path.expanduser("~"),
        "GoldScalperAI")
    os.makedirs(base, exist_ok=True)
    return base

def atomic_write(path, raw):
    """Write bytes beside the destination, then atomically replace it."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    tmp = path + ".tmp-" + uuid.uuid4().hex
    try:
        with open(tmp, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp): os.remove(tmp)
        except OSError:
            pass


class Redactor(logging.Filter):
    secrets = set()
    def filter(self, record):
        msg = record.getMessage()
        for s in list(Redactor.secrets):
            if s and len(s) >= 4:
                msg = msg.replace(s, "***")
        msg = re.sub(r"(?i)(password|token|secret)(['\"]?\s*[:=]\s*['\"]?)[^\s,'\"}]+", r"\1\2***", msg)
        record.msg, record.args = msg, ()
        return True


def _safe_diagnostic(value, limit=700):
    """Return a bounded diagnostic with credentials and tokens redacted."""
    msg = str(value or "Unknown error")
    msg = re.sub(r"(?i)(password|token|secret)(\s*[:=]\s*)[^\s,;]+", r"\1\2[REDACTED]", msg)
    for secret in list(Redactor.secrets):
        if secret and len(secret) >= 4:
            msg = msg.replace(secret, "[REDACTED]")
    return msg[:limit]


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


def setup_logging():
    log = logging.getLogger("gs")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    # Append-only log file: do not rotate away records before the durable upload
    # scanner can spool and receive acknowledgement from the BOT.
    handlers = [logging.FileHandler(os.path.join(data_dir(), "connector.log"), mode="a", encoding="utf-8")]
    if os.environ.get("GS_BACKGROUND", "0") != "1":
        handlers.append(logging.StreamHandler())
    for h in handlers:
        h.setFormatter(fmt)
        h.addFilter(Redactor())
        log.addHandler(h)
    return log

log = logging.getLogger("gs")

class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

class SecretStore:
    """Windows DPAPI (bound to the Windows user). Non-Windows needs GS_ALLOW_INSECURE_STORE=1 (tests only)."""
    def __init__(self, path):
        self.path = path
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
        atomic_write(self.path, self._protect(json.dumps(obj, separators=(",", ":")).encode()))
    def load(self):
        if not os.path.exists(self.path):
            return {}
        with open(self.path, "rb") as f:
            return json.loads(self._unprotect(f.read()))

class StateStore:
    """Durable engine state (survives restarts). SQLite, one file per connector."""
    def __init__(self, path):
        self.lock = threading.RLock()
        self.c = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self.c.execute("PRAGMA journal_mode=WAL")
        self.c.executescript("""
          CREATE TABLE IF NOT EXISTS pos(key TEXT PRIMARY KEY, data TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS outbox(event_id TEXT PRIMARY KEY, data TEXT NOT NULL, sent INTEGER DEFAULT 0, ts REAL);
          CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
          CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY, data TEXT NOT NULL, ts REAL, status TEXT);
          CREATE TABLE IF NOT EXISTS log_offsets(path TEXT PRIMARY KEY, inode TEXT NOT NULL, offset INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS log_outbox(event_id TEXT PRIMARY KEY, source TEXT NOT NULL, seq TEXT NOT NULL,
            content TEXT NOT NULL, ts REAL NOT NULL, sent INTEGER NOT NULL DEFAULT 0);
        """)
        self.c.commit()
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
    def add_intent(self, d):
        iid = uuid.uuid4().hex
        self._x("INSERT INTO intents(id,data,ts,status) VALUES(?,?,?,'pending')", (iid, json.dumps(d), time.time()))
        return iid
    def set_intent(self, iid, status):
        self._x("UPDATE intents SET status=? WHERE id=?", (status, iid))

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


class MT5Broker:
    DONE = (10009, 10008, 10010)
    def __init__(self, path=None):
        mt5 = ensure_package("MetaTrader5", "MetaTrader5")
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

            # Verify broker identity and DEMO/LIVE mode only after initialize has
            # authenticated with the web-supplied credentials. A mismatch is fatal;
            # never silently adopt a different account from a reused terminal.
            self.assert_assigned_identity()
        finally:
            window_stop.set()
            if window_thread is not None:
                window_thread.join(timeout=1.0)
            if platform.system() == "Windows" and self.path:
                _hide_terminal_windows_for_path(self.path)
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
        return dict(login=str(a.login), server=a.server, mode=mode, balance=a.balance, equity=a.equity,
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
        result = dict(digits=i.digits, point=i.point, tick_size=i.trade_tick_size or i.point, volume_min=i.volume_min,
                      volume_max=i.volume_max, volume_step=i.volume_step, stops_level=i.trade_stops_level,
                      freeze_level=i.trade_freeze_level, filling=i.filling_mode, trade_mode=int(i.trade_mode))
        numeric = ("point", "tick_size", "volume_min", "volume_max", "volume_step")
        if any(not math.isfinite(float(result[k])) or float(result[k]) <= 0 for k in numeric):
            raise ConnectionError("broker returned an invalid symbol specification")
        if result["volume_max"] < result["volume_min"] or result["digits"] < 0:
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
    def _send(self, req):
        # A preflight rejection is definitive: order_send has not been called.
        chk = self.mt5.order_check(req)
        if chk is None or chk.retcode not in (0, 10009):
            return dict(ok=False, retcode=getattr(chk, "retcode", None), comment="order_check: %s" % (getattr(chk, "comment", self.mt5.last_error()),))
        r = self.mt5.order_send(req)
        if r is None:
            raise UnknownOutcome("order_send returned None: %s" % (self.mt5.last_error(),))
        # MT5 TIMEOUT (10012) and CONNECTION (10031) may be reported after the
        # trade server received the request. Reconcile broker state; never retry blindly.
        if int(getattr(r, "retcode", -1)) in (10012, 10031):
            raise UnknownOutcome("MT5 ambiguous execution retcode %s: %s" % (r.retcode, getattr(r, "comment", "")))
        return dict(ok=r.retcode in self.DONE, retcode=r.retcode, comment=r.comment, order=r.order, deal=r.deal, price=r.price, volume=r.volume)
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
        req = dict(action=self.mt5.TRADE_ACTION_DEAL, symbol=symbol, volume=volume,
                   type=self.mt5.ORDER_TYPE_BUY if side == "BUY" else self.mt5.ORDER_TYPE_SELL,
                   price=t["ask"] if side == "BUY" else t["bid"], sl=sl, tp=tp, deviation=30, magic=MAGIC,
                   comment=comment[:31], type_time=self.mt5.ORDER_TIME_GTC, type_filling=self._fill(spec))
        return self._send(req)
    def modify(self, symbol, ticket, sl, tp):
        self.assert_assigned_identity()
        return self._send(dict(action=self.mt5.TRADE_ACTION_SLTP, symbol=symbol, position=ticket, sl=sl, tp=tp, magic=MAGIC))
    def close(self, symbol, pos, volume, comment, spec):
        self.assert_assigned_identity()
        t = self.tick(symbol)
        buy = pos["side"] == "BUY"
        return self._send(dict(action=self.mt5.TRADE_ACTION_DEAL, symbol=symbol, volume=volume, position=pos["ticket"],
                               type=self.mt5.ORDER_TYPE_SELL if buy else self.mt5.ORDER_TYPE_BUY,
                               price=t["bid"] if buy else t["ask"], deviation=30, magic=MAGIC, comment=comment[:31],
                               type_time=self.mt5.ORDER_TIME_GTC, type_filling=self._fill(spec)))
    def close_deal(self, position_id):
        deals = self.mt5.history_deals_get(position=position_id) or []
        outs = [d for d in deals if d.entry in (1, 3)]
        if not outs:
            return None
        return dict(price=outs[-1].price, profit=sum(d.profit for d in deals), commission=sum(d.commission for d in deals),
                    swap=sum(d.swap for d in deals), reason=outs[-1].reason, time=outs[-1].time)

class SimBroker:
    """Deterministic in-memory broker used by selftest/tests. Hedging account, gold-like spec."""
    def __init__(self, mode="demo", equity=100.0, login="1"):
        self.mode_, self.equity, self.login_, self.t, self.bid, self.spread = mode, equity, login, 1000.0, 2000.0, 0.20
        self.pos, self.next_ticket, self.sent, self.fail_next, self.none_next = {}, 1, [], None, False
        self.closed = {}
    def connect(self, *a): pass
    def shutdown(self): pass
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
    def modify(self, symbol, ticket, sl, tp):
        g = self._gate()
        if g: return g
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
)
_missing_engine_api = [name for name in _required_engine_api if not hasattr(_bot_engine, name)]
if _missing_engine_api:
    raise RuntimeError("Loaded BOT engine is incompatible; missing required API: %s" % ", ".join(_missing_engine_api))
_bot_engine.log = log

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

class ApiError(Exception):
    def __init__(self, status, body):
        super().__init__("HTTP %s %s" % (status, body))
        self.status, self.body = status, body

class BackendClient:
    def __init__(self, url, token=None):
        requests = ensure_package("requests", "requests")
        if not (url.startswith("https://") or "localhost" in url or "127.0.0.1" in url or os.environ.get("GS_ALLOW_HTTP") == "1"):
            raise ValueError("BOT url must be https")
        self.url, self.token, self.s = url.rstrip("/"), token, requests.Session()
        self._request_lock = threading.RLock()
        # Retry only connection establishment failures. Do not replay a request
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
    def call(self, method, path, body=None, timeout=15):
        h = {"Content-Type": "application/json", "User-Agent": "GoldScalperConnector/" + VERSION}
        if self.token:
            h["Authorization"] = "Bearer " + self.token
        request_timeout = timeout if isinstance(timeout, tuple) else (5, timeout)
        with self._request_lock:
            r = self.s.request(method, self.url + path, json=body, headers=h, timeout=request_timeout)
        try:
            data = r.json()
        except ValueError:
            data = {"raw": r.text[:200]}
        if r.status_code >= 400:
            raise ApiError(r.status_code, data)
        return data

def validate_heartbeat_ack(response, expected_worker_id):
    """Accept only a complete heartbeat acknowledgement from this exact worker."""
    if not isinstance(response, dict):
        raise RuntimeError("BOT heartbeat endpoint returned a non-object acknowledgement")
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
    if not isinstance(response.get("assignments"), list) or not isinstance(response.get("commands"), list):
        raise RuntimeError("BOT heartbeat acknowledgement is missing assignments or commands")
    return server_time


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
    # The v2 heartbeat acknowledgement is mandatory: without an advertised
    # capability the connector cannot prove that Render acknowledged this exact
    # worker identity, so it must not mark the computer online.
    if not isinstance(capabilities, (list, tuple)):
        raise RuntimeError("BOT backend does not advertise the required heartbeat acknowledgement capability")
    missing = sorted(REQUIRED_BACKEND_CAPABILITIES.difference(str(x) for x in capabilities))
    if missing:
        raise RuntimeError("BOT backend is missing required connector capabilities: %s" % ", ".join(missing))
    fingerprint = str(config.get("hash", ""))
    if not re.fullmatch(r"[a-fA-F0-9]{16,64}", fingerprint):
        raise RuntimeError("BOT engine config fingerprint is missing or invalid")
    return True

def make_broker():
    if platform.system() != "Windows":
        raise RuntimeError("MT5 Python execution requires a Windows connector computer")
    return MT5Broker(os.environ.get("MT5_PATH") or None)

class FatalMismatch(Exception):
    pass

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


class AccountRunner(threading.Thread):
    def __init__(self, conn, assignment):
        super().__init__(daemon=True, name="runner-" + assignment["account_id"][:6])
        self.conn, self.a = conn, assignment
        self.engine, self.stop_evt, self.state = None, threading.Event(), "starting"
        self.broker_readiness = {"status": "WAITING", "ready_for_new_entries": False,
                                 "blockers": ["broker_login_not_yet_verified"]}
        self.cmds = queue.Queue()
        self.pending_command_ids = set()
        self.pending_command_lock = threading.Lock()
        self.server_time_offset = None
        self.issue = None
        self.last_successful_connection_at = None
        self.progress_ts = time.time()
    def mark_progress(self):
        self.progress_ts = time.time()
    def apply(self, a, server_time):
        self.a = a
        e = self.engine
        if e:
            e.entries_allowed, e.server_reason = bool(a["entries_allowed"]), a.get("entries_reason")
            e.licence_key = a.get("licence_key")
            e.lease_deadline = time.monotonic() + (a["lease_expires_at"] - server_time) - 5
    def stop(self):
        self.stop_evt.set()
    def queue_command(self, command_id, command_type, expires_at=None):
        cid = str(command_id)
        with self.pending_command_lock:
            if cid in self.pending_command_ids:
                return False
            self.pending_command_ids.add(cid)
            self.cmds.put((cid, command_type, expires_at))
            return True
    def run(self):
        backoff = 2
        while not self.stop_evt.is_set():
            broker = None
            eng = None
            try:
                self.mark_progress()
                creds = self.conn.client.call("POST", "/api/v1/workers/accounts/%s/credentials" % self.a["account_id"], {})
                self.mark_progress()
                Redactor.secrets.add(creds["password"])
                broker = make_broker()
                self.state = "connecting"
                self.mark_progress()
                broker.connect(creds["login"], creds["password"], creds["server"], self.a["mode"])
                self.mark_progress()
                acct = broker.account()
                validate_account_identity(acct, creds, self.a["mode"])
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
                eng.start()
                symbol_check = broker.symbol_readiness(eng.symbol)
                self.broker_readiness["symbol"] = symbol_check
                if not symbol_check.get("ready_for_new_entries"):
                    self.broker_readiness.setdefault("blockers", []).extend(symbol_check.get("blockers", []))
                self.broker_readiness["ready_for_new_entries"] = bool(
                    self.broker_readiness.get("ready_for_new_entries") and symbol_check.get("ready_for_new_entries"))
                self.broker_readiness["status"] = ("READY" if self.broker_readiness["ready_for_new_entries"]
                                                     else "CONNECTED_NOT_TRADE_READY")
                self.engine, self.state, backoff = eng, "running", 2
                self.apply(self.a, self.conn.server_time or time.time())
                while not self.stop_evt.is_set():
                    self._drain_commands()
                    self.mark_progress()
                    eng.step()
                    self.mark_progress()
                    time.sleep(POLL_DELAY)
            except FatalMismatch as e:
                self.state = "blocked_account_mismatch"
                self.broker_readiness = {"status": "IDENTITY_MISMATCH", "ready_for_new_entries": False,
                                         "blockers": ["assigned_account_identity_not_verified"], "checked_at": time.time()}
                self.issue = {"status": "ACTIVE", "category": _diagnostic_category(e), "message": _safe_diagnostic(e), "occurred_at": time.time(), "account_id": self.a.get("account_id"), "account_login": str(self.a.get("login") or ""), "broker_server": str(self.a.get("server") or "")}
                self.mark_progress()
                log.error("%s", _safe_diagnostic(e))
                self.engine = None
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
                self.stop_evt.wait(min(60, backoff) + 0.5 * (hash(time.time()) % 3))
                backoff = min(60, backoff * 2)
            finally:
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
                    with self.pending_command_lock:
                        self.pending_command_ids.discard(str(cid))
                    continue  # Render will expire it; never execute an expired command
                if not self.engine or time.monotonic() > self.engine.lease_deadline:
                    self.cmds.put((cid, ctype, expires_at))
                    return  # do not ACK or execute a command after the lease fence
                self.conn.client.call("POST", "/api/v1/workers/commands/%s/ack" % cid, {})
                status, detail = self.engine.handle_command(ctype)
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
            with open(self.cfg_path, "r", encoding="utf-8") as f:
                self.cfg = json.load(f)
        else:
            self.cfg = {}
        self.secrets = SecretStore(os.path.join(self.dir, "secrets.bin"))
        self.store = StateStore(os.path.join(self.dir, "state.db"))
        self.client, self.runner, self.engine_cfg = None, None, None
        self.runners = {}
        self.server_time, self.missing, self.stop_evt = None, 0, threading.Event()
        self.process_started_at = time.time()
        self.handled = set(self.store.kv_get("handled_commands", []))
        self.runtime_lock = threading.RLock()
        self.runtime = {"stage": "created", "stage_detail": "Connector process created", "last_heartbeat": None,
                        "last_error": None, "last_heartbeat_latency_ms": None,
                        "mt5_terminal_count": 0, "mt5_api_ready": None,
                        "assigned_accounts": 0, "queued_accounts": None, "scheduler": None}
        self.runner_started_at = {}
        self.runner_restart_attempts = {}
        self.runner_restart_after = {}
        self._log_upload_lock = threading.Lock()
    def set_runtime(self, **values):
        with self.runtime_lock:
            self.runtime.update(values)
            self.runtime["updated_at"] = time.time()
    def runtime_snapshot(self):
        with self.runtime_lock:
            return dict(self.runtime)
    def enroll(self, url):
        """Idempotent worker enrollment; retries reuse the same installation identity/token."""
        saved = self.secrets.load() or {}
        iid = self.cfg.get("installation_id") or saved.get("installation_id") or uuid.uuid4().hex
        worker_token = saved.get("worker_token") or secrets.token_urlsafe(48)
        # Save identity and client-generated token BEFORE contacting Render. If the
        # server commits registration but the response is lost, the next attempt
        # presents the same pair and the server can return the same worker record.
        enrollment_key = str(saved.get("enrollment_key") or os.environ.get("WORKER_ENROLL_KEY", "") or os.environ.get("GS_WORKER_ENROLL_KEY", "")).strip()
        if len(enrollment_key) < 32:
            raise RuntimeError("Owner-issued worker enrollment key is missing or invalid")
        self.secrets.save({"installation_id": iid, "worker_token": worker_token,
                           "enrollment_key": enrollment_key})
        partial_cfg = dict(url=url, installation_id=iid)
        atomic_write(self.cfg_path, json.dumps(partial_cfg, separators=(",", ":")).encode())
        self.cfg = partial_cfg
        c = BackendClient(url)
        capacity = max(1, int(resource_report(self.dir, 0).get("effective_capacity", 1)))
        r = c.call("POST", "/api/v1/workers/register", dict(
            installation_id=iid, worker_token=worker_token, enrollment_key=enrollment_key,
            version=VERSION, hostname=socket.gethostname(), capacity=capacity))
        returned_token = r.get("worker_token")
        worker_id = r.get("worker_id")
        if not worker_id or not returned_token:
            raise RuntimeError("Render worker registration returned an invalid worker identity/token")
        # New BOT releases echo the client token for retry-safe idempotent enrollment.
        # Older compatible BOT releases issue their own token; accept and persist that
        # authoritative server token so first-time enrollment remains backward compatible.
        new_cfg = dict(url=url, installation_id=iid, worker_id=worker_id,
                       capacity=r.get("capacity", capacity))
        self.secrets.save({"installation_id": iid, "worker_token": str(returned_token),
                           "enrollment_key": enrollment_key})
        atomic_write(self.cfg_path, json.dumps(new_cfg, separators=(",", ":")).encode())
        self.cfg = new_cfg
        print("enrolled as worker", worker_id)
    def finish_command(self, cid, status, detail):
        # Persist first. The account worker's retry thread delivers the result so a
        # slow Render response cannot stall the MT5/entry/position-management loop.
        self.store.kv_set("command_result:" + str(cid), {"status": status, "detail": detail, "created_at": time.time()})
    def _deliver_command_result(self, cid):
        item = self.store.kv_get("command_result:" + str(cid))
        if not item:
            return False
        try:
            self.client.call("POST", "/api/v1/workers/commands/%s/result" % cid, item)
            # Persist completion before clearing the durable result. A crash between
            # these writes still leaves either a handled ID or a retryable result.
            self.handled.add(cid)
            self.store.kv_set("handled_commands", sorted(self.handled)[-2000:])
            self.store.kv_set("command_result:" + str(cid), None)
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
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", str(account_id))[:80]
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

    def _heartbeat(self, diagnostic_only=False):
        # Child account workers each run in a separate OS process because the MT5
        # package has process-global terminal state. Never renew a lease from a dead,
        # stale, or PID-mismatched status file.
        accounts, holding, events = [], [], []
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
            if _lease_hold_eligible(alive, pid_matches, not bool(st), startup_age):
                holding.append(aid)
            if fresh:
                accounts.append(st)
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
                    if selected:
                        events.extend(selected)
                        event_ids[aid] = [e["event_id"] for e in selected]
                    es.c.close()
                except Exception as e:
                    log.warning("could not collect events for account %s: %s", aid, e)

        wi = self.worker_info()
        # Log upload must never delay the account-lease heartbeat.
        self._start_log_replication()
        heartbeat_started = time.monotonic()
        r = self.client.call("POST", "/api/v1/workers/heartbeat", dict(version=VERSION, holding=holding, accounts=accounts,
                        events=events, worker_info=wi, draining=wi.get("draining", False)), timeout=30)
        heartbeat_latency_ms = round((time.monotonic() - heartbeat_started) * 1000.0, 1)
        acknowledged_server_time = validate_heartbeat_ack(r, self.cfg.get("worker_id"))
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
        # The backend accepted the heartbeat; now and only now mark those exact event IDs sent.
        for aid, ids in event_ids.items():
            db = os.path.join(self._account_dir(aid), "state.db")
            try:
                es = StateStore(db)
                es.mark_sent(ids)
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
        requested_capacity = max(1, int(resource_report(self.dir, len(self.runners)).get("effective_capacity", 1)))
        saved_secrets = self.secrets.load() or {}
        has_token = bool(saved_secrets.get("worker_token"))
        has_worker_id = bool(self.cfg.get("worker_id"))
        if self.cfg.get("url") and has_token and has_worker_id:
            # Capacity is refreshed on every heartbeat from measured resources. Do not
            # re-enroll/rotate the token just because this computer gained RAM or disk.
            if platform.system() == "Windows":
                try: startup(True)
                except Exception as exc: log.warning("could not repair Windows startup registration: %s", exc)
            return
        else:
            url = (os.environ.get("GS_BOT_URL") or BOT_URL or "https://gold-trading-bot-1-15n5.onrender.com").strip().rstrip("/")
            if not url.startswith("https://"):
                raise RuntimeError("BOT Render URL must use HTTPS")
            self.enroll(url)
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
        """Durable, idempotent log delivery. Offsets advance only after lines are in local SQLite outbox;
        outbox rows are removed only after the BOT acknowledges their stable event IDs.
        """
        candidates = []
        for base in (os.path.join(self.dir, "connector.log"),):
            candidates.extend(base + ("." + str(i) if i else "") for i in range(0, 51))
        try:
            for aid in os.listdir(self._account_dirs()):
                base = os.path.join(self._account_dir(aid), "connector.log")
                candidates.extend(base + ("." + str(i) if i else "") for i in range(0, 51))
        except Exception as exc:
            log.warning("log replication enumeration failed: %s", _safe_diagnostic(exc))
        db = self.store.c
        for path in candidates:
            try:
                if not os.path.isfile(path): continue
                st = os.stat(path); inode = str(getattr(st, "st_ino", 0) or (str(st.st_ctime_ns) if hasattr(st, "st_ctime_ns") else int(st.st_ctime)))
                with self.store.lock:
                    row = db.execute("SELECT inode,offset FROM log_offsets WHERE path=?", (path,)).fetchone()
                offset = int(row[1]) if row and row[0] == inode else 0
                if offset > st.st_size: offset = 0
                with open(path, "rb") as f:
                    f.seek(offset); consumed = 0; count = 0
                    while count < 500 and consumed < 2_000_000:
                        start = f.tell(); raw = f.readline(12001)
                        if not raw: break
                        if not raw.endswith(b"\n") and len(raw) >= 12001:
                            # Keep a long line intact over the next scan rather than splitting it.
                            f.seek(start); break
                        end = f.tell(); consumed += end-start; count += 1
                        line = _safe_diagnostic(raw.decode("utf-8", "replace").rstrip("\r\n"), limit=12000)
                        if not line: continue
                        source = "connector" if os.path.dirname(path) == self.dir else "account:" + os.path.basename(os.path.dirname(path))[:48]
                        seq = "%s:%s:%s:%s" % (source, os.path.basename(path), inode, start)
                        eid = hashlib.sha256((str(self.cfg.get("installation_id", ""))+"\0"+seq).encode()).hexdigest()
                        with self.store.lock:
                            db.execute("INSERT OR IGNORE INTO log_outbox(event_id,source,seq,content,ts,sent) VALUES(?,?,?,?,?,0)",
                                       (eid, source, seq, line, st.st_mtime))
                            db.commit()
                    new_offset = f.tell()
                with self.store.lock:
                    db.execute("INSERT OR REPLACE INTO log_offsets(path,inode,offset) VALUES(?,?,?)", (path,inode,new_offset))
                    db.commit()
            except Exception as exc:
                log.warning("log spool failed for %s: %s", os.path.basename(path), _safe_diagnostic(exc))
        try:
            with self.store.lock:
                rows = db.execute("SELECT event_id,source,seq,content,ts FROM log_outbox WHERE sent=0 ORDER BY rowid LIMIT 60").fetchall()
            if rows:
                payload = {"events": [{"event_id":r[0],"source":r[1],"seq":r[2],"content":r[3],"ts":r[4]} for r in rows]}
                saved = self.secrets.load() or {}
                client = BackendClient(self.cfg.get("url", BOT_URL), saved.get("worker_token"))
                result = client.call("POST", "/api/v1/workers/logs/batch", payload, timeout=(4, 6))
                acked = set(result.get("accepted_event_ids", []))
                if acked:
                    with self.store.lock:
                        db.executemany("DELETE FROM log_outbox WHERE event_id=?", [(x,) for x in acked]); db.commit()
        except Exception as exc:
            log.warning("connector log batch remains queued for retry: %s", _safe_diagnostic(exc))

    def _collect_connector_logs(self, max_lines=400, max_chars=90000):
        """Return a bounded redacted tail; never load an unbounded log file into RAM."""
        candidates = []
        central = os.path.join(self.dir, "connector.log")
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
                           python=sys.version.split()[0], hostname=socket.gethostname(),
                           installation_id=self.cfg.get("installation_id"), worker_id=self.cfg.get("worker_id"),
                           connector_uptime_seconds=max(0, int(time.time() - self.process_started_at)),
                           last_successful_heartbeat_at=runtime.get("last_heartbeat"),
                           last_heartbeat_latency_ms=runtime.get("last_heartbeat_latency_ms"),
                           connector_stage=runtime.get("stage", "unknown"),
                           connector_stage_detail=runtime.get("stage_detail", "No connector status detail reported"),
                           connector_last_error=runtime.get("last_error"),
                           runtime_updated_at=runtime.get("updated_at"),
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
            if other_identity == identity:
                log.error("refusing account %s: MT5 identity is already held locally by account %s", aid, other_id)
                return True
        return False

    def _spawn_account(self, assignment):
        aid = str(assignment["account_id"])
        if self._identity_owned_by_other_local_worker(aid, assignment):
            return
        existing_proc = self.runners.get(aid)
        if existing_proc is not None and existing_proc.poll() is not None:
            now_ts = time.time()
            if now_ts < float(self.runner_restart_after.get(aid, 0)):
                return
            attempts = int(self.runner_restart_attempts.get(aid, 0)) + 1
            self.runner_restart_attempts[aid] = attempts
            base_delay = min(120, 10 * (2 ** min(attempts - 1, 4)))
            delay = max(1, int(base_delay * (0.8 + secrets.randbelow(401) / 1000.0)))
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
            stalled = stalled or progress_age > float(os.environ.get("GS_WORKER_PROGRESS_TIMEOUT", "210"))
            if (fresh and not stalled) or (not st and age < WORKER_STARTUP_GRACE_SECONDS):
                self.runner_restart_attempts[aid] = 0
                self.runner_restart_after.pop(aid, None)
                self._write_assignment(aid, assignment)
                return
            now_ts = time.time()
            if now_ts < float(self.runner_restart_after.get(aid, 0)):
                return
            attempts = int(self.runner_restart_attempts.get(aid, 0)) + 1
            self.runner_restart_attempts[aid] = attempts
            base_delay = min(120, 10 * (2 ** min(attempts - 1, 4)))
            delay = max(1, int(base_delay * (0.8 + secrets.randbelow(401) / 1000.0)))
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
        path = os.path.join(self._account_dir(aid), "assignment.json")
        payload = dict(assignment, _server_time=self.server_time or time.time())
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        os.replace(tmp, path)
    def _dispatch_command(self, command):
        aid, cid = str(command.get("account_id")), str(command.get("command_id"))
        if aid not in self.runners or self.runners[aid].poll() is not None:
            log.warning("command %s has no active account worker; it will be redelivered", cid)
            return
        path = os.path.join(self._account_dir(aid), "commands.json")
        try:
            items = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else []
        except Exception:
            items = []
        if not any(x.get("command_id") == cid for x in items):
            items.append(command)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f: json.dump(items, f)
        os.replace(tmp, path)
    def command_needs_dispatch(self, command_id):
        cid = str(command_id)
        if cid in self.handled:
            return False
        # A non-null result means the command already ran and its result is waiting
        # for delivery. Never execute it a second time while that result is pending.
        return self.store.kv_get("command_result:" + cid) is None

    def _stop_account(self, aid):
        proc = self.runners.pop(aid, None)
        self.runner_started_at.pop(aid, None)
        adir = self._account_dir(aid)
        status = self._read_status(aid) or {}
        pid = status.get("worker_pid")
        try:
            with open(os.path.join(adir, "stop"), "w", encoding="utf-8") as f: f.write(str(time.time()))
        except Exception: pass
        if proc is not None:
            try: proc.wait(timeout=20)
            except Exception:
                try:
                    proc.terminate(); proc.wait(timeout=5)
                except Exception:
                    try:
                        proc.kill(); proc.wait(timeout=5)
                    except Exception:
                        log.error("account worker %s could not be reaped after forced termination", aid)
            return
        # Child may have survived a coordinator restart, so no Popen handle exists.
        deadline = time.time() + 20
        while pid and process_is_running(pid) and time.time() < deadline:
            time.sleep(0.25)
        if pid and process_is_running(pid):
            log.error("orphan account worker %s (pid=%s) did not stop; refusing to launch a duplicate", aid, pid)

    def run(self):
        setup_logging()
        self.runners = {}
        self.set_runtime(stage="checking_mt5", stage_detail="Searching for MetaTrader 5 terminal")
        found = provision_mt5()
        if found and not os.environ.get("MT5_PATH"):
            os.environ["MT5_PATH"] = found[0]
        if not os.environ.get("MT5_PATH") and find_terminals():
            os.environ["MT5_PATH"] = find_terminals()[0]
        self.set_runtime(mt5_terminal_count=len(find_terminals()), mt5_terminal_path=os.environ.get("MT5_PATH"),
                         stage_detail="Checking MetaTrader 5 Python bridge")
        try:
            ensure_package("MetaTrader5", "MetaTrader5")
            os.environ["GS_MT5_API_READY"] = "1"
            self.set_runtime(mt5_api_ready=True)
        except Exception as exc:
            os.environ["GS_MT5_API_READY"] = "0"
            self.set_runtime(mt5_api_ready=False, last_error=_safe_diagnostic(exc),
                             stage_detail="MetaTrader 5 Python package is unavailable")
            log.exception("MetaTrader 5 Python bridge preflight failed: %s", exc)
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
                self.client = BackendClient(self.cfg["url"], tok)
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
                self.stop_evt.wait(60 if e.status in (401,403) else backoff)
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
                self.stop_evt.wait(backoff)
                backoff = min(30, backoff * 2)
        if self.stop_evt.is_set():
            self.set_runtime(stage="stopped", stage_detail="Connector stopped before backend connection")
            return
        log.info("central connector %s starting; resource-managed capacity; strategy checks=%s", VERSION,
                 strategy_gaps() or "none")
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
                assigned = {str(a["account_id"]): a for a in (r.get("assignments") or [])}
                for aid, a in assigned.items():
                    before = self.runners.get(aid)
                    before_pid = before.pid if before is not None and before.poll() is None else None
                    self._spawn_account(a)
                    after = self.runners.get(aid)
                    after_pid = after.pid if after is not None and after.poll() is None else None
                    if after_pid is not None and after_pid != before_pid:
                        # Stagger terminal startup so several MT5 IPC sessions are not
                        # launched simultaneously on a memory-constrained Windows PC.
                        break
                known = set(self.runners)
                try: known.update(os.listdir(self._account_dirs()))
                except Exception: pass
                for aid in known:
                    if aid not in assigned:
                        self._stop_account(aid)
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
                delay = 60 if e.status in (401, 403) else backoff
                if e.status in (401, 403): log.error("worker credentials rejected; installation may need administrator recovery")
            except Exception as e:
                message = _safe_diagnostic("Cannot reach BOT/Render heartbeat: %s" % e)
                issue = {"status": "ACTIVE", "category": "render_connection", "message": message,
                         "occurred_at": time.time()}
                self.store.kv_set("connector_issue", issue)
                self.set_runtime(stage="reconnecting", stage_detail=message, last_error=message)
                log.warning("backend unreachable (%s); account workers continue locally under lease limits", _safe_diagnostic(e))
                backoff = min(30, backoff * 2); delay = backoff
            self.stop_evt.wait(delay)
        self.set_runtime(stage="stopping", stage_detail="Stopping account workers safely")
        for aid in list(self.runners): self._stop_account(aid)
        self.set_runtime(stage="stopped", stage_detail="Connector stopped")


def _account_worker_main_impl(account_id, root_dir, account_dir, terminal=None):
    """Isolated OS process: one customer account, one MT5 terminal, one BOT engine."""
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
    conn.client = BackendClient(root_cfg["url"], token)
    engine_config_path = os.path.join(root_dir, "engine_config.json")
    if not os.path.isfile(engine_config_path):
        raise RuntimeError("validated BOT engine_config.json is missing; coordinator must finish backend handshake before assigning workers")
    with open(engine_config_path, "r", encoding="utf-8") as engine_file:
        conn.engine_cfg = json.load(engine_file)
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
        retry_thread = threading.Thread(target=retry_results_loop, name="GS-CommandResultRetry", daemon=True)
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
                conn.server_time = latest.get("_server_time", time.time())
                runner.apply(latest, conn.server_time)
            except Exception: pass
            try:
                commands = json.load(open(command_path, encoding="utf-8")) if os.path.exists(command_path) else []
                remaining = []
                for c in commands:
                    cid = str(c.get("command_id"))
                    if not conn.command_needs_dispatch(cid):
                        continue  # already handled or a durable result is waiting for delivery
                    if float(c.get("expires_at", 0) or 0) <= float(conn.server_time or time.time()):
                        continue  # Render will expire the command; do not execute stale work
                    if runner.engine:
                        runner.queue_command(cid, c.get("type"), c.get("expires_at"))
                    else:
                        remaining.append(c)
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
                snap["connector_version"] = VERSION
                snap["connector_issue"] = runner.issue
                snap["broker_readiness"] = runner.broker_readiness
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
                runner.join(timeout=15)
        if retry_thread is not None:
            retry_thread.join(timeout=2)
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
            raise SystemExit("another connector instance is already running for this data directory")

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

def resource_report(root, active_accounts=0):
    """Estimate safe concurrent MT5 account capacity from measured local resources.

    This is a placement estimate, not a promise that any PC can run unlimited terminals.
    Operators can set GS_MAX_ACCOUNTS as an additional ceiling; its default is unlimited.
    """
    active_accounts = max(0, int(active_accounts or 0))
    system = _system_resource_metrics(root)
    free_disk = int(system.get("free_disk_bytes") or 0)
    total_disk = int(system.get("total_disk_bytes") or 0)
    avail_ram = system.get("available_ram_bytes")
    total_ram = system.get("total_ram_bytes")
    cores = int(system.get("cpu_cores") or max(1, os.cpu_count() or 1))
    # Keep a smaller but non-zero safety reserve so modest disks can still host
    # one isolated terminal. Never consume the final 512 MiB of free disk.
    reserve_disk_gb = max(0.5, float(os.environ.get("GS_DISK_RESERVE_GB", "1.0")))
    reserve_disk = int(reserve_disk_gb * (1024 ** 3))
    # Low-memory admission policy: keep at least 512 MiB free for Windows and
    # broker/runtime overhead by default. This is a reserve, not a claim that
    # an entire Windows+MT5 installation can operate in 512 MiB total RAM.
    # Operators may raise (never silently lower) this reserve via GS_RAM_RESERVE_GB.
    reserve_ram_gb = max(0.5, float(os.environ.get("GS_RAM_RESERVE_GB", "0.5")))
    reserve_ram = int(reserve_ram_gb * (1024 ** 3))
    # The initial estimate is intentionally conservative for a single isolated
    # terminal worker. Actual headroom is re-measured on every capacity report.
    ram_per_account_gb = max(0.45, float(os.environ.get("GS_RAM_PER_ACCOUNT_GB", "0.45")))
    ram_per_account = int(ram_per_account_gb * (1024 ** 3))
    terminal = (find_terminals() or [None])[0]
    terminal_bytes = _directory_size(os.path.dirname(terminal)) if terminal else 0
    # A missing/unknown terminal size uses a conservative minimum estimate.
    # Use the measured terminal footprint when available. The 256 MiB fallback
    # is only an estimate for an unmeasured installation; copytree still has to
    # succeed before an account worker is started.
    per_terminal_disk = max(terminal_bytes, int(float(os.environ.get("GS_DISK_PER_ACCOUNT_GB", "0.25")) * (1024 ** 3)))
    disk_slots = max(0, (free_disk - reserve_disk) // max(per_terminal_disk, 1)) if free_disk else 0
    ram_slots = max(0, (avail_ram - reserve_ram) // max(ram_per_account, 1)) if avail_ram is not None else 0
    # Two isolated terminal workers per logical core is a starting estimate; high CPU
    # utilization reduces new placements when psutil happens to be installed.
    cpu_slots = max(1, cores * 2)
    cpu_percent = system.get("cpu_percent")
    if avail_ram is not None and avail_ram < int(2 * (1024 ** 3)):
        # Low-RAM machines may run one isolated account at a time only.
        # Existing workers remain active; this only limits new placements.
        cpu_slots = min(cpu_slots, 1)
    if cpu_percent is not None:
        if cpu_percent >= 90: cpu_slots = 0
        elif cpu_percent >= 80: cpu_slots = max(0, cpu_slots // 2)
    resource_slots = min(int(disk_slots), int(ram_slots), int(cpu_slots))
    if platform.system() == "Windows" and (terminal is None or os.environ.get("GS_MT5_API_READY") == "0"):
        # Never accept new customer assignments without both terminal and Python bridge.
        resource_slots = 0
    ceiling = int(os.environ.get("GS_MAX_ACCOUNTS", "0") or 0)
    effective_capacity = active_accounts + resource_slots
    if ceiling > 0: effective_capacity = min(effective_capacity, ceiling)
    effective_capacity = max(active_accounts, effective_capacity)
    # Unknown memory/disk measurements are fail-closed for new account placement.
    if free_disk <= 0 or avail_ram is None:
        effective_capacity = active_accounts
    draining = effective_capacity <= active_accounts or (platform.system() == "Windows" and
                (terminal is None or os.environ.get("GS_MT5_API_READY") == "0"))
    return {"free_disk_bytes": free_disk, "total_disk_bytes": total_disk,
            "used_disk_bytes": system.get("used_disk_bytes"), "disk_free_percent": system.get("disk_free_percent"),
            "available_ram_bytes": avail_ram, "total_ram_bytes": total_ram,
            "used_ram_bytes": system.get("used_ram_bytes"), "ram_free_percent": system.get("ram_free_percent"),
            "memory_percent": system.get("memory_percent"), "system_drive": system.get("system_drive"),
            "cpu_cores": cores, "cpu_percent": cpu_percent,
            "terminal_directory_bytes": terminal_bytes, "estimated_disk_slots": int(disk_slots),
            "estimated_ram_slots": int(ram_slots), "estimated_cpu_slots": int(cpu_slots),
            "active_account_workers": active_accounts, "effective_capacity": int(effective_capacity),
            "available_account_slots": max(0, int(effective_capacity) - active_accounts),
            "draining": bool(draining), "resource_policy": "low-resource-adaptive-v3",
            "ram_reserve_bytes": reserve_ram, "ram_per_account_estimate_bytes": ram_per_account}

def resource_capacity_blocker(report):
    """Explain why no additional account can safely be placed on this PC."""
    if not isinstance(report, dict) or int(report.get("available_account_slots", 0) or 0) > 0:
        return None
    if platform.system() == "Windows" and not find_terminals():
        return "No Exness MT5 desktop terminal was found. Install the official Exness MT5 terminal; you do not need to log in manually."
    if platform.system() == "Windows" and os.environ.get("GS_MT5_API_READY") == "0":
        return "The MetaTrader5 Python API is not ready. Repair the connector installation before assigning accounts."
    ram = report.get("available_ram_bytes")
    required_ram = int(report.get("ram_reserve_bytes") or 0) + int(report.get("ram_per_account_estimate_bytes") or 0)
    if ram is not None and int(ram) < required_ram:
        return ("Insufficient free RAM for another isolated MT5 account worker: %.2f GiB available; "
                "approximately %.2f GiB is required including the Windows safety reserve. "
                "Close other applications or use a PC with more free memory."
                % (int(ram) / (1024 ** 3), required_ram / (1024 ** 3)))
    free_disk = int(report.get("free_disk_bytes") or 0)
    if free_disk and report.get("estimated_disk_slots", 0) == 0:
        return "Insufficient free disk space for another isolated MT5 terminal copy; free disk space before assigning another account."
    cpu = report.get("cpu_percent")
    if cpu is not None and float(cpu) >= 90:
        return "CPU usage is too high for a new MT5 account worker. Wait for system load to fall."
    if report.get("draining"):
        return "This computer is at its safe account capacity. Existing workers remain protected; no new account will be assigned."
    return "No safe MT5 account slot is currently available on this computer."


def find_terminals():
    """Find MT5 in common broker, MetaQuotes, Program Files and explicit locations."""
    import glob
    candidates = []
    explicit = os.environ.get("MT5_PATH")
    if explicit:
        candidates.append(explicit)
    roots = []
    for env in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA", "APPDATA"):
        value = os.environ.get(env)
        if value and os.path.isdir(value): roots.append(value)
    patterns = []
    for base in roots:
        patterns.extend([
            os.path.join(base, "*", "terminal64.exe"),
            os.path.join(base, "*", "*", "terminal64.exe"),
            os.path.join(base, "MetaQuotes", "Terminal", "*", "terminal64.exe"),
            os.path.join(base, "MetaQuotes", "Terminal", "terminal64.exe"),
        ])
    for pattern in patterns:
        try: candidates.extend(glob.glob(pattern))
        except Exception: pass
    out, seen = [], set()
    for path in candidates:
        path = os.path.abspath(os.path.expandvars(path))
        if os.path.isfile(path) and os.path.basename(path).lower() in ("terminal64.exe", "terminal.exe") and path.lower() not in seen:
            seen.add(path.lower()); out.append(path)
    return out

def provision_mt5():
    """Find MetaTrader 5, or download the official installer, verify its publisher signature, run it silently."""
    found = find_terminals()
    if found or platform.system() != "Windows" or not AUTO_INSTALL_MT5:
        return found
    try:
        import urllib.request
        dest = os.path.join(data_dir(), "mt5setup.exe")
        part = dest + ".download"
        log.info("MetaTrader 5 not found - downloading the official installer")
        request = urllib.request.Request(MT5_SETUP_URL, headers={"User-Agent": "GoldScalperAI-Connector/" + VERSION})
        total = 0
        with urllib.request.urlopen(request, timeout=30) as response, open(part, "wb") as out:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk: break
                total += len(chunk)
                if total > 150 * 1024 * 1024:
                    raise RuntimeError("MT5 installer download exceeded the 150 MB safety limit")
                out.write(chunk)
            out.flush(); os.fsync(out.fileno())
        if total < 1024 * 1024:
            raise RuntimeError("MT5 installer download is unexpectedly small")
        os.replace(part, dest)
        ps = "(Get-AuthenticodeSignature '%s') | ForEach-Object { $_.Status.ToString() + '|' + $_.SignerCertificate.Subject }" % dest.replace("'", "''")
        result = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60)
        sig = (result.stdout or "").strip()
        if result.returncode != 0 or not sig.startswith("Valid") or "metaquotes" not in sig.lower():
            log.error("installer signature check FAILED (%s)", sig or result.stderr)
            return []
        subprocess.Popen([dest, "/auto"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(120):                      # wait up to ~10 minutes
            time.sleep(5)
            found = find_terminals()
            if found:
                log.info("MetaTrader 5 installed: %s", found[0])
                break
    except Exception as e:
        try:
            if 'part' in locals() and os.path.exists(part): os.remove(part)
        except OSError: pass
        log.error("MT5 auto-install failed: %s", e)
    return found

def _startup_command():
    """Build the exact per-user logon command for source and frozen installs."""
    if getattr(sys, "frozen", False):
        argv = [sys.executable, "run"]
    else:
        py = sys.executable
        if py.lower().endswith("python.exe"):
            candidate = py[:-10] + "pythonw.exe"
            if os.path.isfile(candidate):
                py = candidate
        argv = [py, os.path.abspath(__file__), "run"]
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
    """Require an owner-issued key for first-time connector enrollment."""
    existing_secrets = connector.secrets.load() or {}
    if (connector.cfg.get("url") and existing_secrets.get("worker_token")
            and existing_secrets.get("enrollment_key")):
        if platform.system() == "Windows":
            try: startup(True)
            except Exception as exc: log.warning("could not repair Windows startup registration: %s", exc)
        return True
    url = (BOT_URL or os.environ.get("GS_BOT_URL") or "https://gold-trading-bot-1-15n5.onrender.com").strip().rstrip("/")
    if not url.startswith("https://"):
        log.error("BOT URL must use HTTPS")
        return False
    try:
        saved = connector.secrets.load() or {}
        if not saved.get("enrollment_key"):
            import tkinter as tk
            from tkinter import simpledialog, messagebox
            root = tk.Tk(); root.withdraw()
            key = simpledialog.askstring("Gold Scalper AI — Secure Enrollment",
                "Enter the owner-issued Windows connector enrollment key:", show="•", parent=root)
            root.destroy()
            if not key or len(key.strip()) < 32:
                raise RuntimeError("A valid owner-issued enrollment key is required")
            saved["enrollment_key"] = key.strip()
            connector.secrets.save(saved)
        connector.enroll(url)
        if platform.system() == "Windows":
            try: startup(True)
            except Exception as exc: log.error("registration succeeded but Windows startup registration failed: %s", exc)
        return True
    except Exception as exc:
        log.warning("first-run BOT registration is not available yet; connector will remain open and retry: %s", _safe_diagnostic(exc))
        # Persist the stable service URL and installation identity. enroll() saves
        # the client token before its HTTP call, making subsequent retries idempotent.
        try:
            connector.cfg = dict(connector.cfg or {}, url=url,
                                 installation_id=(connector.cfg or {}).get("installation_id") or uuid.uuid4().hex)
            atomic_write(connector.cfg_path, json.dumps(connector.cfg, separators=(",", ":")).encode())
            if platform.system() == "Windows":
                try: startup(True)
                except Exception as startup_exc: log.warning("startup registration pending: %s", _safe_diagnostic(startup_exc))
            connector.set_runtime(stage="waiting_for_internet", stage_detail="Waiting for internet; registration will retry automatically")
            return True
        except Exception as persist_exc:
            log.exception("could not persist first-run retry configuration: %s", persist_exc)
        try:
            import tkinter as tk
            from tkinter import messagebox
            root = tk.Tk(); root.withdraw()
            messagebox.showerror("Gold Scalper AI", "Could not connect to the BOT Render service. Check the BOT deployment and try again.\n\n%s" % exc)
            root.destroy()
        except Exception:
            pass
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


def desktop_app():
    """Visible Windows control panel with a tray-based Run in background mode."""
    os.environ["GS_BACKGROUND"] = "1"
    setup_logging()
    root_dir = data_dir()
    try:
        lock = SingleInstance(os.path.join(root_dir, "connector.lock"))
    except SystemExit:
        log.info("Gold Scalper AI Connector is already running")
        try:
            import tkinter as tk
            from tkinter import messagebox
            _r = tk.Tk(); _r.withdraw()
            messagebox.showinfo("Gold Scalper AI", "The connector is already running. Check the existing Gold Scalper AI window or Windows taskbar.")
            _r.destroy()
        except Exception:
            pass
        return 0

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

    # The dashboard can be hidden without stopping the bridge. The tray icon
    # remains available to reopen the dashboard or exit the connector cleanly.
    tray = {"icon": None, "thread": None, "ready": False, "error": None}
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
            tray["ready"] = True
            icon.run()
        except Exception as exc:
            tray["ready"] = False
            tray["error"] = _safe_diagnostic(exc, 180)
            log.exception("Windows notification-area icon could not start")
    tray_thread = threading.Thread(target=start_tray, name="GoldScalperAI-Tray", daemon=True)
    tray["thread"] = tray_thread
    tray_thread.start()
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
             ("ACCOUNT WORKERS", "worker"), ("PC CAPACITY", "capacity"), ("CONNECTOR VERSION", "version")]
    for idx, (label, key) in enumerate(cards):
        card = ttk.Frame(grid, style="Panel.TFrame", padding=10)
        card.grid(row=idx//3, column=idx%3, sticky="nsew", padx=4, pady=4)
        ttk.Label(card, text=label, style="Muted.TLabel").pack(anchor="w")
        ttk.Label(card, textvariable=vars_[key], style="Panel.TLabel", wraplength=260).pack(anchor="w", pady=(5, 0))
        grid.columnconfigure(idx%3, weight=1)

    ttk.Label(outer, text="ASSIGNED MT5 ACCOUNTS", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(5, 6))
    columns = ("account", "mode", "broker", "terminal", "trade", "readiness", "engine", "positions", "equity", "floating", "entry")
    tree = ttk.Treeview(outer, columns=columns, show="headings", height=7)
    headings = {"account":"Account", "mode":"Mode", "broker":"Broker server", "terminal":"MT5", "trade":"Trade permission", "readiness":"Broker readiness", "engine":"Engine", "positions":"Positions", "equity":"Equity", "floating":"Floating P/L", "entry":"Entry state"}
    widths = {"account":100,"mode":65,"broker":130,"terminal":80,"trade":105,"readiness":155,"engine":125,"positions":75,"equity":90,"floating":95,"entry":170}
    for col in columns:
        tree.heading(col, text=headings[col]); tree.column(col, width=widths[col], minwidth=55, stretch=(col in ("broker","entry")))
    tree.pack(fill="x", pady=(0, 10))

    issue_var = tk.StringVar(value="No connector issue reported.")
    issue_box = ttk.Frame(outer, style="Panel.TFrame", padding=10); issue_box.pack(fill="x", pady=(0, 10))
    ttk.Label(issue_box, text="DIAGNOSTICS", style="Status.TLabel").pack(anchor="w")
    ttk.Label(issue_box, textvariable=issue_var, style="Panel.TLabel", wraplength=970).pack(anchor="w", pady=(4, 0))

    log_frame = ttk.Frame(outer, style="Panel.TFrame", padding=10); log_frame.pack(fill="both", expand=True)
    ttk.Label(log_frame, text="RECENT CONNECTOR LOG", style="Status.TLabel").pack(anchor="w")
    log_text = tk.Text(log_frame, height=8, bg="#0d1117", fg="#cbd5e1", insertbackground=white,
                       relief="flat", wrap="word", font=("Consolas", 9), state="disabled")
    log_text.pack(fill="both", expand=True, pady=(6, 0))

    buttons = ttk.Frame(outer); buttons.pack(fill="x", pady=(12, 0))
    def open_url(url):
        try:
            import webbrowser; webbrowser.open(url)
        except Exception as exc:
            messagebox.showerror("Gold Scalper AI", str(exc), parent=root)
    def open_logs():
        path = os.path.join(c.dir, "connector.log")
        try: os.startfile(path)
        except Exception as exc: messagebox.showerror("Open logs", str(exc), parent=root)
    def open_folder():
        try: os.startfile(c.dir)
        except Exception as exc: messagebox.showerror("Open connector folder", str(exc), parent=root)
    def copy_diagnostics():
        rt = c.runtime_snapshot()
        text = ["Gold Scalper AI Connector v%s" % VERSION, "Stage: %s — %s" % (rt.get("stage"), rt.get("stage_detail")),
                "BOT URL: %s" % c.cfg.get("url", BOT_URL), "Worker ID: %s" % c.cfg.get("worker_id", "not registered"),
                "MT5 path: %s" % rt.get("mt5_terminal_path", "not found"), "Runtime: %s" % json.dumps(rt, default=str)]
        for aid in os.listdir(c._account_dirs()):
            st = c._read_status(aid)
            if st: text.append("ACCOUNT %s: %s" % (aid, json.dumps(st, default=str)))
        root.clipboard_clear(); root.clipboard_append("\n".join(text)); root.update()
        messagebox.showinfo("Diagnostics copied", "Redacted connector diagnostics copied to clipboard.", parent=root)
    def stop_app():
        if messagebox.askyesno("Stop Gold Scalper AI", "Stop the connector and its local account workers safely?", parent=root):
            c.stop_evt.set()
            status_var.set("Stopping connector…")
            detail_var.set("Waiting for account workers to shut down")
            def finish():
                if runner.is_alive(): root.after(500, finish)
                else: root.destroy()
            root.after(250, finish)
    ttk.Button(buttons, text="Open WEB dashboard", command=lambda: open_url(os.environ.get("GS_WEB_URL", "https://gold-scalper.kassimismael95.workers.dev"))).pack(side="left", padx=(0, 6))
    ttk.Button(buttons, text="Open logs", command=open_logs).pack(side="left", padx=6)
    ttk.Button(buttons, text="Open data folder", command=open_folder).pack(side="left", padx=6)
    ttk.Button(buttons, text="Copy diagnostics", command=copy_diagnostics).pack(side="left", padx=6)
    def run_in_background():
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
        vars_["bot"].set((c.cfg.get("url") or BOT_URL) + ("\nWorker: " + str(c.cfg.get("worker_id", "pending"))))
        hb = rt.get("last_heartbeat")
        if hb:
            age = max(0, int(time.time() - float(hb)))
            heartbeat_state = "FRESH — Render accepted" if age <= max(20, int(HEARTBEAT_SECONDS * 3)) else "STALE — awaiting confirmation"
            rtt = rt.get("last_heartbeat_latency_ms")
            rtt_text = ("\nAPI round trip: %s ms" % rtt) if rtt is not None else ""
            vars_["heartbeat"].set("%s\n%s\n%d sec ago%s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(hb)), heartbeat_state, age, rtt_text))
        else:
            vars_["heartbeat"].set("NOT CONFIRMED\nNo accepted heartbeat yet")
        term_count = rt.get("mt5_terminal_count", 0)
        api = rt.get("mt5_api_ready")
        mt5_path = rt.get("mt5_terminal_path") or "terminal path not detected"
        vars_["mt5"].set(("%s terminal(s) found" % term_count) + (" • Python API ready" if api is True else " • Python API missing" if api is False else " • checking") + "\n" + str(mt5_path))
        try: active = c._active_account_count()
        except Exception: active = 0
        vars_["worker"].set("%s active / %s assigned" % (active, rt.get("assigned_accounts", 0)))
        capacity_report = None
        try:
            capacity_report = resource_report(c.dir, active)
            vars_["capacity"].set("%s total slots • %s free • %s" % (capacity_report.get("effective_capacity"), capacity_report.get("available_account_slots"), "draining" if capacity_report.get("draining") else "accepting"))
        except Exception as exc: vars_["capacity"].set("Unavailable: " + _safe_diagnostic(exc, 120))
        vars_["version"].set(VERSION)
        for item in tree.get_children(): tree.delete(item)
        account_issues = []
        for aid in sorted(os.listdir(c._account_dirs())):
            st = c._read_status(aid)
            if not st: continue
            issue = st.get("connector_issue")
            if isinstance(issue, dict) and issue.get("status") == "ACTIVE":
                account_issues.append("%s: %s" % (aid, issue.get("message", issue.get("category"))))
            readiness = st.get("broker_readiness") or {}
            readiness_label = str(readiness.get("status") or "NOT_VERIFIED")
            if readiness.get("blockers"):
                readiness_label += " • " + ", ".join(str(x) for x in readiness.get("blockers", [])[:2])
            tree.insert("", "end", values=(str(st.get("login", aid)), str(st.get("mode", "—")).upper(),
                st.get("server", "—"), "CONNECTED" if st.get("mt5_connected") else "DISCONNECTED",
                "ALLOWED" if st.get("trade_allowed") else "DISABLED", readiness_label,
                st.get("engine_state", st.get("entry_block", "starting")), st.get("open_positions_count", 0),
                ("%.2f %s" % (float(st.get("equity") or 0), st.get("currency") or "")),
                ("%.2f" % float(st.get("profit") or 0)), st.get("entry_block", "—")))
        central_issue = c.store.kv_get("connector_issue")
        messages = []
        if isinstance(central_issue, dict) and central_issue.get("status") == "ACTIVE": messages.append(str(central_issue.get("message", central_issue.get("category"))))
        messages.extend(account_issues)
        if rt.get("last_error"): messages.append(str(rt["last_error"]))
        if not messages and capacity_report:
            capacity_issue = resource_capacity_blocker(capacity_report)
            if capacity_issue: messages.append(capacity_issue)
        issue_var.set("\n".join(messages) if messages else "No active connector errors reported. A successful BOT heartbeat confirms the computer is registered and communicating; each MT5 account must still show CONNECTED before it can trade.")
        try:
            with open(os.path.join(c.dir, "connector.log"), "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()[-40:]
            log_text.configure(state="normal"); log_text.delete("1.0", "end"); log_text.insert("end", "".join(lines)); log_text.see("end"); log_text.configure(state="disabled")
        except Exception:
            pass
        root.after(1500, refresh)

    def on_close():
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
        if tray.get("icon"):
            tray["icon"].stop()
    except Exception:
        pass
    if runner.is_alive():
        c.stop_evt.set(); runner.join(timeout=30)
    return 0

# =============================================================================
# SECTION 8 - self-test (simulated broker; the strategy slots are stubbed ONLY here)
# =============================================================================
def selftest():
    global _system_resource_metrics, find_terminals, ensure_package, _hide_terminal_windows_for_path
    # Deterministic test mode: production uses the asynchronous manager by default.
    _bot_engine.SUP_DEFAULTS["async_management"] = False
    global original_raw_score, original_confidence, original_dynamic_sl_tp, original_lot_for_entry, original_add_position_ok, _TIERS
    import tempfile
    os.environ["GS_ALLOW_INSECURE_STORE"] = "1"
    fails = []
    def check(name, cond):
        print(("PASS " if cond else "FAIL ") + name)
        if not cond: fails.append(name)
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
    check("startup diagnostics redact secrets and remain available before GUI startup",
          "[REDACTED]" in _safe_diagnostic("token=private-value") and callable(_startup_error_dialog))
    check("Windows logon startup launches the connector headlessly in background mode",
          _startup_command().rstrip().endswith("run"))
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
    _contract_good = {"bot_version": "5.9.1", "connector_engine_protocol": BOT_ENGINE_PROTOCOL_REQUIRED,
                      "config_schema": BACKEND_CONFIG_SCHEMA_REQUIRED,
                      "capabilities": sorted(REQUIRED_BACKEND_CAPABILITIES), "hash": "0123456789abcdef"}
    check("different BOT release accepted by protocol and capability contract",
          validate_backend_contract(_contract_good))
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
    _good_hb_ack = {"server_time": 1700000000, "worker_id": "worker-test", "lease_ttl_seconds": 90,
                    "assignments": [], "commands": []}
    check("heartbeat acknowledgement validates exact worker identity and complete payload",
          validate_heartbeat_ack(_good_hb_ack, "worker-test") == 1700000000.0)
    _bad_hb_ack_rejected = False
    try:
        validate_heartbeat_ack(dict(_good_hb_ack, worker_id="another-worker"), "worker-test")
    except RuntimeError:
        _bad_hb_ack_rejected = True
    check("heartbeat acknowledgement from another worker is rejected", _bad_hb_ack_rejected)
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
    _symbol_probe = MT5Broker.__new__(MT5Broker)
    _symbol_probe.select = lambda _symbol: True
    _symbol_probe.spec = lambda _symbol: {"trade_mode": 4, "digits": 2, "volume_min": 0.01, "volume_max": 100.0, "volume_step": 0.01}
    _symbol_ready = _symbol_probe.symbol_readiness("XAUUSD")
    _symbol_probe.spec = lambda _symbol: {"trade_mode": 3, "digits": 2, "volume_min": 0.01, "volume_max": 100.0, "volume_step": 0.01}
    _symbol_blocked = _symbol_probe.symbol_readiness("XAUUSD")
    check("gold symbol readiness accepts enabled trade modes and rejects close-only mode",
          _symbol_ready["ready_for_new_entries"] and not _symbol_blocked["ready_for_new_entries"])
    check("all original strategy calculations available", strategy_gaps() == [])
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
    _coord._dispatch_command({"account_id": "customer-A", "command_id": "cmd-A", "type": "START"})
    _qa = json.load(open(os.path.join(_coord._account_dir("customer-A"), "commands.json")))
    _qbpath = os.path.join(_coord._account_dir("customer-B"), "commands.json")
    _aa = json.load(open(os.path.join(_coord._account_dir("customer-A"), "assignment.json")))
    check("multi-account coordinator isolates assignments and command routing", len(_qa) == 1 and _qa[0]["command_id"] == "cmd-A" and not os.path.exists(_qbpath) and _aa["_server_time"] == 1234567890.0)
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
    try:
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
        check("low-RAM host with 1.2 GiB available can admit one isolated demo worker", _lowram["effective_capacity"] == 1 and _lowram["available_account_slots"] == 1 and not _lowram["draining"])
        _system_resource_metrics = lambda root: {"free_disk_bytes": int(10 * 1024**3), "total_disk_bytes": 20 * 1024**3, "available_ram_bytes": int(0.89 * 1024**3), "total_ram_bytes": 8 * 1024**3, "cpu_cores": 8, "cpu_percent": 10.0}
        _prior_pc_ram = resource_report(tempfile.mkdtemp(), 0)
        check("prior 0.89 GiB available-RAM PC is correctly denied a new MT5 worker", _prior_pc_ram["effective_capacity"] == 0 and _prior_pc_ram["available_account_slots"] == 0 and _prior_pc_ram["draining"])
        check("prior PC capacity diagnostic explains the insufficient RAM blocker", "Insufficient free RAM" in resource_capacity_blocker(_prior_pc_ram))
        _system_resource_metrics = lambda root: {"free_disk_bytes": int(1.0 * 1024**3), "total_disk_bytes": 20 * 1024**3, "available_ram_bytes": int(1.2 * 1024**3), "total_ram_bytes": 8 * 1024**3, "cpu_cores": 8, "cpu_percent": 10.0}
        _lowdisk = resource_report(tempfile.mkdtemp(), 0)
        check("low-storage host preserves a safety reserve and can admit one measured small terminal", _lowdisk["effective_capacity"] == 1 and _lowdisk["available_account_slots"] == 1)
        _system_resource_metrics = lambda root: {"free_disk_bytes": int(0.4 * 1024**3), "total_disk_bytes": 20 * 1024**3, "available_ram_bytes": int(1.2 * 1024**3), "total_ram_bytes": 8 * 1024**3, "cpu_cores": 8, "cpu_percent": 10.0}
        _disk_too_low = resource_report(tempfile.mkdtemp(), 0)
        check("disk below the 512 MiB safety reserve admits no new worker", _disk_too_low["effective_capacity"] == 0 and _disk_too_low["draining"])
        _system_resource_metrics = lambda root: {"free_disk_bytes": 10 * 1024**3, "total_disk_bytes": 20 * 1024**3, "available_ram_bytes": int(0.4 * 1024**3), "total_ram_bytes": 8 * 1024**3, "cpu_cores": 8, "cpu_percent": 10.0}
        _too_low = resource_report(tempfile.mkdtemp(), 0)
        check("host below the 512 MiB reserve admits no new worker", _too_low["effective_capacity"] == 0 and _too_low["draining"])
        _existing = resource_report(tempfile.mkdtemp(), 1)
        check("low-RAM pressure never discards existing worker capacity", _existing["effective_capacity"] == 1 and _existing["available_account_slots"] == 0)
    finally:
        _system_resource_metrics = _old_metrics_fn; find_terminals = _old_find_fn
        for _key, _value in (("GS_RAM_RESERVE_GB", _old_reserve), ("GS_RAM_PER_ACCOUNT_GB", _old_per_account), ("GS_DISK_RESERVE_GB", _old_disk_reserve), ("GS_DISK_PER_ACCOUNT_GB", _old_disk_per), ("GS_MT5_API_READY", _old_ready)):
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
        from cryptography.fernet import Fernet as _Fernet
        os.environ["WEB_SHARED_SECRET"] = "test-secret-for-scheduler-1234567890"
        os.environ["CREDENTIAL_KEY"] = _Fernet.generate_key().decode()
        os.environ["MAX_ACCOUNTS_PER_WORKER"] = "0"
        os.environ["WORKER_ENROLL_KEY"] = "connector-selftest-enrollment-key-0123456789"
        _cfg = _bot_engine.Config(); _db = _bot_engine.DB("sqlite:///:memory:"); _bot = _bot_engine.Bot(_cfg, _db)
        _ts = _bot_engine.now()
        with _db.tx() as _tx:
            for _wid in ("worker-a", "worker-b"):
                _tx.exec("INSERT INTO workers(id,installation_id,token_hash,version,hostname,capacity,revoked,info,last_seen,created_at) VALUES(?,?,?,?,?,?,0,?,?,?)",
                         (_wid, _wid, "hash", VERSION, _wid, 2, json.dumps({"effective_capacity": 2, "draining": False, "mt5_ready": True, "free_disk_bytes": 100000000000, "available_ram_bytes": 8000000000, "cpu_percent": 5.0}), _ts, _ts))
            _tx.exec("INSERT INTO users(id,is_active,created_at,updated_at) VALUES('scheduler-user',1,?,?)", (_ts, _ts))
            for _i in (1, 2):
                _tx.exec("INSERT INTO accounts(id,user_id,server,login,enc_password,mode,desired_state,mode_mismatch,is_active,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                         ("scheduler-account-%s" % _i, "scheduler-user", "DemoServer", str(7000 + _i), "encrypted", "demo", "RUNNING", 0, 1, _ts + _i))
            _tx.exec("INSERT INTO accounts(id,user_id,server,login,enc_password,mode,desired_state,mode_mismatch,is_active,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                     ("scheduler-account-stopped", "scheduler-user", "DemoServer", "7999", "encrypted", "demo", "STOPPED", 0, 1, _ts + 3))
            class _Req: pass
            _ra = _Req(); _ra.worker = _tx.one("SELECT * FROM workers WHERE id='worker-a'")
            _ra.json = {"version": VERSION, "worker_info": {"effective_capacity": 2, "draining": False, "mt5_ready": True, "free_disk_bytes": 100000000000, "available_ram_bytes": 8000000000, "cpu_percent": 5.0}, "holding": [], "accounts": [], "events": []}
            _placed_a = _bot.heartbeat(_tx, _ra)
        with _db.tx() as _tx:
            _rb = _Req(); _rb.worker = _tx.one("SELECT * FROM workers WHERE id='worker-b'")
            _rb.json = {"version": VERSION, "worker_info": {"effective_capacity": 2, "draining": False, "mt5_ready": True, "free_disk_bytes": 100000000000, "available_ram_bytes": 8000000000, "cpu_percent": 5.0}, "holding": [], "accounts": [], "events": []}
            _placed_b = _bot.heartbeat(_tx, _rb)
        _assigned_ids = [x["account_id"] for x in (_placed_a.get("assignments") or []) + (_placed_b.get("assignments") or [])]
        check("Render resource scheduler distributes RUNNING accounts and does not dispatch saved STOPPED accounts",
              len(_assigned_ids) == 2 and len(set(_assigned_ids)) == 2 and "scheduler-account-stopped" not in _assigned_ids)
        _db.conn.close()
        for _name, _old in (("WEB_SHARED_SECRET", _old_web), ("CREDENTIAL_KEY", _old_cred), ("MAX_ACCOUNTS_PER_WORKER", _old_mw), ("WORKER_ENROLL_KEY", _old_enroll)):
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
    print("RESULT:", "ALL PASSED" if not fails else "FAILED: %s" % fails)
    return 0 if not fails else 1

# =============================================================================
# SECTION 9 - CLI
# =============================================================================
def main(argv=None):
    ap = argparse.ArgumentParser(prog="gold_scalper_connector")
    sub = ap.add_subparsers(dest="cmd")
    en = sub.add_parser("enroll"); en.add_argument("--url", default=BOT_URL)
    for n in ("run", "desktop", "status", "install-startup", "uninstall-startup", "selftest"):
        sub.add_parser(n)
    aw = sub.add_parser("account-worker")
    aw.add_argument("--account", required=True); aw.add_argument("--root", required=True); aw.add_argument("--dir", required=True); aw.add_argument("--terminal")
    a = ap.parse_args(argv)
    a.cmd = a.cmd or ("desktop" if platform.system() == "Windows" else "run")
    if a.cmd == "selftest":
        return selftest()
    if a.cmd == "desktop":
        return desktop_app()
    if a.cmd == "account-worker":
        account_worker_main(a.account, a.root, a.dir, a.terminal)
        return 0
    if a.cmd == "install-startup": return startup(True)
    if a.cmd == "uninstall-startup": return startup(False)
    setup_logging()
    c = Connector()
    if a.cmd == "enroll":
        c.enroll(a.url or BOT_URL)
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
