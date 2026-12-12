#!/usr/bin/env python3
"""
GOLD SCALPER AI - CONNECTOR (Windows, single file)

Runs next to a MetaTrader 5 terminal (MetaTrader5 Python package is Windows-only).
Talks to the BOT (Render) over outbound HTTPS and loads the BOT-owned trading engine module
from GoldScalperAI_BOT.py. Owns only MT5 adapter, local persistence/secret store, heartbeat,
lease, command transport, broker execution and broker-result verification. It contains no strategy policy.

ZERO-TOUCH USE (Windows, Python 3.9+ installed once):
  1. Run: python connector.py
  2. The connector registers directly with the configured BOT Render URL; no enrollment key is required.
  It then installs its own Python packages, finds (or installs the official) MetaTrader 5, registers with Render,
  registers its branded notification-area app to start at logon, and waits for commands from the web. The app normally runs without an open window.
Other commands: status | install-startup | uninstall-startup | selftest

One connector installation supervises isolated account workers. Render schedules accounts across all registered computers using reported RAM, disk and CPU headroom. Each account worker has its own MT5 terminal copy, engine instance and SQLite state database.

"""
import argparse, base64, collections, ctypes, datetime, hashlib, json, logging, math, os, platform, queue
import re, socket, sqlite3, subprocess, sys, threading, time, uuid, shutil, secrets

VERSION = "5.9.0"

BOT_URL = os.environ.get("GS_BOT_URL", "https://gold-trading-bot-1-15n5.onrender.com").strip().rstrip("/")  # Gold Scalper AI BOT on Render
AUTO_INSTALL_MT5 = True
MT5_SETUP_URL = "https://download.mql5.com/cdn/web/metaquotes.software.corp/mt5/mt5setup.exe"

# =============================================================================
# SECTION 2 - utilities, logging with redaction, DPAPI secret store, state store
# =============================================================================
def data_dir():
    base = os.environ.get("GS_DATA_DIR") or os.path.join(os.environ.get("PROGRAMDATA", os.path.expanduser("~")), "GoldScalperAI")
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

class DurableLogHandler(logging.Handler):
    """Persist every connector log record locally until the BOT acknowledges it."""
    def __init__(self, path):
        super().__init__()
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with sqlite3.connect(self.path, timeout=30) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS pending_logs(log_id TEXT PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL, line TEXT NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS ix_pending_logs_ts ON pending_logs(ts)")

    def emit(self, record):
        try:
            raw_line = self.format(record).encode("utf-8")[:12000]
            line = raw_line.decode("utf-8", "replace")
            source = (str(record.name or "connector") + ":" + str(record.processName or "process") + ":" + str(record.process))[:80]
            with sqlite3.connect(self.path, timeout=10) as db:
                db.execute("INSERT INTO pending_logs(log_id,ts,source,line) VALUES(?,?,?,?)",
                           (uuid.uuid4().hex, float(record.created), source, line))
        except Exception:
            # Logging must never crash or block trading/connector supervision.
            self.handleError(record)

    def pending(self, limit=150):
        with sqlite3.connect(self.path, timeout=10) as db:
            db.row_factory = sqlite3.Row
            return [dict(r) for r in db.execute(
                "SELECT log_id,ts,source,line FROM pending_logs ORDER BY ts,log_id LIMIT ?", (int(limit),))]

    def acknowledge(self, ids):
        if not ids:
            return
        with sqlite3.connect(self.path, timeout=10) as db:
            db.executemany("DELETE FROM pending_logs WHERE log_id=?", [(str(x),) for x in ids])


def setup_logging():
    log = logging.getLogger("gs")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    from logging.handlers import RotatingFileHandler
    root_log_dir = os.environ.get("GS_ROOT_DATA_DIR") or data_dir()
    handlers = [RotatingFileHandler(os.path.join(data_dir(), "connector.log"), maxBytes=5_000_000, backupCount=5),
                DurableLogHandler(os.path.join(root_log_dir, "connector_log_queue.db"))]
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
        # Each account worker receives its own copied terminal directory and starts it
        # in portable mode. This prevents one customer's login/session from replacing another's.
        if self.path and os.environ.get("GS_MT5_PORTABLE") == "1":
            try:
                flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if platform.system() == "Windows" else 0
                self.terminal_process = subprocess.Popen(
                    [self.path, "/portable"], stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, creationflags=flags,
                )
                time.sleep(float(os.environ.get("GS_MT5_START_DELAY", "4")))
            except Exception as e:
                log.warning("could not prelaunch isolated MT5 terminal: %s", e)
        kw = dict(login=int(login), password=password, server=server, timeout=60000)
        if self.path:
            kw["path"] = self.path
        if not self.mt5.initialize(**kw):
            raise ConnectionError("mt5.initialize failed: %s" % (self.mt5.last_error(),))
        self.assert_assigned_identity()
    def assert_assigned_identity(self):
        if not self.expected_credentials or self.expected_mode not in ("demo", "live"):
            raise FatalMismatch("MT5 account identity has not been bound to an assignment")
        validate_account_identity(self.account(), self.expected_credentials, self.expected_mode)
        return True
    def shutdown(self):
        try: self.mt5.shutdown()
        finally:
            if self.terminal_process and self.terminal_process.poll() is None:
                try:
                    self.terminal_process.terminate()
                    self.terminal_process.wait(timeout=5)
                except Exception:
                    try:
                        self.terminal_process.kill()
                        self.terminal_process.wait(timeout=5)
                    except Exception:
                        log.error("isolated MT5 terminal process did not exit cleanly")
    def account(self):
        a, ti = self.mt5.account_info(), self.mt5.terminal_info()
        if a is None or ti is None:
            raise ConnectionError("no account info")
        mode = {0: "demo", 1: "contest", 2: "live"}.get(a.trade_mode, "unknown")
        return dict(login=str(a.login), server=a.server, mode=mode, balance=a.balance, equity=a.equity,
                    margin_free=a.margin_free, margin_level=a.margin_level, profit=a.profit, currency=a.currency,
                    trade_allowed=bool(a.trade_allowed and ti.trade_allowed), connected=bool(ti.connected))
    def symbols(self):
        return [s.name for s in (self.mt5.symbols_get() or [])]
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
        out = []
        for p in (self.mt5.positions_get(symbol=symbol) or []):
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

# Accept both project naming conventions. The BOT source remains the sole owner
# of strategy and position-management policy; this file only loads that engine.
_engine_override = os.environ.get("GS_BOT_ENGINE_PATH", "").strip()
_engine_candidates = ([os.path.abspath(os.path.expandvars(os.path.expanduser(_engine_override)))]
                      if _engine_override else [])
_engine_candidates += [
    os.path.join(_BUNDLE_ROOT, "GoldScalperAI_BOT.py"),
    os.path.join(_BUNDLE_ROOT, "bot.py"),
]
_BOT_ENGINE_PATH = next((p for p in _engine_candidates if p and os.path.isfile(p)), None)
if not _BOT_ENGINE_PATH:
    raise RuntimeError(
        "BOT engine not found. Place GoldScalperAI_BOT.py or bot.py beside connector.py, "
        "or set GS_BOT_ENGINE_PATH to the full engine-file path. Checked: %s" % _engine_candidates
    )
_spec = _importlib_util.spec_from_file_location("gold_scalper_bot_engine", _BOT_ENGINE_PATH)
if _spec is None or _spec.loader is None:
    raise RuntimeError("BOT engine file cannot be loaded: %s" % _BOT_ENGINE_PATH)
_bot_engine = _importlib_util.module_from_spec(_spec)
sys.modules[_spec.name] = _bot_engine
try:
    _spec.loader.exec_module(_bot_engine)
except Exception:
    sys.modules.pop(_spec.name, None)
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
        if not self._live_supervisor_validated(self.e):
            return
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
    def call(self, method, path, body=None, timeout=15):
        h = {"Content-Type": "application/json", "User-Agent": "GoldScalperConnector/" + VERSION}
        if self.token:
            h["Authorization"] = "Bearer " + self.token
        raw = None if body is None else json.dumps(body, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        r = self.s.request(method, self.url + path, data=raw, headers=h, timeout=timeout)
        try:
            data = r.json()
        except ValueError:
            data = {"raw": r.text[:200]}
        if r.status_code >= 400:
            raise ApiError(r.status_code, data)
        return data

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
    trading_ok = bool(account.get("trade_allowed"))
    if not login_ok or not server_ok or not mode_ok or not connected_ok or not trading_ok:
        raise FatalMismatch("MT5 account identity/permissions do not match the assigned account (login/server/mode/connection/trading permission)")
    return True

def _safe_diagnostic(value, limit=700):
    """Return a bounded diagnostic with credentials and tokens redacted."""
    msg = str(value or "Unknown error")
    msg = re.sub(r"(?i)(password|token|secret)(\s*[:=]\s*)[^\s,;]+", r"\1\2[REDACTED]", msg)
    for secret in list(Redactor.secrets):
        if secret and len(secret) >= 4:
            msg = msg.replace(secret, "[REDACTED]")
    return msg[:limit]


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
        self.cmds = queue.Queue()
        self.pending_command_ids = set()
        self.pending_command_lock = threading.Lock()
        self.server_time_offset = None
        self.issue = None
        self.last_successful_connection_at = None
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
            try:
                creds = self.conn.client.call("POST", "/api/v1/workers/accounts/%s/credentials" % self.a["account_id"], {})
                Redactor.secrets.add(creds["password"])
                broker = make_broker()
                self.state = "connecting"
                broker.connect(creds["login"], creds["password"], creds["server"], self.a["mode"])
                acct = broker.account()
                validate_account_identity(acct, creds, self.a["mode"])
                if isinstance(self.issue, dict) and self.issue.get("status") == "ACTIVE":
                    self.issue.update(status="RESOLVED", resolved_at=time.time())
                self.last_successful_connection_at = time.time()
                cfg = (self.conn.engine_cfg or {}).get("supervisor")
                eng = AccountEngine(broker, self.conn.store, self.a["account_id"], self.a["mode"], self.a.get("licence_key"), cfg, self.a.get("symbol_hint"))
                eng.start()
                self.engine, self.state, backoff = eng, "running", 2
                self.apply(self.a, self.conn.server_time or time.time())
                while not self.stop_evt.is_set():
                    self._drain_commands()
                    eng.step()
                    time.sleep(POLL_DELAY)
            except FatalMismatch as e:
                self.state = "blocked_account_mismatch"
                self.issue = {"status": "ACTIVE", "category": _diagnostic_category(e), "message": _safe_diagnostic(e), "occurred_at": time.time(), "account_id": self.a.get("account_id"), "account_login": str(self.a.get("login") or ""), "broker_server": str(self.a.get("server") or "")}
                log.error("%s", _safe_diagnostic(e))
                self.engine = None
                self.stop_evt.wait(30)
            except Exception as e:
                self.state = "reconnecting"
                self.issue = {"status": "ACTIVE", "category": _diagnostic_category(e), "message": _safe_diagnostic(e), "occurred_at": time.time(), "account_id": self.a.get("account_id"), "account_login": str(self.a.get("login") or ""), "broker_server": str(self.a.get("server") or "")}
                log.warning("runner error: %s", _safe_diagnostic(e))
                if self.engine:
                    self.engine.acct = dict(self.engine.acct or {}, connected=False)
                self.stop_evt.wait(min(60, backoff) + 0.5 * (hash(time.time()) % 3))
                backoff = min(60, backoff * 2)
            finally:
                if broker:
                    try:
                        broker.shutdown()
                    except Exception:
                        pass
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
        self.log_queue = next((h for h in logging.getLogger("gs").handlers if isinstance(h, DurableLogHandler)), None)
        if self.log_queue is None:
            root_log_dir = os.environ.get("GS_ROOT_DATA_DIR") or self.dir
            self.log_queue = DurableLogHandler(os.path.join(root_log_dir, "connector_log_queue.db"))
            self.log_queue.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            self.log_queue.addFilter(Redactor())
            logging.getLogger("gs").addHandler(self.log_queue)
        self.client, self.runner, self.engine_cfg = None, None, None
        self.runners = {}
        self.server_time, self.missing, self.stop_evt = None, 0, threading.Event()
        self.handled = set(self.store.kv_get("handled_commands", []))
    def enroll(self, url):
        """Idempotent worker enrollment; retries reuse the same installation identity/token."""
        saved = self.secrets.load() or {}
        iid = self.cfg.get("installation_id") or saved.get("installation_id") or uuid.uuid4().hex
        worker_token = saved.get("worker_token") or secrets.token_urlsafe(48)
        # Save identity and client-generated token BEFORE contacting Render. If the
        # server commits registration but the response is lost, the next attempt
        # presents the same pair and the server can return the same worker record.
        self.secrets.save({"installation_id": iid, "worker_token": worker_token})
        partial_cfg = dict(url=url, installation_id=iid)
        atomic_write(self.cfg_path, json.dumps(partial_cfg, separators=(",", ":")).encode())
        self.cfg = partial_cfg
        c = BackendClient(url)
        capacity = max(1, int(resource_report(self.dir, 0).get("effective_capacity", 1)))
        r = c.call("POST", "/api/v1/workers/register", dict(
            installation_id=iid, worker_token=worker_token, version=VERSION,
            hostname=socket.gethostname(), capacity=capacity))
        returned_token = r.get("worker_token")
        worker_id = r.get("worker_id")
        if not worker_id or not returned_token:
            raise RuntimeError("Render worker registration returned an invalid worker identity/token")
        # New BOT releases echo the client token for retry-safe idempotent enrollment.
        # Older compatible BOT releases issue their own token; accept and persist that
        # authoritative server token so first-time enrollment remains backward compatible.
        new_cfg = dict(url=url, installation_id=iid, worker_id=worker_id,
                       capacity=r.get("capacity", capacity))
        self.secrets.save({"installation_id": iid, "worker_token": str(returned_token)})
        atomic_write(self.cfg_path, json.dumps(new_cfg, separators=(",", ":")).encode())
        self.cfg = new_cfg
        print("enrolled as worker", worker_id)
    def finish_command(self, cid, status, detail):
        # Persist result before attempting network delivery; retry until the server acknowledges it.
        self.store.kv_set("command_result:" + str(cid), {"status": status, "detail": detail, "created_at": time.time()})
        self._deliver_command_result(cid)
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
        if os.path.isfile(target):
            return target
        os.makedirs(slot, exist_ok=True)
        srcdir = os.path.dirname(base)
        try:
            def ignore(directory, names):
                skip = {"logs", "bases", "tester", "profiles", "cache"}
                return [n for n in names if n.lower() in {x.lower() for x in skip}]
            shutil.copytree(srcdir, slot, dirs_exist_ok=True, ignore=ignore)
            if not os.path.isfile(target):
                raise FileNotFoundError(target)
            log.info("isolated MT5 terminal prepared for account %s", account_id)
            return target
        except Exception as e:
            log.error("cannot create isolated MT5 terminal for %s: %s", account_id, e)
            raise RuntimeError("account-isolated MT5 terminal could not be prepared; refusing shared-terminal login")
    def _ship_connector_logs(self, batch_size=50):
        """At-least-once delivery with idempotent server IDs and durable local ack."""
        if not self.log_queue or not self.client:
            return 0
        sent = 0
        while sent < 600:
            batch = self.log_queue.pending(min(batch_size, 600 - sent))
            if not batch:
                break
            response = self.client.call("POST", "/api/v1/workers/logs", {"logs": batch}, timeout=30)
            acknowledged = response.get("acknowledged_ids", []) if isinstance(response, dict) else []
            allowed = {row["log_id"] for row in batch}
            acknowledged = [str(x) for x in acknowledged if str(x) in allowed]
            if not acknowledged:
                break
            self.log_queue.acknowledge(acknowledged)
            sent += len(acknowledged)
            if len(acknowledged) < len(batch):
                break
        return sent

    def _heartbeat(self):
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
            if alive and st:
                try:
                    status_ts = float(st.get("connector_status_ts", 0))
                    status_pid = int(st.get("worker_pid", 0))
                    fresh = (status_pid == int(proc.pid) and 0 <= now_local - status_ts <= 15 and status_ts <= now_local + 5)
                except (TypeError, ValueError):
                    fresh = False
            if fresh:
                holding.append(aid)
                accounts.append(st)
            elif alive:
                log.warning("account worker %s is alive but its status heartbeat is stale; lease will not be renewed", aid)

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
        r = self.client.call("POST", "/api/v1/workers/heartbeat", dict(version=VERSION, holding=holding, accounts=accounts,
                        events=events, worker_info=wi, draining=wi.get("draining", False)), timeout=30)
        if not isinstance(r, dict) or "server_time" not in r:
            raise RuntimeError("Render heartbeat returned an invalid response")
        self.server_time = r["server_time"]
        try:
            self._ship_connector_logs()
        except Exception as exc:
            log.warning("connector log upload deferred; local durable queue retained: %s", _safe_diagnostic(exc))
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
        if self.engine_cfg is None or r.get("config_hash") != (self.engine_cfg or {}).get("hash"):
            self.engine_cfg = self.client.call("GET", "/api/v1/engine/config")
        return r
    def auto_enroll(self):
        requested_capacity = max(1, int(resource_report(self.dir, len(self.runners)).get("effective_capacity", 1)))
        saved_secrets = self.secrets.load() or {}
        has_token = bool(saved_secrets.get("worker_token"))
        has_worker_id = bool(self.cfg.get("worker_id"))
        if self.cfg.get("url") and has_token and has_worker_id:
            # Capacity is refreshed on every heartbeat from measured resources. Do not
            # re-enroll/rotate the token just because this computer gained RAM or disk.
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
        active_ids = set(aid for aid, proc in self.runners.items() if proc.poll() is None)
        for name in os.listdir(self._account_dirs()):
            status = self._read_status(name)
            if not status: continue
            try:
                fresh = time.time() - float(status.get("connector_status_ts", 0)) <= 15
                alive = process_is_running(status.get("worker_pid"))
                if fresh and alive: active_ids.add(name)
            except Exception: pass
        return len(active_ids)

    def _collect_connector_logs(self, max_lines=160, max_chars=24000):
        """Collect a bounded, redacted tail of coordinator and account-worker logs.

        The BOT stores this inside workers.info on the next successful heartbeat.
        It is intentionally a tail, not an unrestricted remote file browser.
        """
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
            log.warning("could not enumerate account log files: %s", _safe_diagnostic(exc))
        # Newest files first; include the central connector log and recent account logs.
        candidates.sort(key=lambda item: item[0], reverse=True)
        entries, used = [], 0
        for _mtime, source, path in candidates[:8]:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as stream:
                    tail = stream.readlines()[-max_lines:]
                for raw in tail:
                    line = _safe_diagnostic(raw.rstrip("\r\n"), limit=1000)
                    if not line:
                        continue
                    rendered = "[%s] %s" % (source, line)
                    cost = len(rendered)
                    if used + cost > max_chars:
                        continue
                    entries.append(rendered)
                    used += cost
            except Exception as exc:
                entries.append("[%s] log read failed: %s" % (source, _safe_diagnostic(exc, limit=300)))
        # Preserve chronological order for easier diagnosis.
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
        report = resource_report(self.dir, active)
        report.update(dict(os=platform.platform(), python=sys.version.split()[0], hostname=socket.gethostname(),
                           mt5_terminals=find_terminals(), mt5_ready=bool(find_terminals()),
                           active_account_workers=active, strategy_gaps=strategy_gaps(), connector_version=VERSION,
                           account_issues=account_issues, connector_issue=self.store.kv_get("connector_issue"),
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
        if aid in self.runners and self.runners[aid].poll() is None:
            self._write_assignment(aid, assignment)
            return
        adir = self._account_dir(aid)
        # If the coordinator restarted and an account child survived, stop it cleanly
        # before starting a replacement. Never create two MT5 sessions for one account.
        status = self._read_status(aid)
        if status and process_is_running(status.get("worker_pid")):
            self._stop_account(aid)
            status = self._read_status(aid)
            if status and process_is_running(status.get("worker_pid")):
                log.error("account %s old worker did not stop; refusing duplicate worker", aid)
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
        if terminal:
            env["MT5_PATH"] = terminal
            env["GS_MT5_PORTABLE"] = "1"
        env["GS_ROOT_DATA_DIR"] = self.dir
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if platform.system() == "Windows" else 0
        proc = subprocess.Popen(cmd, env=env, creationflags=flags, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.runners[aid] = proc
        self._write_assignment(aid, assignment)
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
        found = provision_mt5()
        try:
            ensure_package("psutil", "psutil")
        except Exception as e:
            log.warning("CPU load monitor unavailable; using conservative core-based estimate: %s", e)
        self.auto_enroll()
        if found and not os.environ.get("MT5_PATH"):
            os.environ["MT5_PATH"] = found[0]
        if not os.environ.get("MT5_PATH") and find_terminals():
            os.environ["MT5_PATH"] = find_terminals()[0]
        tok = self.secrets.load().get("worker_token")
        Redactor.secrets.add(tok)
        self.client = BackendClient(self.cfg["url"], tok)
        log.info("central connector %s starting; resource-managed capacity; strategy checks=%s", VERSION,
                 strategy_gaps() or "none")
        backoff = 5
        while not self.stop_evt.is_set():
            delay = HEARTBEAT_SECONDS
            try:
                self.retry_command_results()
                r = self._heartbeat()
                saved_issue = self.store.kv_get("connector_issue")
                if isinstance(saved_issue, dict) and saved_issue.get("status") == "ACTIVE":
                    saved_issue.update(status="RESOLVED", resolved_at=time.time())
                    self.store.kv_set("connector_issue", saved_issue)
                backoff = 5
                assigned = {str(a["account_id"]): a for a in (r.get("assignments") or [])}
                for aid, a in assigned.items():
                    self._spawn_account(a)
                known = set(self.runners)
                try: known.update(os.listdir(self._account_dirs()))
                except Exception: pass
                for aid in known:
                    if aid not in assigned:
                        self._stop_account(aid)
                for c in r.get("commands", []):
                    self._dispatch_command(c)
                self.store.prune()
            except ApiError as e:
                category = "backend_authentication" if e.status in (401, 403) else "backend_api"
                self.store.kv_set("connector_issue", {"status": "ACTIVE", "category": category,
                    "message": _safe_diagnostic("BOT API returned HTTP %s: %s" % (e.status, e)),
                    "occurred_at": time.time()})
                log.warning("backend rejected request: %s", _safe_diagnostic(e))
                delay = 60 if e.status in (401, 403) else backoff
                if e.status in (401, 403): log.error("worker credentials rejected; installation may need administrator recovery")
            except Exception as e:
                self.store.kv_set("connector_issue", {"status": "ACTIVE", "category": "render_connection",
                    "message": _safe_diagnostic("Cannot reach BOT/Render heartbeat: %s" % e),
                    "occurred_at": time.time()})
                log.warning("backend unreachable (%s); account workers continue locally under lease limits", _safe_diagnostic(e))
                backoff = min(60, backoff * 2); delay = backoff
            self.stop_evt.wait(delay)
        for aid in list(self.runners): self._stop_account(aid)


def account_worker_main(account_id, root_dir, account_dir, terminal=None):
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
    conn.engine_cfg = conn.client.call("GET", "/api/v1/engine/config")
    conn.server_time = time.time()
    conn.store = StateStore(os.path.join(account_dir, "state.db"))
    conn.handled = set(conn.store.kv_get("handled_commands", []))
    assignment_path = os.path.join(account_dir, "assignment.json")
    command_path = os.path.join(account_dir, "commands.json")
    status_path = os.path.join(account_dir, "status.json")
    stop_path = os.path.join(account_dir, "stop")
    try:
        assignment = json.load(open(assignment_path, encoding="utf-8"))
        runner = AccountRunner(conn, assignment)
        runner.apply(assignment, assignment.get("_server_time", time.time()))
        runner.start()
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
                snap = runner.engine.snapshot() if runner.engine else {"account_id": account_id, "mt5_connected": False,
                        "entry_block": runner.state, "connector_version": VERSION}
                snap["account_id"] = account_id
                snap["connector_issue"] = runner.issue
                snap["connector_status_ts"] = time.time()
                snap["worker_pid"] = os.getpid()
                tmp = status_path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f: json.dump(snap, f, default=str)
                os.replace(tmp, status_path)
                conn.retry_command_results()
            except Exception as e:
                log.warning("account %s status update failed: %s", account_id, e)
            time.sleep(1)
        runner.stop(); runner.join(timeout=15)
    finally:
        try: conn.store.c.close()
        except Exception: pass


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

def resource_report(root, active_accounts=0):
    """Estimate safe concurrent MT5 account capacity from measured local resources.

    This is a placement estimate, not a promise that any PC can run unlimited terminals.
    Operators can set GS_MAX_ACCOUNTS as an additional ceiling; its default is unlimited.
    """
    active_accounts = max(0, int(active_accounts or 0))
    try:
        du = shutil.disk_usage(root); free_disk = int(du.free); total_disk = int(du.total)
    except Exception:
        free_disk = total_disk = 0
    avail_ram, total_ram = _available_memory_bytes()
    cores = max(1, os.cpu_count() or 1)
    reserve_disk = int(float(os.environ.get("GS_DISK_RESERVE_GB", "3")) * (1024 ** 3))
    reserve_ram = int(float(os.environ.get("GS_RAM_RESERVE_GB", "2")) * (1024 ** 3))
    ram_per_account = int(float(os.environ.get("GS_RAM_PER_ACCOUNT_GB", "0.45")) * (1024 ** 3))
    terminal = (find_terminals() or [None])[0]
    terminal_bytes = _directory_size(os.path.dirname(terminal)) if terminal else 0
    # A missing/unknown terminal size uses a conservative minimum estimate.
    per_terminal_disk = max(terminal_bytes, int(float(os.environ.get("GS_DISK_PER_ACCOUNT_GB", "0.75")) * (1024 ** 3)))
    disk_slots = max(0, (free_disk - reserve_disk) // max(per_terminal_disk, 1)) if free_disk else 0
    ram_slots = max(0, (avail_ram - reserve_ram) // max(ram_per_account, 1)) if avail_ram is not None else 0
    # Two isolated terminal workers per logical core is a starting estimate; high CPU
    # utilization reduces new placements when psutil happens to be installed.
    cpu_slots = max(1, cores * 2)
    cpu_percent = None
    try:
        import psutil
        cpu_percent = float(psutil.cpu_percent(interval=0.05))
        if cpu_percent >= 90: cpu_slots = 0
        elif cpu_percent >= 80: cpu_slots = max(0, cpu_slots // 2)
    except Exception: pass
    resource_slots = min(int(disk_slots), int(ram_slots), int(cpu_slots))
    if platform.system() == "Windows" and terminal is None:
        # Never accept new customer assignments on a Windows host without MT5.
        resource_slots = 0
    ceiling = int(os.environ.get("GS_MAX_ACCOUNTS", "0") or 0)
    effective_capacity = active_accounts + resource_slots
    if ceiling > 0: effective_capacity = min(effective_capacity, ceiling)
    effective_capacity = max(active_accounts, effective_capacity)
    # Unknown memory/disk measurements are fail-closed for new account placement.
    if free_disk <= 0 or avail_ram is None:
        effective_capacity = active_accounts
    draining = effective_capacity <= active_accounts or (platform.system() == "Windows" and terminal is None)
    return {"free_disk_bytes": free_disk, "total_disk_bytes": total_disk,
            "available_ram_bytes": avail_ram, "total_ram_bytes": total_ram,
            "cpu_cores": cores, "cpu_percent": cpu_percent,
            "terminal_directory_bytes": terminal_bytes, "estimated_disk_slots": int(disk_slots),
            "estimated_ram_slots": int(ram_slots), "estimated_cpu_slots": int(cpu_slots),
            "active_account_workers": active_accounts, "effective_capacity": int(effective_capacity),
            "available_account_slots": max(0, int(effective_capacity) - active_accounts),
            "draining": bool(draining), "resource_policy": "measured-headroom-v1"}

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

def startup(install):
    if platform.system() != "Windows":
        raise RuntimeError("Windows scheduled startup is available only on Windows")
    py = sys.executable
    if py.lower().endswith("python.exe") and os.path.exists(py[:-10] + "pythonw.exe"):
        py = py[:-10] + "pythonw.exe"                  # no console window at logon
    if getattr(sys, "frozen", False):
        exe = '"%s" desktop' % py
    else:
        exe = '"%s" "%s" desktop' % (py, os.path.abspath(__file__))
    cmd = ["schtasks", "/Create", "/SC", "ONLOGON", "/TN", "GoldScalperAI", "/TR", exe, "/RL", "LIMITED", "/F"] if install else \
          ["schtasks", "/Delete", "/TN", "GoldScalperAI", "/F"]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    result = subprocess.run(cmd, capture_output=True, text=True, creationflags=flags)
    output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
    if result.returncode != 0:
        if not install and any(x in output.lower() for x in ("cannot find", "does not exist", "no tasks")):
            return True
        raise RuntimeError("Windows startup task %s failed: %s" % ("registration" if install else "removal", output or result.returncode))
    log.info("Windows startup task %s", "registered" if install else "removed")
    return True


# =============================================================================
# SECTION 8A - Windows desktop shell (notification-area app; no persistent window)
# =============================================================================
def _first_run_enrollment_dialog(connector):
    """Connect directly to the configured BOT Render service without a key prompt."""
    if connector.cfg.get("url") and connector.secrets.load().get("worker_token"):
        return True
    url = (BOT_URL or os.environ.get("GS_BOT_URL") or "https://gold-trading-bot-1-15n5.onrender.com").strip().rstrip("/")
    if not url.startswith("https://"):
        log.error("BOT URL must use HTTPS")
        return False
    try:
        connector.enroll(url)
        if platform.system() == "Windows":
            try: startup(True)
            except Exception as exc: log.error("registration succeeded but Windows startup registration failed: %s", exc)
        return True
    except Exception as exc:
        log.exception("direct BOT registration failed: %s", exc)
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
    """Run the connector invisibly with a branded Windows notification-area icon.

    The app has no startup dashboard window. The icon/menu is the control surface;
    closing a status popup never stops trading. Exit asks the connector to stop cleanly.
    """
    os.environ["GS_BACKGROUND"] = "1"
    setup_logging()
    root_dir = data_dir()
    try:
        lock = SingleInstance(os.path.join(root_dir, "connector.lock"))
    except SystemExit:
        log.info("Gold Scalper AI Connector is already running")
        return 0
    c = Connector()
    if not _first_run_enrollment_dialog(c):
        return 2
    # Start the actual connector/heartbeat engine before loading optional tray UI.
    # A missing pystray/Pillow package must never leave a registered computer idle.
    runner = threading.Thread(target=c.run, name="GoldScalperAI-Core", daemon=False)
    runner.start()

    try:
        tray = ensure_package("pystray", "pystray")
        pil_image = ensure_package("PIL.Image", "Pillow")
        pil_draw = ensure_package("PIL.ImageDraw", "Pillow")
    except Exception as exc:
        log.exception("Notification-area interface unavailable; connector core will continue headlessly: %s", exc)
        log.warning("Connector heartbeat and account workers are running without a notification-area icon. "
                    "Install pystray and Pillow, then restart to restore the tray menu.")
        try:
            runner.join()
        finally:
            c.stop_evt.set()
        return 0

    icon_path = os.path.join(_BUNDLE_ROOT, "GoldScalperAI.ico")
    try:
        if os.path.isfile(icon_path):
            brand = pil_image.open(icon_path).convert("RGBA").resize((256, 256))
        else:
            brand = _make_brand_icon(pil_image, pil_draw)
        # Persist a Windows icon for shortcuts/tray tooling; the Python source
        # itself contains the artwork, so a separate asset is optional.
        try:
            saved_icon = os.path.join(c.dir, "GoldScalperAI.ico")
            brand.save(saved_icon, format="ICO", sizes=[(16, 16), (24, 24), (32, 32),
                                                         (48, 48), (64, 64), (128, 128), (256, 256)])
        except Exception as icon_save_error:
            log.warning("could not persist branded connector icon: %s", icon_save_error)
        image = brand.resize((64, 64), pil_image.Resampling.LANCZOS)
    except Exception as exc:
        log.exception("branded icon rendering failed; using safe fallback: %s", exc)
        image = pil_image.new("RGBA", (64, 64), (16, 17, 22, 255))
        draw = pil_draw.Draw(image)
        draw.ellipse((5, 5, 59, 59), outline=(220, 174, 63, 255), width=4)
        draw.text((21, 20), "G", fill=(255, 224, 154, 255))

    def notify(icon, title, message):
        try: icon.notify(message, title)
        except Exception: log.info("%s: %s", title, message)

    def show_status(icon, item):
        try:
            active = c._active_account_count() if hasattr(c, "_active_account_count") else 0
            msg = "Version %s | Account workers: %s | Render: %s" % (
                VERSION, active, "configured" if c.cfg.get("url") else "not enrolled")
            notify(icon, "Gold Scalper AI Connector", msg)
        except Exception as exc:
            notify(icon, "Gold Scalper AI Connector", "Status is starting. See connector.log for details.")
            log.warning("status display failed: %s", exc)

    def open_logs(icon, item):
        path = os.path.join(c.dir, "connector.log")
        try:
            if platform.system() == "Windows": os.startfile(path)
            else:
                import webbrowser; webbrowser.open("file://" + path)
        except Exception as exc: log.warning("could not open log file: %s", exc)

    def open_dashboard(icon, item):
        url = (c.cfg.get("url") or "").rstrip("/")
        if url:
            try:
                import webbrowser; webbrowser.open(url)
            except Exception as exc: log.warning("could not open dashboard: %s", exc)
        else:
            notify(icon, "Setup required", "Connector enrollment has not been completed yet.")

    def exit_app(icon, item):
        notify(icon, "Gold Scalper AI Connector", "Stopping connector safely...")
        c.stop_evt.set()
        icon.stop()

    menu = tray.Menu(
        tray.MenuItem("Gold Scalper AI Connector", show_status, enabled=False),
        tray.MenuItem("Connection status", show_status),
        tray.MenuItem("Open Render dashboard", open_dashboard),
        tray.MenuItem("Open connector logs", open_logs),
        tray.Menu.SEPARATOR,
        tray.MenuItem("Exit connector", exit_app),
    )
    icon = tray.Icon("GoldScalperAI", image, "Gold Scalper AI Connector", menu)
    log.info("branded notification-area application started; no main window is shown")
    try:
        icon.run()
    finally:
        c.stop_evt.set()
        runner.join()
        log.info("desktop shell stopped after account workers were stopped")
    return 0

# =============================================================================
# SECTION 8 - self-test (simulated broker; the strategy slots are stubbed ONLY here)
# =============================================================================
def selftest():
    global original_raw_score, original_confidence, original_dynamic_sl_tp, original_lot_for_entry, original_add_position_ok, _TIERS
    import tempfile
    os.environ["GS_ALLOW_INSECURE_STORE"] = "1"
    fails = []
    def check(name, cond):
        print(("PASS " if cond else "FAIL ") + name)
        if not cond: fails.append(name)
    with tempfile.TemporaryDirectory() as _log_tmp:
        _durable = DurableLogHandler(os.path.join(_log_tmp, "queue.db"))
        _durable.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
        _record = logging.LogRecord("selftest", logging.INFO, __file__, 1, "durable test record", (), None)
        _durable.emit(_record)
        _pending_logs = _durable.pending(10)
        _durable.acknowledge([x["log_id"] for x in _pending_logs])
        check("connector log queue persists and deletes only acknowledged events", len(_pending_logs) == 1 and _pending_logs[0]["line"] == "INFO durable test record" and _durable.pending(10) == [])
    check("confidence-aware equity tiers", original_equity_tier(3.99, 7) == (0.01, 2) and original_equity_tier(4, 6) == (0.01, 3) and original_equity_tier(249.99, 6) == (0.06, 12) and original_equity_tier(250, 6) == (0.10, 14))
    _identity_creds = {"login": "123456", "server": "Broker-Live"}
    _identity_good = {"login": "123456", "server": "broker-live", "mode": "live", "connected": True, "trade_allowed": True}
    _identity_bad_login = dict(_identity_good, login="999999")
    _identity_bad_server = dict(_identity_good, server="Other-Server")
    _identity_bad_mode = dict(_identity_good, mode="demo")
    _identity_no_connection = dict(_identity_good, connected=False)
    _identity_no_trade_permission = dict(_identity_good, trade_allowed=False)
    _identity_checks = [validate_account_identity(_identity_good, _identity_creds, "live")]
    for _candidate in (_identity_bad_login, _identity_bad_server, _identity_bad_mode, _identity_no_connection, _identity_no_trade_permission):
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
    check("strict assigned MT5 identity and terminal permission revalidation", all(_identity_checks))
    check("all original strategy calculations available", strategy_gaps() == [])
    # Regression parity: MQL5 GoldScalperEA uses goldPipSize=0.01 and RiskManager
    # converts spreadPips back to USD with *0.10. A $0.20 spread contributes $2.00.
    _spread_ctx = {"tick": {"bid": 3000.00, "ask": 3000.20},
                   "ticks": [{"bid": 3000.00, "ask": 3000.00},
                             {"bid": 3000.00, "ask": 3000.00},
                             {"bid": 3000.00, "ask": 3000.00}],
                   "confidence": 6, "n": 0}
    check("MQL5 spread-to-USD conversion parity ($0.20 spread)",
          original_dynamic_sl_tp("BUY", _spread_ctx) == (3.0, 3.02))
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
    _coord.store.c.close()
    if _old_data is None: os.environ.pop("GS_DATA_DIR", None)
    else: os.environ["GS_DATA_DIR"] = _old_data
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
        _old_mw = os.environ.get("MAX_ACCOUNTS_PER_WORKER")
        from cryptography.fernet import Fernet as _Fernet
        os.environ["WEB_SHARED_SECRET"] = "test-secret-for-scheduler-1234567890"
        os.environ["CREDENTIAL_KEY"] = _Fernet.generate_key().decode()
        os.environ["MAX_ACCOUNTS_PER_WORKER"] = "0"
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
        for _name, _old in (("WEB_SHARED_SECRET", _old_web), ("CREDENTIAL_KEY", _old_cred), ("MAX_ACCOUNTS_PER_WORKER", _old_mw)):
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
