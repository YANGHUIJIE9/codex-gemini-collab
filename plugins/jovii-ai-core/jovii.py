#!/usr/bin/env python3
"""
Jovii AI Core V4.1.0 — Ultra-Slim Zero-Dependency Cross-Platform MCP Core.
Single hot-path file: Config + Dual-Slot Keychain/DPAPI + SQLite WAL/Audit +
7-Step Policy Gate + Direct HTTPS Gemini Client + MCP stdio Server + CLI.
Lazy-loads `extras.py` (Vault/Evolution/Migration) and `ui.py` (Settings UI) ONLY on demand.
"""
import argparse, copy, ctypes, datetime, getpass, hashlib, json, math, os, pathlib, platform, re, shutil, socket, sqlite3, ssl, subprocess, sys, time, unicodedata, urllib.error, urllib.parse, urllib.request, uuid

__version__ = "4.1.3"
APP_NAME = "JoviiAICore"
KEYCHAIN_SERVICE = "jovii-ai-core"
GEMINI_HOST, GEMINI_PORT = "generativelanguage.googleapis.com", 443
HARD_MONTHLY_CAP_USD = 8.0   # DEC-COST-02 unbypassable ceiling ($2 under $10 grant)
HARD_DUAL_MAX_PCT = 40       # GPT-A05 dual-PC <= $3.20/device
HARD_TIER_CAPS = {"L0": 0, "L1": 1, "L2": 3, "L3": 5, "L4": 8}
TIER_MAX_OUT = {"L1": 1024, "L2": 2048, "L3": 3072, "L4": 4096}
TIER_ORD = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}
SENS_RANK = {"S0": 0, "S1": 1, "unclassified": 2, "S2": 3, "S3": 4, "S4": 5}

SLOTS = {
    "prepay_grant": ("gemini-key-prepay-grant", "gemini-key-prepay-grant.dpapi", "JOVII_GEMINI_KEY_PREPAY_GRANT"),
    "free_only": ("gemini-key-free", "gemini-key-free.dpapi", "JOVII_GEMINI_KEY_FREE"),
}
PRICING = {
    "gemini-2.5-flash-lite": {"input": 0.15, "output": 0.60},
    "gemini-2.5-flash": {"input": 0.35, "output": 3.00},
    "gemini-2.5-pro": {"input": 2.50, "output": 15.00},
    "gemini-3-flash": {"input": 0.60, "output": 3.60},
    "gemini-3-pro": {"input": 2.50, "output": 15.00},
}
PRESETS = {
    "balanced": ({"L1": "fast", "L2": "smart", "L3": "deep", "L4": "deep"}, {"L1": "none", "L2": "low", "L3": "medium", "L4": "high"}),
    "quality_max": ({"L1": "smart", "L2": "deep", "L3": "deep", "L4": "deep"}, {"L1": "low", "L2": "medium", "L3": "high", "L4": "high"}),
    "speed_fast": ({"L1": "fast", "L2": "fast", "L3": "smart", "L4": "deep"}, {"L1": "none", "L2": "none", "L3": "low", "L4": "medium"}),
    "ultra_saver": ({"L1": "fast", "L2": "fast", "L3": "fast", "L4": "smart"}, {"L1": "none", "L2": "none", "L3": "low", "L4": "low"}),
}
SECRET_RES = [
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"sk-[0-9A-Za-z\-_]{16,}"),
    re.compile(r"Bearer\s+[0-9A-Za-z\-_.~+/]{16,}", re.I),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"ghp_[0-9A-Za-z]{20,}"),
]

DEFAULT_CONFIG = {
    "config_schema_version": "4.1.3",
    "policy_version": "2026-12-12.9",
    "billing": {
        "mode": "prepay_grant", "monthly_cap_usd": 8.0, "device_mode": "single",
        "device_share_pct": 100, "stage_b_per_call_confirm_required": True, "allow_grounding": False,
        "attestations": {
            "prepay_grant": {"project_id": "", "api_key_sha256_prefix": "", "auto_reload_confirmed_off": False, "ai_studio_spend_cap_usd": 9.0, "attested_models": [], "attested_at_utc": "", "expires_at_utc": ""},
            "free_only": {"project_id": "", "api_key_sha256_prefix": "", "dedicated_cardless_project": False, "attested_models": [], "attested_at_utc": "", "expires_at_utc": ""},
        },
    },
    "api": {
        "routing_preset": "balanced",
        "models": {"fast": "gemini-2.5-flash-lite", "smart": "gemini-2.5-flash", "deep": "gemini-2.5-pro"},
        "allowed_models": list(PRICING.keys()),
        "model_pricing_usd_per_1m": copy.deepcopy(PRICING),
        "timeout_sec": 45, "max_output_tokens": 4096, "min_answer_tokens": 1024,
        "budgets": {"max_concurrency": 2, "max_new_tasks_10m": 12, "max_calls_1h": 20, "daily_rpd_cap": 150, "tier_hard_caps_inclusive_retries": dict(HARD_TIER_CAPS), "max_revisions": 2, "max_strategy_resets": 1},
    },
    "privacy": {
        "egress_mode": "frozen_only", "oob_human_exclusivity_verified": False,
        "blocked_terms": [], "frozen_outbound_hashes": [], "trusted_prompt_template_hashes": [],
        "doc_hash_pins": {}, "obsidian_config_dirs_blacklist": [".obsidian"],
        "path_rules": [
            {"vault_id": "main", "prefix_nfc": "jovii ai os/00-system/_frozen-eval/", "sensitivity_floor": "S0", "allowed_providers": [], "host_allowed": True, "write_mode": "deny"},
            {"vault_id": "main", "prefix_nfc": "jovii ai os/20-workspace/inbox/", "sensitivity_floor": "S0", "allowed_providers": ["gemini"], "host_allowed": True, "write_mode": "draft_new_only"},
            {"vault_id": "main", "prefix_nfc": "company confidential/", "sensitivity_floor": "S3", "allowed_providers": [], "host_allowed": False, "write_mode": "deny"},
        ],
    },
    "vault": {"enabled": False, "vaults": {}},
    "features": {"enable_evolution": False, "enable_in_memory_cache": True, "cache_ttl_sec": 300},
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS budget_reservations (
  reservation_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, slot_kind TEXT NOT NULL, model_id TEXT NOT NULL,
  pt_day TEXT NOT NULL, billing_month TEXT NOT NULL, est_tokens INTEGER NOT NULL, actual_tokens INTEGER,
  est_cost_usd REAL NOT NULL DEFAULT 0.0, actual_cost_usd REAL, owner_pid INTEGER NOT NULL,
  dispatched INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, expires_at_epoch REAL NOT NULL,
  created_at_epoch REAL NOT NULL, created_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_counters (
  task_id TEXT PRIMARY KEY, locked_tier TEXT NOT NULL, calls_used INTEGER NOT NULL DEFAULT 0,
  retry_used INTEGER NOT NULL DEFAULT 0, revision_round INTEGER NOT NULL DEFAULT 0,
  strategy_reset INTEGER NOT NULL DEFAULT 0, created_at_epoch REAL NOT NULL, updated_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS billing_circuit_breaker (
  slot_id TEXT PRIMARY KEY, status TEXT NOT NULL, tripped_by_pid INTEGER, reason TEXT, updated_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS monthly_spend_ledger (
  billing_month TEXT PRIMARY KEY, billing_mode TEXT NOT NULL, hard_cap_usd REAL NOT NULL,
  reserved_usd REAL NOT NULL DEFAULT 0.0, settled_usd REAL NOT NULL DEFAULT 0.0, updated_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_approvals (
  approval_id TEXT PRIMARY KEY, op_type TEXT NOT NULL, target_scope TEXT NOT NULL, base_sha256 TEXT,
  new_payload_sha256 TEXT NOT NULL, staged_payload_path TEXT NOT NULL, summary_text TEXT NOT NULL,
  status TEXT NOT NULL, expires_at_epoch REAL NOT NULL, created_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS model_cooldowns (model_id TEXT PRIMARY KEY, reason TEXT NOT NULL, cooldown_until_epoch REAL NOT NULL);
CREATE TABLE IF NOT EXISTS idempotency_keys (
  idem_key TEXT PRIMARY KEY, canonical_request_sha256 TEXT NOT NULL, status TEXT NOT NULL,
  owner_pid INTEGER NOT NULL, result_sha256 TEXT, provider_response_id TEXT,
  response_meta_json TEXT, expires_at_epoch REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS checkpoints (
  task_id TEXT PRIMARY KEY, brief_hash TEXT NOT NULL, lead_role TEXT NOT NULL, mode TEXT NOT NULL,
  completed_step_ids_json TEXT NOT NULL, pending_step_ids_json TEXT NOT NULL, policy_version TEXT NOT NULL,
  status TEXT NOT NULL, last_error_code TEXT, updated_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, billing_month TEXT NOT NULL, event_id TEXT NOT NULL,
  prev_entry_sha256 TEXT NOT NULL, entry_sha256 TEXT NOT NULL, entry_json TEXT NOT NULL, ts_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_events (
  event_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, source TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0,
  tier TEXT NOT NULL, mode TEXT NOT NULL, role TEXT NOT NULL, model_id TEXT NOT NULL, skill_version TEXT,
  outcome TEXT NOT NULL, defect_codes_json TEXT NOT NULL, gate_hard_fail INTEGER NOT NULL DEFAULT 0, created_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS capability_stats (
  cluster_key TEXT PRIMARY KEY, eff_alpha REAL NOT NULL DEFAULT 2.0, eff_beta REAL NOT NULL DEFAULT 2.0,
  known_n INTEGER NOT NULL DEFAULT 0, unknown_n INTEGER NOT NULL DEFAULT 0, updated_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_versions (
  version_id TEXT PRIMARY KEY, kind TEXT NOT NULL, target_name TEXT NOT NULL, content_sha256 TEXT NOT NULL,
  payload_json TEXT NOT NULL, status TEXT NOT NULL, parent_version_id TEXT, eval_manifest_sha256 TEXT,
  created_at_utc TEXT NOT NULL, activated_at_utc TEXT
);
"""

_MEM_CACHE = {}

def clear_memory_cache(): _MEM_CACHE.clear()
def utc_now(): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
def billing_month(): return time.strftime("%Y-%m", time.gmtime())
def pt_day(): return time.strftime("%Y-%m-%d", time.gmtime(time.time() - 8 * 3600))
def key_fp(k): return hashlib.sha256(k.encode()).hexdigest()[:16] if k else ""

def parse_iso(s):
    if not isinstance(s, str) or not s.strip(): return None
    try:
        dt = datetime.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
        return (dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)).timestamp()
    except Exception: return None

def sanitize(s, sec=""):
    if not s: return ""
    t = str(s)
    if sec and len(sec) >= 8: t = t.replace(sec, "[REDACTED]")
    for p in SECRET_RES: t = p.sub("[REDACTED]", t)
    h = str(pathlib.Path.home())
    return t.replace(h, "~") if len(h) > 3 else t

def get_dirs(override=None):
    if override:
        r = pathlib.Path(override).resolve()
        c, l = r / "cache", r / "logs"
    elif platform.system() == "Darwin":
        h = pathlib.Path.home()
        r, c, l = h / "Library/Application Support" / APP_NAME, h / "Library/Caches" / APP_NAME, h / "Library/Logs" / APP_NAME
    elif platform.system() == "Windows":
        r = pathlib.Path(os.environ.get("LOCALAPPDATA") or str(pathlib.Path.home() / "AppData/Local")) / APP_NAME
        c, l = r / "cache", r / "logs"
    else:
        r = pathlib.Path(os.environ.get("XDG_DATA_HOME") or str(pathlib.Path.home() / ".local/share")) / APP_NAME
        c, l = r / "cache", r / "logs"
    return {"root": r, "policy": r / "policy", "state": r / "state", "backups": r / "state/backups", "staging": r / "state/staging", "cache": c, "logs": l, "secrets": r / "secrets"}

def ensure_dirs(dirs):
    for p in dirs.values():
        p.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            try: os.chmod(p, 0o700)
            except OSError: pass

def _merge(base, ov):
    out = copy.deepcopy(base)
    if not isinstance(ov, dict): return out
    for k, v in ov.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else copy.deepcopy(v)
    return out

def normalize_config(raw):
    cfg = _merge(DEFAULT_CONFIG, raw if isinstance(raw, dict) else {})
    b, a, p = cfg["billing"], cfg["api"], cfg["privacy"]
    if b.get("mode") not in ("prepay_grant", "free_only", "paused"): b["mode"] = "paused"
    b["monthly_cap_usd"] = round(max(0.0, min(HARD_MONTHLY_CAP_USD, float(b.get("monthly_cap_usd", 8.0)))), 4)
    if b.get("device_mode") not in ("single", "dual"): b["device_mode"] = "single"
    b["device_share_pct"] = max(1, min(HARD_DUAL_MAX_PCT if b["device_mode"] == "dual" else 100, int(b.get("device_share_pct", 40 if b["device_mode"] == "dual" else 100))))
    b["allow_grounding"] = False
    b["stage_b_per_call_confirm_required"] = bool(b.get("stage_b_per_call_confirm_required", True))
    if a.get("routing_preset") not in PRESETS: a["routing_preset"] = "balanced"
    a["timeout_sec"] = max(5, min(120, int(a.get("timeout_sec", 45))))
    a["max_output_tokens"] = max(256, min(8192, int(a.get("max_output_tokens", 4096))))
    a["min_answer_tokens"] = max(128, min(a["max_output_tokens"], int(a.get("min_answer_tokens", 1024))))
    if isinstance(a.get("model_pricing_usd_per_1m"), dict):
        pm_in = a["model_pricing_usd_per_1m"]
        pm_in.pop("_default", None)
        clean_pm = {}
        for mk, mv in pm_in.items():
            if isinstance(mv, dict):
                try:
                    ip, op = float(mv["input"]), float(mv["output"])
                except Exception:
                    continue
                if mk in PRICING:
                    ip, op = max(ip, PRICING[mk]["input"]), max(op, PRICING[mk]["output"])
                if ip > 0 and op > 0:
                    clean_pm[mk] = {"input": ip, "output": op}
        for mk, mv in PRICING.items():
            clean_pm.setdefault(mk, dict(mv))
        a["model_pricing_usd_per_1m"] = clean_pm
    bg = a["budgets"]
    bg["max_concurrency"] = max(1, min(4, int(bg.get("max_concurrency", 2))))
    bg["max_new_tasks_10m"] = max(1, min(50, int(bg.get("max_new_tasks_10m", 12))))
    bg["max_calls_1h"] = max(1, min(100, int(bg.get("max_calls_1h", 20))))
    bg["daily_rpd_cap"] = max(1, min(5000, int(bg.get("daily_rpd_cap", 150))))
    bg["max_revisions"] = max(0, min(2, int(bg.get("max_revisions", 2))))
    bg["max_strategy_resets"] = max(0, min(1, int(bg.get("max_strategy_resets", 1))))
    caps = bg.get("tier_hard_caps_inclusive_retries") or {}
    bg["tier_hard_caps_inclusive_retries"] = {t: max(0, min(v, int(caps.get(t, v)))) for t, v in HARD_TIER_CAPS.items()}
    if p.get("egress_mode") not in ("frozen_only", "strict_oob", "trusted_public_sources", "open_non_confidential"): p["egress_mode"] = "frozen_only"
    p["oob_human_exclusivity_verified"] = bool(p.get("oob_human_exclusivity_verified", False))
    p["blocked_terms"] = [str(x).strip() for x in (p.get("blocked_terms") or []) if str(x).strip()]
    bl = list(p.get("obsidian_config_dirs_blacklist") or [".obsidian"])
    if ".obsidian" not in bl: bl.append(".obsidian")
    p["obsidian_config_dirs_blacklist"] = bl
    return cfg

def load_config(dirs):
    f = dirs["policy"] / "config.json"
    if not f.is_file(): return normalize_config(DEFAULT_CONFIG)
    try: return normalize_config(json.loads(f.read_text("utf-8")))
    except Exception:
        c = normalize_config(DEFAULT_CONFIG); c["billing"]["mode"] = "paused"; return c

def save_config(dirs, cfg):
    ensure_dirs(dirs); n = normalize_config(cfg)
    f = dirs["policy"] / "config.json"; tmp = f.parent / f".cfg.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(n, indent=2, ensure_ascii=False) + "\n", "utf-8")
    if os.name == "posix":
        try: os.chmod(tmp, 0o600)
        except OSError: pass
    os.replace(str(tmp), str(f)); return n

def eff_cap_usd(cfg):
    b = cfg["billing"]
    if b["mode"] != "prepay_grant": return 0.0
    cap = min(HARD_MONTHLY_CAP_USD, max(0.0, float(b["monthly_cap_usd"])))
    if b["device_mode"] == "dual": return round(min(3.20, cap * (min(HARD_DUAL_MAX_PCT, b["device_share_pct"]) / 100.0)), 4)
    return round(min(HARD_MONTHLY_CAP_USD, cap * (min(100, b["device_share_pct"]) / 100.0)), 4)

def eff_rpd_cap(cfg):
    b = cfg["billing"]; base = int(cfg["api"]["budgets"]["daily_rpd_cap"])
    pct = min(HARD_DUAL_MAX_PCT, b["device_share_pct"]) if b["device_mode"] == "dual" else min(70, b["device_share_pct"])
    return max(1, int(base * pct / 100.0))

def est_cost(cfg, model_id, in_tok, out_tok, mult=1.15):
    """V4.1.2 C1: Trusted built-in pricing only + integer micro-USD ceiling (never rounds to $0)."""
    if model_id not in PRICING: return None
    pm = (cfg["api"].get("model_pricing_usd_per_1m") or {}).get(model_id)
    if not isinstance(pm, dict): return None
    try:
        ip, op = max(float(pm["input"]), PRICING[model_id]["input"]), max(float(pm["output"]), PRICING[model_id]["output"])
        if ip <= 0 or op <= 0: return None
    except Exception: return None
    ti, to = max(0, int(in_tok)), max(0, int(out_tok))
    micro_usd = math.ceil((ti * ip + to * op) * mult)
    if (ti + to) > 0: micro_usd = max(1, micro_usd)
    return micro_usd / 1_000_000.0

def validate_attestation(cfg, key):
    mode = cfg["billing"]["mode"]
    if mode == "paused": return False, "BILLING_PAUSED", "Calls paused.", "no_call"
    if mode not in SLOTS: return False, "BILLING_UNKNOWN", "Unknown billing mode.", "unknown_blocked"
    atts = cfg["billing"].get("attestations") or {}
    att = atts.get(mode) or {}
    other = atts.get("free_only" if mode == "prepay_grant" else "prepay_grant") or {}
    pid = str(att.get("project_id") or "").strip()
    if not pid: return False, "BILLING_PROJECT_UNATTESTED", f"{mode} missing project_id.", "unknown_blocked"
    opid = str(other.get("project_id") or "").strip()
    if opid and pid.lower() == opid.lower(): return False, "BILLING_SLOT_CONFLICT", "Prepay and free slots cannot share project_id.", "unknown_blocked"
    fp = str(att.get("api_key_sha256_prefix") or "").strip()
    if not fp: return False, "BILLING_KEY_UNATTESTED", f"{mode} missing key fingerprint.", "unknown_blocked"
    if not key: return False, "KEY_MISSING", f"No key in {mode} slot.", "unknown_blocked"
    kfp = key_fp(key)
    if kfp != fp: return False, "BILLING_KEY_DRIFT", f"{mode} key fingerprint mismatch.", "unknown_blocked"
    ofp = str(other.get("api_key_sha256_prefix") or "").strip()
    if ofp and kfp == ofp: return False, "BILLING_SLOT_CONFLICT", "Prepay and free slots cannot share API key.", "unknown_blocked"
    if not att.get("attested_models"): return False, "BILLING_MODELS_UNATTESTED", f"{mode} attested_models empty.", "unknown_blocked"
    t0, t1 = parse_iso(att.get("attested_at_utc")), parse_iso(att.get("expires_at_utc"))
    if t0 is None or t1 is None: return False, "BILLING_TTL_MISSING", "Missing attestation timestamps.", "unknown_blocked"
    if time.time() >= t1 or t1 <= t0: return False, "BILLING_ATTESTATION_EXPIRED", "Billing attestation expired.", "unknown_blocked"
    if mode == "prepay_grant":
        if not att.get("auto_reload_confirmed_off"): return False, "AUTO_RELOAD_NOT_CONFIRMED_OFF", "Auto-Reload OFF not confirmed.", "unknown_blocked"
        if float(att.get("ai_studio_spend_cap_usd", 99.0)) > 9.0: return False, "SPEND_CAP_TOO_HIGH", "AI Studio cap > $9.", "unknown_blocked"
        return True, "OK", "ok", "prepay_grant_within_cap"
    if not att.get("dedicated_cardless_project"): return False, "FREE_PROJECT_NOT_VERIFIED_CARDLESS", "Free slot not attested cardless.", "unknown_blocked"
    return True, "OK", "ok", "verified_free"

def load_key(dirs, slot="prepay_grant", override=None):
    if override is not None: return override.strip()
    if slot not in SLOTS: return ""
    kc_acc, dpapi_fn, env_k = SLOTS[slot]
    v = os.environ.get(env_k, "").strip()
    if v: return v
    if platform.system() == "Darwin" and os.path.exists("/usr/bin/security"):
        try:
            r = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", kc_acc, "-w"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=3, shell=False)
            if r.returncode == 0 and r.stdout.strip(): return r.stdout.strip()
        except Exception: pass
    elif platform.system() == "Windows":
        f = dirs["secrets"] / dpapi_fn
        if f.is_file():
            ps = "Add-Type -AssemblyName System.Security;$b=[Convert]::FromBase64String((Get-Content -Raw -LiteralPath $args[0]));[Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($b,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser))"
            try:
                r = subprocess.run(["powershell", "-NoProfile", "-Command", ps, str(f)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5, shell=False)
                if r.returncode == 0 and r.stdout.strip(): return r.stdout.strip()
            except Exception: pass
    return ""

def store_key(dirs, key, slot="prepay_grant"):
    if slot not in SLOTS or not key.strip(): raise ValueError("Invalid slot or empty key")
    ensure_dirs(dirs); kc_acc, dpapi_fn, env_k = SLOTS[slot]; key = key.strip()
    if platform.system() == "Darwin" and os.path.exists("/usr/bin/security"):
        r = subprocess.run(["/usr/bin/security", "add-generic-password", "-U", "-s", KEYCHAIN_SERVICE, "-a", kc_acc, "-w", key], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5, shell=False)
        if r.returncode != 0: raise RuntimeError("Keychain write failed")
        return f"macos_keychain:{kc_acc}"
    if platform.system() == "Windows":
        ps = "Add-Type -AssemblyName System.Security;$k=[Console]::In.ReadToEnd().Trim();[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($k),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser))"
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], input=key, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5, shell=False)
        if r.returncode != 0 or not r.stdout.strip(): raise RuntimeError("DPAPI write failed")
        (dirs["secrets"] / dpapi_fn).write_text(r.stdout.strip(), "utf-8")
        return f"windows_dpapi:{dpapi_fn}"
    raise RuntimeError(f"Set single env var {env_k}")

def delete_key(dirs, slot="prepay_grant"):
    if slot not in SLOTS: return
    kc_acc, dpapi_fn, _ = SLOTS[slot]
    if platform.system() == "Darwin" and os.path.exists("/usr/bin/security"):
        subprocess.run(["/usr/bin/security", "delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", kc_acc], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, shell=False)
    f = dirs["secrets"] / dpapi_fn
    if f.exists(): f.unlink()

def pid_is_alive(pid):
    """H01: Non-destructive PID liveness check (Windows ctypes kernel32; POSIX os.kill(0))."""
    try: p = int(pid)
    except Exception: return False
    if p <= 0: return False
    if p == os.getpid(): return True
    if os.name == "nt":
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, p)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h: return k32.GetLastError() == 5
        try:
            code = ctypes.c_ulong(0)
            return bool(k32.GetExitCodeProcess(h, ctypes.byref(code)) and code.value == 259)
        finally: k32.CloseHandle(h)
    try: os.kill(p, 0); return True
    except ProcessLookupError: return False
    except PermissionError: return True
    except OSError: return False


class StateStore:
    def __init__(self, dirs):
        self.dirs = dirs; ensure_dirs(dirs)
        self.db_path = dirs["state"] / "state.sqlite"
        self.conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=FULL;")
        self.conn.execute("PRAGMA busy_timeout=10000;")
        self.conn.executescript(SCHEMA_SQL)
        self.conn.execute("INSERT OR IGNORE INTO billing_circuit_breaker (slot_id, status, updated_at_utc) VALUES ('active_gemini','ok',?);", (utc_now(),))
        if os.name == "posix":
            try: os.chmod(self.db_path, 0o600)
            except OSError: pass

    def close(self):
        try: self.conn.close()
        except Exception: pass

    def tx(self): self.conn.execute("BEGIN IMMEDIATE;")
    def commit(self): self.conn.execute("COMMIT;")
    def rollback(self):
        try: self.conn.execute("ROLLBACK;")
        except Exception: pass

    def breaker(self):
        r = self.conn.execute("SELECT * FROM billing_circuit_breaker WHERE slot_id='active_gemini';").fetchone()
        return dict(r) if r else {"status": "ok"}

    def trip_breaker(self, reason, status="tripped_402"):
        self.tx()
        try:
            self._trip_tx(reason, status, utc_now()); self.commit()
        except Exception: self.rollback(); raise

    def _trip_tx(self, reason, status, now_iso):
        self.conn.execute(
            "INSERT INTO billing_circuit_breaker (slot_id,status,tripped_by_pid,reason,updated_at_utc) VALUES ('active_gemini',?,?,?,?) "
            "ON CONFLICT(slot_id) DO UPDATE SET status=excluded.status,tripped_by_pid=excluded.tripped_by_pid,reason=excluded.reason,updated_at_utc=excluded.updated_at_utc;",
            (status, os.getpid(), str(reason)[:200], now_iso),
        )

    def clear_breaker(self):
        self.tx()
        try:
            self.conn.execute("UPDATE billing_circuit_breaker SET status='ok',updated_at_utc=? WHERE slot_id='active_gemini';", (utc_now(),))
            self.commit()
        except Exception: self.rollback(); raise

    def spend(self, cfg, m=None):
        m, cap = m or billing_month(), eff_cap_usd(cfg)
        r = self.conn.execute("SELECT reserved_usd,settled_usd FROM monthly_spend_ledger WHERE billing_month=?;", (m,)).fetchone()
        res, st = (float(r["reserved_usd"]), float(r["settled_usd"])) if r else (0.0, 0.0)
        return {"billing_month": m, "hard_cap_usd": cap, "reserved_usd": round(res, 6), "settled_usd": round(st, 6), "remaining_usd": round(max(0.0, cap - res - st), 6)}

    def cooling(self, model_id):
        return self.conn.execute("SELECT 1 FROM model_cooldowns WHERE model_id=? AND cooldown_until_epoch>?;", (model_id, time.time())).fetchone() is not None

    def set_cooldown(self, model_id, reason, sec):
        self.tx()
        try:
            self.conn.execute("INSERT INTO model_cooldowns VALUES (?,?,?) ON CONFLICT(model_id) DO UPDATE SET reason=excluded.reason,cooldown_until_epoch=excluded.cooldown_until_epoch;", (model_id, reason[:100], time.time() + max(5, int(sec))))
            self.commit()
        except Exception: self.rollback(); raise

    def inspect_idem(self, k, sha):
        r = self.conn.execute("SELECT * FROM idempotency_keys WHERE idem_key=?;", (k,)).fetchone()
        if not r: return {"state": "none"}
        if r["canonical_request_sha256"] != sha: return {"state": "conflict"}
        if r["status"] == "pending" and pid_is_alive(r["owner_pid"]): return {"state": "in_flight"}
        if r["status"] == "committed":
            return {"state": "committed", "result_sha256": r["result_sha256"], "provider_response_id": r["provider_response_id"], "response_meta": json.loads(r["response_meta_json"] or "{}")}
        return {"state": "other"}

    def _reap_tx(self, now):
        for r in self.conn.execute("SELECT reservation_id,billing_month,est_cost_usd,owner_pid FROM budget_reservations WHERE status='pending' AND expires_at_epoch<?;", (now,)).fetchall():
            if not pid_is_alive(r["owner_pid"]):
                self.conn.execute("UPDATE budget_reservations SET status='settled_unknown' WHERE reservation_id=?;", (r["reservation_id"],))
                self.conn.execute("UPDATE monthly_spend_ledger SET reserved_usd=MAX(0.0,reserved_usd-?),settled_usd=settled_usd+?,updated_at_utc=? WHERE billing_month=?;", (float(r["est_cost_usd"]), float(r["est_cost_usd"]), utc_now(), r["billing_month"]))
        for ir in self.conn.execute("SELECT idem_key,owner_pid FROM idempotency_keys WHERE status='pending' AND expires_at_epoch<?;", (now,)).fetchall():
            if not pid_is_alive(ir["owner_pid"]):
                self.conn.execute("UPDATE idempotency_keys SET status='failed_unknown' WHERE idem_key=?;", (ir["idem_key"],))

    def reserve(self, cfg, task_id, tier, model_id, idem_key, sha, est_tok, est_usd, slot_kind="logic", rev=0, reset=0, is_retry=False):
        now, now_iso, day, month, pid = time.time(), utc_now(), pt_day(), billing_month(), os.getpid()
        ttl = int(cfg["api"]["timeout_sec"]) + 5.0
        bg, caps, cap_usd, rpd_cap = cfg["api"]["budgets"], cfg["api"]["budgets"]["tier_hard_caps_inclusive_retries"], eff_cap_usd(cfg), eff_rpd_cap(cfg)
        self.tx()
        try:
            self._reap_tx(now)
            if self.conn.execute("SELECT status FROM billing_circuit_breaker WHERE slot_id='active_gemini';").fetchone()[0] != "ok":
                self.rollback(); return False, {"code": "ERR_BILLING_OR_PAYMENT_REQUIRED", "rule": "HTTP_402_HARD_STOP", "msg": "Cross-process billing breaker active."}
            ex = self.conn.execute("SELECT * FROM idempotency_keys WHERE idem_key=?;", (idem_key,)).fetchone()
            if is_retry:
                if not ex or ex["status"] != "pending" or ex["owner_pid"] != pid or ex["canonical_request_sha256"] != sha:
                    self.rollback(); return False, {"code": "ERR_TASK_INTERRUPTED", "rule": "IDEMPOTENCY_OWNERSHIP_LOST", "msg": "Retry lost pending lock."}
            elif ex:
                if ex["canonical_request_sha256"] != sha: self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "IDEMPOTENCY_CONFLICT", "msg": "Idempotency conflict."}
                if ex["status"] == "pending" and pid_is_alive(ex["owner_pid"]): self.rollback(); return False, {"code": "ERR_TASK_INTERRUPTED", "rule": "IDEMPOTENCY_IN_FLIGHT", "msg": "Request in flight."}
                if ex["status"] == "committed":
                    self.rollback(); return False, {"idempotency_hit": True, "result_sha256": ex["result_sha256"], "provider_response_id": ex["provider_response_id"], "response_meta": json.loads(ex["response_meta_json"] or "{}")}
            if not task_id:
                if self.conn.execute("SELECT COUNT(*) FROM task_counters WHERE created_at_epoch>=?;", (now - 600.0,)).fetchone()[0] >= int(bg["max_new_tasks_10m"]):
                    self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "BUDGET_CAP_EXCEEDED", "msg": "10m task cap reached."}
                task_id, locked, used = "srv_" + uuid.uuid4().hex[:16], tier, 0
                self.conn.execute("INSERT INTO task_counters VALUES (?,?,0,0,?,?,?,?);", (task_id, tier, rev, reset, now, now_iso))
            else:
                tr = self.conn.execute("SELECT * FROM task_counters WHERE task_id=?;", (task_id,)).fetchone()
                if not tr: self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "UNKNOWN_TASK_ID", "msg": "Unknown task_id."}
                locked, used = tr["locked_tier"], int(tr["calls_used"])
                if TIER_ORD.get(tier, 9) > TIER_ORD.get(locked, 0): self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "TIER_ESCALATION_DENIED", "msg": "Tier escalation denied."}
                if rev > int(bg["max_revisions"]) or reset > int(bg["max_strategy_resets"]): self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "REVISION_CAP_EXCEEDED", "msg": "Revision/reset cap exceeded."}
            hcap = int(caps.get(locked, 0))
            if used + 1 > hcap: self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "BUDGET_CAP_EXCEEDED", "msg": f"Task cap {used}/{hcap} reached."}
            if self.conn.execute("SELECT COUNT(*) FROM budget_reservations WHERE status='pending';").fetchone()[0] + 1 > int(bg["max_concurrency"]):
                self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "CONCURRENCY_CAP_EXCEEDED", "msg": "Max concurrency reached."}
            if self.conn.execute("SELECT COUNT(*) FROM budget_reservations WHERE created_at_epoch>=? AND status!='released_unsent';", (now - 3600.0,)).fetchone()[0] + 1 > int(bg["max_calls_1h"]):
                self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "BUDGET_CAP_EXCEEDED", "msg": "1h call cap reached."}
            if self.conn.execute("SELECT COUNT(*) FROM budget_reservations WHERE pt_day=? AND status!='released_unsent';", (day,)).fetchone()[0] + 1 > rpd_cap:
                self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "BUDGET_CAP_EXCEEDED", "msg": "Daily RPD cap reached."}
            if cfg["billing"]["mode"] == "prepay_grant":
                if cap_usd <= 0.0 or float(est_usd) <= 0.0:
                    self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "MONTHLY_BUDGET_CAP_EXCEEDED", "msg": "Zero monthly cap or invalid cost blocks prepay calls."}
                self.conn.execute("INSERT OR IGNORE INTO monthly_spend_ledger VALUES (?,'prepay_grant',?,0.0,0.0,?);", (month, cap_usd, now_iso))
                lr = self.conn.execute("SELECT reserved_usd,settled_usd FROM monthly_spend_ledger WHERE billing_month=?;", (month,)).fetchone()
                if float(lr[0]) + float(lr[1]) + float(est_usd) > cap_usd + 1e-9:
                    self.rollback(); return False, {"code": "ERR_AUTH_OR_POLICY_DENIED", "rule": "MONTHLY_BUDGET_CAP_EXCEEDED", "msg": f"Monthly cap ${cap_usd:.2f} exceeded."}
                self.conn.execute("UPDATE monthly_spend_ledger SET hard_cap_usd=?,reserved_usd=reserved_usd+?,updated_at_utc=? WHERE billing_month=?;", (cap_usd, float(est_usd), now_iso, month))
            else:
                est_usd = 0.0
            rid = "res_" + uuid.uuid4().hex[:16]
            self.conn.execute("INSERT INTO budget_reservations VALUES (?,?,?,?,?,?,?,NULL,?,NULL,?,0,'pending',?,?,?);", (rid, task_id, slot_kind, model_id, day, month, int(est_tok), float(est_usd), pid, now + ttl, now, now_iso))
            self.conn.execute("UPDATE task_counters SET calls_used=calls_used+1,retry_used=retry_used+?,revision_round=MAX(revision_round,?),strategy_reset=MAX(strategy_reset,?),updated_at_utc=? WHERE task_id=?;", (1 if slot_kind == "retry" else 0, rev, reset, now_iso, task_id))
            self.conn.execute("INSERT INTO idempotency_keys (idem_key,canonical_request_sha256,status,owner_pid,expires_at_epoch) VALUES (?,?,'pending',?,?) ON CONFLICT(idem_key) DO UPDATE SET status='pending',owner_pid=excluded.owner_pid,expires_at_epoch=excluded.expires_at_epoch;", (idem_key, sha, pid, now + ttl))
            self.commit()
            return True, {"reservation_id": rid, "task_id": task_id, "calls_used": used + 1, "hard_cap": hcap}
        except Exception: self.rollback(); raise

    def settle(self, rid, tid, status, actual_tok=None, actual_usd=None, idem_key=None, commit_idem=False, keep_pending=False, res_sha=None, prov_id=None, meta=None):
        now_iso = utc_now()
        self.tx()
        try:
            r = self.conn.execute("SELECT est_cost_usd,billing_month FROM budget_reservations WHERE reservation_id=?;", (rid,)).fetchone()
            if not r: self.rollback(); return
            est, m = float(r[0]), r[1]
            if status == "released_unsent":
                sc = 0.0; self.conn.execute("UPDATE task_counters SET calls_used=MAX(0,calls_used-1),updated_at_utc=? WHERE task_id=?;", (now_iso, tid))
            else:
                sc = est if actual_usd is None else max(0.0, float(actual_usd))
            self.conn.execute("UPDATE budget_reservations SET status=?,actual_tokens=?,actual_cost_usd=? WHERE reservation_id=?;", (status, actual_tok, sc, rid))
            self.conn.execute("UPDATE monthly_spend_ledger SET reserved_usd=MAX(0.0,reserved_usd-?),settled_usd=settled_usd+?,updated_at_utc=? WHERE billing_month=?;", (est, sc, now_iso, m))
            lr = self.conn.execute("SELECT hard_cap_usd,reserved_usd,settled_usd FROM monthly_spend_ledger WHERE billing_month=?;", (m,)).fetchone()
            if lr and (float(lr[1]) + float(lr[2])) > float(lr[0]) + 1e-9:
                self._trip_tx(f"Settlement overrun ({float(lr[2]):.4f}>{float(lr[0]):.2f})", "tripped_budget_overrun", now_iso)
            if idem_key and not keep_pending:
                if commit_idem:
                    self.conn.execute("UPDATE idempotency_keys SET status='committed',result_sha256=?,provider_response_id=?,response_meta_json=?,expires_at_epoch=? WHERE idem_key=?;", (res_sha, prov_id, json.dumps(meta or {}, ensure_ascii=False), time.time() + 604800, idem_key))
                elif status == "released_unsent":
                    self.conn.execute("DELETE FROM idempotency_keys WHERE idem_key=? AND status='pending';", (idem_key,))
                else:
                    self.conn.execute("UPDATE idempotency_keys SET status='failed_settled' WHERE idem_key=? AND status='pending';", (idem_key,))
            self.commit()
        except Exception: self.rollback(); raise

    def create_approval(self, op_type, scope, new_sha, staged_text, summary, base_sha=None, ttl=300):
        aid = "oob_" + uuid.uuid4().hex[:16]; sp = self.dirs["staging"] / f"{aid}.txt"
        sp.write_text(staged_text, "utf-8")
        if os.name == "posix":
            try: os.chmod(sp, 0o600)
            except OSError: pass
        self.tx()
        try:
            self.conn.execute("INSERT INTO pending_approvals VALUES (?,?,?,?,?,?,?,'pending',?,?);", (aid, op_type, scope, base_sha, new_sha, str(sp), str(summary)[:400], time.time() + ttl, utc_now()))
            self.commit(); return aid
        except Exception: self.rollback(); raise

    def _expire_approvals(self):
        rows = self.conn.execute("SELECT approval_id,staged_payload_path FROM pending_approvals WHERE status IN ('pending','approved_once') AND expires_at_epoch<?;", (time.time(),)).fetchall()
        if not rows: return
        self.tx()
        try:
            for r in rows:
                self.conn.execute("UPDATE pending_approvals SET status='expired' WHERE approval_id=?;", (r[0],))
                try: pathlib.Path(r[1]).unlink()
                except OSError: pass
            self.commit()
        except Exception: self.rollback()

    def list_approvals(self):
        self._expire_approvals()
        out = []
        for r in self.conn.execute("SELECT approval_id,op_type,target_scope,new_payload_sha256,summary_text,status,created_at_utc FROM pending_approvals WHERE status IN ('pending','approved_once') ORDER BY created_at_utc DESC LIMIT 30;").fetchall():
            d = dict(r); sp = self.dirs["staging"] / f"{d['approval_id']}.txt"
            d["preview"] = sp.read_text("utf-8")[:1500] if sp.is_file() else ""
            out.append(d)
        return out

    def approve_oob(self, aid, approve=True):
        self._expire_approvals(); self.tx()
        try:
            r = self.conn.execute("SELECT status,staged_payload_path FROM pending_approvals WHERE approval_id=?;", (aid,)).fetchone()
            if not r or r[0] != "pending": self.rollback(); return False, "Not pending"
            st = "approved_once" if approve else "rejected"
            self.conn.execute("UPDATE pending_approvals SET status=? WHERE approval_id=?;", (st, aid))
            if not approve:
                try: pathlib.Path(r[1]).unlink()
                except OSError: pass
            self.commit(); return True, st
        except Exception: self.rollback(); raise

    def consume_approval(self, aid, op_type, scope, new_sha, base_sha=None):
        self._expire_approvals(); self.tx()
        try:
            r = self.conn.execute("SELECT * FROM pending_approvals WHERE approval_id=?;", (aid,)).fetchone()
            if not r or r["status"] != "approved_once" or r["op_type"] != op_type or r["target_scope"] != scope or r["new_payload_sha256"] != new_sha or ((op_type == "vault_write" or base_sha is not None) and r["base_sha256"] != base_sha):
                self.rollback(); return False, "OOB_APPROVAL_INVALID"
            self.conn.execute("UPDATE pending_approvals SET status='consumed' WHERE approval_id=?;", (aid,))
            self.commit()
            try: pathlib.Path(r["staged_payload_path"]).unlink()
            except OSError: pass
            return True, "consumed"
        except Exception: self.rollback(); raise

    def save_checkpoint(self, tid, data):
        """H11: Persist strictly allowlisted hashes & opaque step IDs only (zero prose)."""
        if not isinstance(data, dict): return
        bh = str(data.get("brief_hash") or "")
        if len(bh) != 64: bh = hashlib.sha256(bh.encode()).hexdigest()
        lr = data.get("lead_role") if data.get("lead_role") in ("gpt", "gemini") else "gpt"
        md = data.get("mode") if data.get("mode") in ("DIRECT", "GPT_LED", "GEMINI_LED", "PARALLEL_COMPETITION", "DEEP_COLLABORATION") else "GPT_LED"
        st = data.get("status") if data.get("status") in ("active", "checkpointed", "degraded", "complete") else "active"
        clean_ids = lambda xs: [str(x).strip() for x in (xs if isinstance(xs, list) else [])[:20] if 1 <= len(str(x).strip()) <= 64 and all(c.isalnum() or c in "-_:" for c in str(x).strip())]
        self.tx()
        try:
            self.conn.execute(
                "INSERT INTO checkpoints VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(task_id) DO UPDATE SET lead_role=excluded.lead_role,mode=excluded.mode,completed_step_ids_json=excluded.completed_step_ids_json,pending_step_ids_json=excluded.pending_step_ids_json,status=excluded.status,last_error_code=excluded.last_error_code,updated_at_utc=excluded.updated_at_utc;",
                (tid, bh, lr, md, json.dumps(clean_ids(data.get("completed_step_ids"))), json.dumps(clean_ids(data.get("pending_step_ids"))), str(data.get("policy_version") or "")[:32], st, str(data.get("last_error_code"))[:64] if data.get("last_error_code") else None, utc_now()),
            )
            self.commit()
        except Exception: self.rollback(); raise

    def append_audit(self, entry, secret=""):
        """H03 + V4.1.1 H5: SQLite audit_log is the single authoritative atomic source; JSONL is a best-effort mirror."""
        m, lp, now, eid = billing_month(), self.dirs["logs"] / f"audit-{billing_month()}.jsonl", utc_now(), uuid.uuid4().hex
        self.tx()
        try:
            r = self.conn.execute("SELECT entry_sha256 FROM audit_log WHERE billing_month=? ORDER BY seq DESC LIMIT 1;", (m,)).fetchone()
            prev = r[0] if r else ("0" * 64)
            clean = {"schema_version": "4.1.1", "event_id": eid, "ts_utc": now, "prev_entry_sha256": prev}
            for k, v in entry.items(): clean[k] = sanitize(v, secret) if isinstance(v, str) else v
            sha = hashlib.sha256(json.dumps(clean, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
            clean["entry_sha256"] = sha
            line = json.dumps(clean, ensure_ascii=False, separators=(",", ":"))
            self.conn.execute("INSERT INTO audit_log (billing_month,event_id,prev_entry_sha256,entry_sha256,entry_json,ts_utc) VALUES (?,?,?,?,?,?);", (m, eid, prev, sha, line, now))
            self.commit()
        except Exception: self.rollback(); raise
        try:
            with open(lp, "a", encoding="utf-8") as f: f.write(line + "\n"); f.flush()
        except OSError: pass
        return sha

    def export_audit_jsonl(self, m=None):
        """Rebuild JSONL audit mirror deterministically from authoritative SQLite audit_log."""
        m = m or billing_month(); lp = self.dirs["logs"] / f"audit-{m}.jsonl"
        rows = self.conn.execute("SELECT entry_json FROM audit_log WHERE billing_month=? ORDER BY seq ASC;", (m,)).fetchall()
        tmp = lp.parent / f".audit-{os.getpid()}.tmp"
        tmp.write_text("\n".join(r[0] for r in rows) + ("\n" if rows else ""), "utf-8")
        os.replace(str(tmp), str(lp))
        return len(rows)

    def verify_audit_chain(self, m=None):
        """Verify authoritative SQLite audit_log hash chain (crash-safe even if JSONL mirror is absent/stale)."""
        m = m or billing_month()
        rows = self.conn.execute("SELECT prev_entry_sha256,entry_sha256,entry_json FROM audit_log WHERE billing_month=? ORDER BY seq ASC;", (m,)).fetchall()
        if not rows: return True, 0
        prev = "0" * 64
        for i, r in enumerate(rows):
            obj = json.loads(r[2]); claimed = obj.pop("entry_sha256", None)
            if obj.get("prev_entry_sha256") != prev or r[0] != prev or claimed != r[1]: return False, i
            if hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest() != claimed: return False, i
            prev = claimed
        return True, len(rows)


# ── Policy Gate (C01, C02, H05, H07, H08) ────────────────────────────────────
def canonical_envelope(params, excerpts=None):
    env = {k: params.get(k, "") for k in ("role", "mode", "goal", "deliverable", "audience", "payload")}
    env["output_language"] = params.get("output_language", "zh-CN")
    env["constraints"] = list(params.get("constraints") or [])
    env["context_refs"] = list(params.get("context_refs") or [])
    env["context_excerpts"] = list(excerpts or [])
    raw = json.dumps(env, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return raw, hashlib.sha256(raw.encode()).hexdigest()

def canonical_template_hash(params):
    tpl = {k: params.get(k, "") for k in ("role", "mode", "goal", "deliverable", "audience", "payload")}
    tpl["output_language"] = params.get("output_language", "zh-CN")
    tpl["constraints"] = list(params.get("constraints") or [])
    return hashlib.sha256(json.dumps(tpl, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()

def _thinking_cfg(model_id, effort, max_out, min_ans):
    if not effort or effort == "none":
        return ({"field": "thinkingBudget", "value": 0}, {"thinkingBudget": 0}) if ("2.5" in model_id and "pro" not in model_id) else ({"field": "omitted", "value": None}, None)
    if re.search(r"gemini-(3|4)", model_id):
        lv = effort if effort in ("low", "medium", "high") else "medium"
        return {"field": "thinkingLevel", "value": lv}, {"thinkingLevel": lv}
    if "gemini-2.5" in model_id:
        b = min({"low": 512, "medium": 1024, "high": 2048}.get(effort, 1024), max(0, max_out - min_ans))
        if b > 0: return {"field": "thinkingBudget", "value": b}, {"thinkingBudget": b}
    return {"field": "omitted", "value": None}, None

def _is_int(v): return isinstance(v, int) and not isinstance(v, bool)

def evaluate_policy(cfg, store, params, key, excerpts=None, ctx_sens="unclassified", stage_b_confirmed=False, consume_oob=True):
    if not isinstance(params, dict): return False, ("ERR_INVALID_SCHEMA", "INVALID_SCHEMA_TYPE", "Object required.", {})
    allowed_k = {"task_id", "idempotency_key", "approval_id", "tier", "mode", "role", "goal", "deliverable", "payload", "declared_sensitivity_hint", "suggested_model", "reasoning_effort", "parallel", "output_language", "audience", "constraints", "context_refs", "revision_round", "strategy_reset", "frozen_brief_sha256", "exclude_draft_sha256", "max_output_tokens", "checkpoint_save_summary", "dry_run"}
    if set(params.keys()) - allowed_k: return False, ("ERR_INVALID_SCHEMA", "UNKNOWN_FIELDS", "Disallowed fields.", {})
    for req in ("idempotency_key", "tier", "mode", "role", "goal", "deliverable", "payload"):
        if not isinstance(params.get(req), str) or not params.get(req): return False, ("ERR_INVALID_SCHEMA", "INVALID_SCHEMA_TYPE", f"Invalid {req}.", {})
    for k in ("task_id", "approval_id", "declared_sensitivity_hint", "suggested_model", "reasoning_effort", "output_language", "audience", "frozen_brief_sha256", "exclude_draft_sha256"):
        if k in params and params[k] is not None and not isinstance(params[k], str): return False, ("ERR_INVALID_SCHEMA", "INVALID_SCHEMA_TYPE", f"{k} must be str.", {})
    for k in ("constraints", "context_refs"):
        if k in params and params[k] is not None and (not isinstance(params[k], list) or len(params[k]) > 10 or not all(isinstance(x, str) and len(x) <= 200 for x in params[k])):
            return False, ("ERR_INVALID_SCHEMA", "INVALID_SCHEMA_TYPE", f"Invalid {k}.", {})
    for k in ("parallel", "dry_run"):
        if k in params and not isinstance(params[k], bool): return False, ("ERR_INVALID_SCHEMA", "INVALID_SCHEMA_TYPE", f"{k} must be bool.", {})
    for k, lo, hi in (("revision_round", 0, 2), ("strategy_reset", 0, 1), ("max_output_tokens", 64, 8192)):
        if k in params and params[k] is not None and (not _is_int(params[k]) or not (lo <= params[k] <= hi)):
            return False, ("ERR_INVALID_SCHEMA", "INVALID_SCHEMA_TYPE", f"Invalid {k}.", {})
    if "checkpoint_save_summary" in params and params["checkpoint_save_summary"] is not None and not isinstance(params["checkpoint_save_summary"], dict):
        return False, ("ERR_INVALID_SCHEMA", "INVALID_SCHEMA_TYPE", "Invalid checkpoint.", {})
    tier = params["tier"]
    if tier == "L0": return False, ("ERR_AUTH_OR_POLICY_DENIED", "L0_FORBIDDEN", "L0 stays in ChatGPT.", {})
    if tier not in ("L1", "L2", "L3", "L4") or params["mode"] not in ("GPT_LED", "GEMINI_LED", "PARALLEL_COMPETITION", "DEEP_COLLABORATION") or params["role"] not in ("plan", "draft", "review", "critique", "general"):
        return False, ("ERR_INVALID_SCHEMA", "INVALID_ENUM", "Invalid tier/mode/role.", {})
    if not re.fullmatch(r"[a-zA-Z0-9_-]{6,64}", params["idempotency_key"]) or len(params["payload"].encode()) > 48000:
        return False, ("ERR_INVALID_SCHEMA", "INVALID_IDEM_OR_SIZE", "Bad idempotency_key or size.", {})
    if params.get("task_id") and not re.fullmatch(r"srv_[a-zA-Z0-9_-]{8,44}", params["task_id"]):
        return False, ("ERR_INVALID_SCHEMA", "INVALID_TASK_ID", "Invalid task_id.", {})
    if params["mode"] == "PARALLEL_COMPETITION" and params.get("exclude_draft_sha256") == hashlib.sha256(params["payload"].encode()).hexdigest():
        return False, ("ERR_AUTH_OR_POLICY_DENIED", "DRAFT_LEAK_DETECTED", "Host draft leak.", {})
    hint = params.get("declared_sensitivity_hint")
    if (hint is not None and SENS_RANK.get(hint, 5) >= 3) or (params.get("context_refs") and SENS_RANK.get(ctx_sens, 5) >= 3):
        return False, ("ERR_AUTH_OR_POLICY_DENIED", "SENSITIVE_DATA_BLOCKED", "S2-S4 blocked.", {})

    c_json, c_sha = canonical_envelope(params, excerpts)
    if key and len(key) >= 8 and key in c_json: return False, ("ERR_AUTH_OR_POLICY_DENIED", "SECRET_DETECTED", "Active key in input.", {})
    for pat in SECRET_RES:
        if pat.search(c_json): return False, ("ERR_AUTH_OR_POLICY_DENIED", "SECRET_DETECTED", "Secret pattern matched.", {})
    low_c = unicodedata.normalize("NFC", c_json).lower()
    for term in cfg["privacy"].get("blocked_terms") or []:
        if unicodedata.normalize("NFC", term).lower() in low_c: return False, ("ERR_AUTH_OR_POLICY_DENIED", "BLOCKED_TERM_DETECTED", "Blocked term matched.", {})

    if store.breaker()["status"] != "ok": return False, ("ERR_BILLING_OR_PAYMENT_REQUIRED", "HTTP_402_HARD_STOP", "Cross-process breaker active.", {})
    if cfg["billing"].get("allow_grounding"): return False, ("ERR_AUTH_OR_POLICY_DENIED", "GROUNDING_FORBIDDEN", "Grounding disabled.", {})
    att_ok, att_rule, att_msg, cost_st = validate_attestation(cfg, key)
    if not att_ok: return False, ("ERR_AUTH_OR_POLICY_DENIED", att_rule, att_msg, {})
    if cfg["billing"].get("stage_b_per_call_confirm_required", True) and not stage_b_confirmed and not params.get("dry_run"):
        return False, ("ERR_AUTH_OR_POLICY_DENIED", "STAGE_B_CONFIRM_REQUIRED", "Stage B per-call confirm required.", {})

    eg = cfg["privacy"]["egress_mode"]
    in_frz = c_sha in set(cfg["privacy"].get("frozen_outbound_hashes") or [])
    in_tpl = (eg == "trusted_public_sources" and bool(params.get("context_refs")) and ctx_sens in ("S0", "S1") and canonical_template_hash(params) in set(cfg["privacy"].get("trusted_prompt_template_hashes") or []))
    in_open = (eg == "open_non_confidential")
    oob_consumed = False
    if not in_frz and not in_tpl and not in_open:
        if eg == "frozen_only": return False, ("ERR_AUTH_OR_POLICY_DENIED", "FROZEN_WHITELIST_REQUIRED", "Not in frozen_outbound_hashes.", {})
        if not cfg["privacy"].get("oob_human_exclusivity_verified"): return False, ("ERR_AUTH_OR_POLICY_DENIED", "OOB_ISOLATION_UNVERIFIED", "OOB isolation unverified.", {})
        aid = params.get("approval_id")
        if not aid:
            naid = store.create_approval("free_text_egress", "gemini_invoke", c_sha, c_json, f"tier={tier} role={params['role']} goal={params['goal'][:100]}")
            return False, ("ERR_AUTH_OR_POLICY_DENIED", "OOB_APPROVAL_REQUIRED", f"OOB required ({naid}).", {"approval_id": naid, "canonical_outbound_sha256": c_sha})
        if consume_oob and not params.get("dry_run"):
            ok_o, _ = store.consume_approval(aid, "free_text_egress", "gemini_invoke", c_sha)
            if not ok_o: return False, ("ERR_AUTH_OR_POLICY_DENIED", "OOB_APPROVAL_INVALID", "Invalid/unapproved OOB ID.", {})
            oob_consumed = True

    att_models = set(((cfg["billing"].get("attestations") or {}).get(cfg["billing"]["mode"]) or {}).get("attested_models") or [])
    perm = set(cfg["api"].get("allowed_models") or []).intersection(att_models)
    slot_map, eff_map = PRESETS.get(cfg["api"]["routing_preset"], PRESETS["balanced"])
    sug = (params.get("suggested_model") or "").strip()
    cands = []
    if sug:
        if sug not in perm: return False, ("ERR_MODEL_UNAVAILABLE", "MODEL_NOT_ALLOWED", f"Model {sug} not attested/allowed.", {})
        cands.append(sug)
    for m in (cfg["api"]["models"].get(slot_map[tier]), cfg["api"]["models"].get("smart"), cfg["api"]["models"].get("fast"), cfg["api"]["models"].get("deep")):
        if m and m in perm and m not in cands: cands.append(m)
    model_id = next((m for m in cands if not store.cooling(m)), None)
    if not model_id: return False, ("ERR_MODEL_UNAVAILABLE", "MODEL_NOT_ALLOWED" if not cands else "ALL_MODELS_COOLING_DOWN", "No eligible model available.", {})
    if cfg["billing"]["mode"] == "prepay_grant":
        if eff_cap_usd(cfg) <= 0.0: return False, ("ERR_AUTH_OR_POLICY_DENIED", "MONTHLY_BUDGET_CAP_EXCEEDED", "Monthly cap is $0.00; prepay calls blocked.", {})
        if est_cost(cfg, model_id, 1000, 1000) is None: return False, ("ERR_AUTH_OR_POLICY_DENIED", "UNKNOWN_MODEL_PRICING", f"Untrusted or missing price for {model_id}.", {})

    max_out = min(int(params.get("max_output_tokens") or TIER_MAX_OUT[tier]), TIER_MAX_OUT[tier], int(cfg["api"]["max_output_tokens"]))
    effort = params.get("reasoning_effort") or eff_map[tier]
    applied_tc, api_tc = _thinking_cfg(model_id, effort, max_out, int(cfg["api"]["min_answer_tokens"]))
    return True, {"model_id": model_id, "effort": effort, "applied_tc": applied_tc, "api_tc": api_tc, "max_out": max_out, "c_sha": c_sha, "cost_st": cost_st, "oob_consumed": oob_consumed, "data_class": ctx_sens if params.get("context_refs") else ("S0" if in_frz else "unclassified")}


# ── Direct HTTPS Gemini Client & 21-Field Observable Response ────────────────
class _NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirect forbidden", headers, fp)

def _http_call(method, path, key, timeout, body=None, test_url=None):
    if test_url:
        if urllib.parse.urlparse(test_url).hostname not in ("127.0.0.1", "localhost"): raise ValueError("localhost only")
        url, ctx = test_url.rstrip("/") + path, None
    else:
        url, ctx = f"https://{GEMINI_HOST}:{GEMINI_PORT}{path}", ssl.create_default_context()
        if hasattr(ssl, "TLSVersion"): ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    data = None
    hdrs = {"x-goog-api-key": key, "User-Agent": f"JoviiAICore/{__version__}"}
    if body is not None:
        cb = dict(body); cb.pop("tools", None); cb.pop("toolConfig", None)
        data = json.dumps(cb, ensure_ascii=False).encode("utf-8")
        hdrs["Content-Type"] = "application/json; charset=utf-8"
    opener = urllib.request.build_opener(*([_NoRedir()] + ([urllib.request.HTTPSHandler(context=ctx)] if ctx else [])))
    t0 = time.perf_counter()
    try:
        with opener.open(urllib.request.Request(url, data=data, method=method, headers=hdrs), timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace"), r.headers.get("x-goog-request-id") or "unavailable", int((time.perf_counter() - t0) * 1000), False
    except urllib.error.HTTPError as he:
        raw = ""
        try: raw = he.read().decode("utf-8", "replace")
        except Exception: pass
        return he.code, raw, (he.headers.get("x-goog-request-id") if he.headers else None) or "unavailable", int((time.perf_counter() - t0) * 1000), False
    except urllib.error.URLError as ue:
        return 0, type(ue.reason).__name__, "unavailable", int((time.perf_counter() - t0) * 1000), isinstance(ue.reason, (socket.gaierror, ConnectionRefusedError))
    except Exception as ex:
        return 0, type(ex).__name__, "unavailable", int((time.perf_counter() - t0) * 1000), False

def fetch_models(cfg, store, dirs, key=None, test_url=None, stage_b_confirmed=False):
    if store.breaker()["status"] != "ok": return False, "ERR_BILLING_OR_PAYMENT_REQUIRED", []
    if cfg["billing"].get("stage_b_per_call_confirm_required", True) and not stage_b_confirmed:
        return False, "STAGE_B_CONFIRM_REQUIRED", []
    k = key if key is not None else load_key(dirs, cfg["billing"]["mode"])
    ok, rule, _, _ = validate_attestation(cfg, k)
    if not ok: return False, rule, []
    code, raw, _, _, _ = _http_call("GET", "/v1beta/models", k, 5, test_url=test_url)
    if code == 402:
        store.trip_breaker("HTTP 402 on models list", "tripped_402")
        return False, "ERR_BILLING_OR_PAYMENT_REQUIRED", []
    if code != 200: return False, f"HTTP_{code}", []
    return True, "ok", [m.get("name", "").replace("models/", "") for m in json.loads(raw).get("models", []) if m.get("name")]

def _resp(tid, tr, prov, sug, req_m, act_m, eff, tc, role, mode, tier, st, par, res, usage, cst, pid, rid, lims, err):
    return {"task_id": tid or "none", "local_trace_id": tr, "provider": prov, "suggested_model": sug, "requested_model": req_m, "actual_model_version": act_m, "requested_reasoning_effort": eff, "applied_thinking_config": tc, "role": role, "mode": mode, "tier": tier, "status": st, "parallel_executed": bool(par), "result": res, "sources": [], "usage": usage, "cost_status": cst, "provider_response_id": pid, "provider_request_id": rid, "limitations": lims, "error": err}

def _mk_err(code, rule, msg, sec="", retryable=False):
    return {"code": code, "category": "policy", "retryable": retryable, "retry_after_ms": None, "policy_rule_id": rule, "safe_message": sanitize(msg, sec), "recommended_fallback": "Handle in ChatGPT host."}

def _u(local_ms, up="unavailable", ret=0, hit=False, it="unavailable", ot="unavailable", tt="unavailable", tot="unavailable"):
    return {"input_tokens": it, "output_tokens": ot, "thoughts_tokens": tt, "total_tokens": tot, "latency_local_ms": local_ms, "latency_upstream_ms": up, "retry_count": ret, "cache_hit": hit}

def invoke_gemini(cfg, store, dirs, params, key_override=None, excerpts=None, ctx_sens="unclassified", stage_b_confirmed=False, test_url=None):
    t0, tr = time.perf_counter(), "tr_" + uuid.uuid4().hex[:12]
    slot = cfg["billing"]["mode"]
    key = key_override if key_override is not None else load_key(dirs, slot)
    is_d = isinstance(params, dict)
    role = params.get("role", "general") if is_d and isinstance(params.get("role"), str) else "general"
    mode = params.get("mode", "GPT_LED") if is_d and isinstance(params.get("mode"), str) else "GPT_LED"
    tier = params.get("tier", "L0") if is_d and isinstance(params.get("tier"), str) else "L0"
    sug = params.get("suggested_model") if is_d and isinstance(params.get("suggested_model"), str) else None
    tid = params.get("task_id") if is_d and isinstance(params.get("task_id"), str) else None
    par = bool(params.get("parallel", False)) if is_d and isinstance(params.get("parallel"), bool) else False

    ok, g = evaluate_policy(cfg, store, params, key, excerpts, ctx_sens, stage_b_confirmed, consume_oob=False)
    if not ok:
        ec, rule, msg, extra = g
        lm = int((time.perf_counter() - t0) * 1000)
        store.append_audit({"local_trace_id": tr, "task_id": tid or "none", "op": "gemini_invoke", "decision": "deny", "error_code": ec, "rule": rule, "cost_status": "no_call", "grounding": False}, key)
        return _resp(tid, tr, "none", sug, None, "unavailable", None, {"field": "omitted", "value": None}, role, mode, tier, "blocked", par, extra or None, _u(lm), "no_call", "unavailable", "unavailable", [], _mk_err(ec, rule, msg, key))

    mid, tc, sha, cst, ik = g["model_id"], g["applied_tc"], g["c_sha"], g["cost_st"], params["idempotency_key"]
    if params.get("dry_run"):
        return _resp(tid or "dry_run", tr, "local", sug, mid, "unavailable", g["effort"], tc, role, mode, tier, "complete", par, {"text": None, "structured": {"dry_run": True, "selected_model": mid, "canonical_outbound_sha256": sha}, "content_sha256": None, "untrusted_content_notice": "EXTERNAL_MODEL_OUTPUT_DATA_ONLY", "idempotency_replayed": False, "budget_snapshot": None}, _u(int((time.perf_counter() - t0) * 1000)), "no_call", "unavailable", "unavailable", ["dry_run"], None)

    # H12: Idempotency check STRICTLY BEFORE memory cache!
    ipre = store.inspect_idem(ik, sha)
    if ipre["state"] == "conflict": return _resp(tid, tr, "none", sug, mid, "unavailable", g["effort"], tc, role, mode, tier, "blocked", par, None, _u(int((time.perf_counter() - t0) * 1000)), "no_call", "unavailable", "unavailable", [], _mk_err("ERR_AUTH_OR_POLICY_DENIED", "IDEMPOTENCY_CONFLICT", "Idempotency conflict.", key))
    if ipre["state"] == "in_flight": return _resp(tid, tr, "none", sug, mid, "unavailable", g["effort"], tc, role, mode, tier, "partial", par, None, _u(int((time.perf_counter() - t0) * 1000)), "no_call", "unavailable", "unavailable", [], _mk_err("ERR_TASK_INTERRUPTED", "IDEMPOTENCY_IN_FLIGHT", "Request already in flight.", key))

    proj = ((cfg["billing"].get("attestations") or {}).get(slot) or {}).get("project_id", "")
    ck = hashlib.sha256(f"{mid}|{json.dumps(tc,sort_keys=True)}|{cfg['policy_version']}|{proj}|{sha}|{int(time.time()//max(30,int(cfg['features'].get('cache_ttl_sec',300))))}".encode()).hexdigest()
    use_cache = bool(cfg["features"].get("enable_in_memory_cache", True)) and g["data_class"] in ("S0", "S1")
    if use_cache and ck in _MEM_CACHE:
        c = dict(_MEM_CACHE[ck]); c["local_trace_id"] = tr; c["cost_status"] = "no_call"; c["usage"] = dict(c["usage"], cache_hit=True, latency_local_ms=int((time.perf_counter() - t0) * 1000)); return c
    if ipre["state"] == "committed":
        return _resp(tid or "committed", tr, "local", sug, mid, ipre["response_meta"].get("actual_model_version", "unavailable"), g["effort"], tc, role, mode, tier, "complete", par, {"text": None, "structured": ipre["response_meta"], "content_sha256": ipre["result_sha256"], "untrusted_content_notice": "EXTERNAL_MODEL_OUTPUT_DATA_ONLY", "idempotency_replayed": True, "budget_snapshot": None}, _u(int((time.perf_counter() - t0) * 1000)), "no_call", ipre["provider_response_id"] or "unavailable", "unavailable", ["idempotency_metadata_only_after_restart"], None)

    ok2, g2 = evaluate_policy(cfg, store, params, key, excerpts, ctx_sens, stage_b_confirmed, consume_oob=True)
    if not ok2:
        ec, rule, msg, _ = g2
        return _resp(tid, tr, "none", sug, mid, "unavailable", g["effort"], tc, role, mode, tier, "blocked", par, None, _u(int((time.perf_counter() - t0) * 1000)), "no_call", "unavailable", "unavailable", [], _mk_err(ec, rule, msg, key))
    oob_used = bool(g2["oob_consumed"])

    prompt = f"Role:{role}|Mode:{mode}|Lang:{params.get('output_language','zh-CN')}\nGoal:{params['goal']}\nDeliverable:{params['deliverable']}\n" + (f"Constraints:{'; '.join(params['constraints'])}\n" if params.get("constraints") else "") + ("\n[Context]\n" + "\n---\n".join(excerpts) + "\n" if excerpts else "") + "\n[Input]\n" + params["payload"]
    est_in, est_out = max(64, len(prompt.encode())), g["max_out"]
    est_usd = est_cost(cfg, mid, est_in, est_out, 1.15) if slot == "prepay_grant" else 0.0
    max_ret = 0 if (tier == "L1" or oob_used) else 1  # H02: 1 OOB = max 1 outbound!
    attempt, held, last_err, last_rid, last_up = 0, False, None, "unavailable", "unavailable"

    while True:
        if attempt > 0:
            if oob_used: last_err = _mk_err("ERR_AUTH_OR_POLICY_DENIED", "OOB_REAUTH_REQUIRED_ON_RETRY", "1 OOB cannot authorize retry.", key); break
            ok_re, gre = evaluate_policy(cfg, store, params, key, excerpts, ctx_sens, stage_b_confirmed, consume_oob=False)
            if not ok_re: last_err = _mk_err(gre[0], gre[1], gre[2], key); break

        rok, res = store.reserve(cfg, tid, tier, mid, ik, sha, est_in + est_out, est_usd, "retry" if attempt else "logic", int(params.get("revision_round", 0)), int(params.get("strategy_reset", 0)), attempt > 0)
        if not rok:
            if res.get("idempotency_hit"):
                return _resp(tid or "committed", tr, "local", sug, mid, res["response_meta"].get("actual_model_version", "unavailable"), g["effort"], tc, role, mode, tier, "complete", par, {"text": None, "structured": res["response_meta"], "content_sha256": res["result_sha256"], "untrusted_content_notice": "EXTERNAL_MODEL_OUTPUT_DATA_ONLY", "idempotency_replayed": True, "budget_snapshot": None}, _u(int((time.perf_counter() - t0) * 1000)), "no_call", res["provider_response_id"] or "unavailable", "unavailable", ["idempotency_metadata_only"], None)
            last_err = _mk_err(res["code"], res["rule"], res["msg"], key); break

        tid, rid, held = res["task_id"], res["reservation_id"], True
        gen_cfg = {"maxOutputTokens": est_out}
        if g["api_tc"]: gen_cfg["thinkingConfig"] = g["api_tc"]
        code, raw, req_id, up_ms, det_unsent = _http_call("POST", f"/v1beta/models/{urllib.parse.quote(mid)}:generateContent", key, int(cfg["api"]["timeout_sec"]), {"contents": [{"role": "user", "parts": [{"text": prompt}]}], "generationConfig": gen_cfg}, test_url=test_url)
        last_rid, last_up = req_id, up_ms

        if code == 200:
            try:
                obj = json.loads(raw)
                parts = ((obj.get("candidates") or [{}])[0].get("content") or {}).get("parts") or []
                txt = "".join(str(x.get("text", "")) for x in parts if isinstance(x, dict) and not x.get("thought"))
                um = obj.get("usageMetadata") or {}
                it, ot, tt, tot = [um.get(k) if isinstance(um.get(k), int) else "unavailable" for k in ("promptTokenCount", "candidatesTokenCount", "thoughtsTokenCount", "totalTokenCount")]
                act_m, prov_id = obj.get("modelVersion") or "unavailable", obj.get("responseId") or "unavailable"
            except Exception:
                store.settle(rid, tid, "settled_ok", actual_usd=est_usd, idem_key=ik); held = False
                last_err = _mk_err("ERR_INVALID_SCHEMA", "INVALID_UPSTREAM_JSON", "Bad upstream JSON.", key); break
            act_usd = (est_cost(cfg, mid, it, ot + (tt if isinstance(tt, int) else 0), 1.0) or est_usd) if (slot == "prepay_grant" and isinstance(it, int) and isinstance(ot, int)) else (0.0 if slot != "prepay_grant" else est_usd)
            csha = hashlib.sha256(txt.encode()).hexdigest()
            store.settle(rid, tid, "settled_ok", tot if isinstance(tot, int) else None, act_usd, ik, True, False, csha, prov_id, {"task_id": tid, "actual_model_version": act_m, "content_sha256": csha})
            held = False
            if params.get("checkpoint_save_summary"):
                cp = dict(params["checkpoint_save_summary"], brief_hash=sha, mode=mode, policy_version=cfg["policy_version"])
                store.save_checkpoint(tid, cp)
            lm = int((time.perf_counter() - t0) * 1000)
            out = _resp(tid, tr, "gemini", sug, mid, act_m, g["effort"], tc, role, mode, tier, "complete", par, {"text": txt, "structured": None, "content_sha256": csha, "untrusted_content_notice": "EXTERNAL_MODEL_OUTPUT_DATA_ONLY", "idempotency_replayed": False, "budget_snapshot": {"calls_used": res["calls_used"], "hard_cap": res["hard_cap"]}}, _u(lm, up_ms, attempt, False, it, ot, tt, tot), cst, prov_id, req_id, [], None)
            store.append_audit({"local_trace_id": tr, "task_id": tid, "op": "gemini_invoke", "model": mid, "decision": "allow", "cost_status": cst, "actual_usd": act_usd, "grounding": False}, key)
            if use_cache: _MEM_CACHE[ck] = out
            return out

        if code == 402:
            store.settle(rid, tid, "settled_error", actual_usd=0.0, idem_key=ik); held = False
            store.trip_breaker("HTTP 402 Payment Required", "tripped_402")
            last_err = _mk_err("ERR_BILLING_OR_PAYMENT_REQUIRED", "HTTP_402_HARD_STOP", "HTTP 402 tripped cross-process breaker.", key); break
        if code in (401, 403, 404, 301, 302, 303, 307, 308):
            store.settle(rid, tid, "settled_error", actual_usd=0.0, idem_key=ik); held = False
            if code == 404: store.set_cooldown(mid, "HTTP 404", 3600)
            last_err = _mk_err("ERR_MODEL_UNAVAILABLE" if code in (403, 404) else "ERR_AUTH_OR_POLICY_DENIED", f"HTTP_{code}", f"Upstream HTTP {code}.", key); break
        if code == 429:
            q0 = any(x in raw.lower() for x in ("perday", "freetier", '"quotavalue":"0"', '"quotavalue": "0"'))
            wr = (not q0) and (attempt < max_ret)
            store.settle(rid, tid, "settled_error", actual_usd=0.0, idem_key=ik, keep_pending=wr)
            if wr: attempt += 1; time.sleep(0.05); continue
            held = False
            if q0: store.set_cooldown(mid, "429 quota", 1800)
            last_err = _mk_err("ERR_QUOTA_EXHAUSTED" if q0 else "ERR_RATE_LIMIT_TRANSIENT", "QUOTA_EXHAUSTED_429" if q0 else "RATE_LIMIT_429", "429 quota/rate limit.", key, not q0); break
        if code in (500, 502, 503, 504):
            wr = code in (502, 503, 504) and attempt < max_ret
            store.settle(rid, tid, "settled_error", actual_usd=0.0, idem_key=ik, keep_pending=wr)
            if wr: attempt += 1; time.sleep(0.05); continue
            held = False; last_err = _mk_err("ERR_MODEL_UNAVAILABLE", f"HTTP_{code}", f"HTTP {code}.", key, True); break
        wr = det_unsent and attempt < max_ret
        store.settle(rid, tid, "released_unsent" if det_unsent else "settled_unknown", actual_usd=0.0 if det_unsent else est_usd, idem_key=ik, keep_pending=wr)
        if wr: attempt += 1; continue
        held = False; last_err = _mk_err("ERR_TIMEOUT", "DETERMINISTIC_UNSENT" if det_unsent else "AMBIGUOUS_NETWORK_SETTLED_UNKNOWN", f"Network/timeout ({raw}).", key, det_unsent); break

    if held:
        store.tx()
        try: store.conn.execute("UPDATE idempotency_keys SET status='failed_settled' WHERE idem_key=? AND status='pending';", (ik,)); store.commit()
        except Exception: store.rollback()
    lm = int((time.perf_counter() - t0) * 1000)
    st_f = "blocked" if last_err and last_err["code"] in ("ERR_BILLING_OR_PAYMENT_REQUIRED", "ERR_AUTH_OR_POLICY_DENIED") else "partial"
    store.append_audit({"local_trace_id": tr, "task_id": tid or "none", "op": "gemini_invoke", "decision": "fallback", "error_code": last_err["code"] if last_err else "ERR_MODEL_UNAVAILABLE", "grounding": False}, key)
    return _resp(tid, tr, "gemini", sug, mid, "unavailable", g["effort"], tc, role, mode, tier, st_f, par, None, _u(lm, last_up, attempt), "unknown_blocked" if st_f == "blocked" else cst, "unavailable", last_rid, ["lead_switched_gemini_to_gpt"] if mode == "GEMINI_LED" else [], last_err)


# ── Ultra-Compact MCP stdio JSON-RPC 2.0 Server (~310 tokens default!) ───────
class MCPServer:
    def __init__(self, base=None, key_override=None, test_url=None):
        self.dirs = get_dirs(base); self.store = StateStore(self.dirs)
        self.key_override, self.test_url = key_override, test_url

    def close(self): self.store.close()

    def _tools(self, cfg):
        ts = [
            {"name": "core_status", "description": "Budget meter, billing status, models, checkpoint.", "inputSchema": {"type": "object", "additionalProperties": False, "properties": {"include_models": {"type": "boolean"}, "refresh_models": {"type": "boolean"}, "task_id_lookup": {"type": "string", "maxLength": 64}}}, "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}},
            {"name": "gemini_invoke", "description": "Call Gemini via policy/budget gate (L1-L4; no L0/S2-S4).", "inputSchema": {"type": "object", "additionalProperties": False, "required": ["idempotency_key", "tier", "mode", "role", "goal", "deliverable", "payload"], "properties": {"task_id": {"type": "string"}, "idempotency_key": {"type": "string"}, "approval_id": {"type": "string"}, "tier": {"type": "string", "enum": ["L1", "L2", "L3", "L4"]}, "mode": {"type": "string", "enum": ["GPT_LED", "GEMINI_LED", "PARALLEL_COMPETITION", "DEEP_COLLABORATION"]}, "role": {"type": "string", "enum": ["plan", "draft", "review", "critique", "general"]}, "goal": {"type": "string"}, "deliverable": {"type": "string"}, "payload": {"type": "string"}, "declared_sensitivity_hint": {"type": "string"}, "suggested_model": {"type": "string"}, "reasoning_effort": {"type": "string"}, "output_language": {"type": "string"}, "audience": {"type": "string"}, "constraints": {"type": "array", "items": {"type": "string"}}, "context_refs": {"type": "array", "items": {"type": "string"}}, "revision_round": {"type": "integer"}, "exclude_draft_sha256": {"type": "string"}, "max_output_tokens": {"type": "integer"}, "checkpoint_save_summary": {"type": "object"}, "dry_run": {"type": "boolean"}}}, "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True}},
        ]
        if cfg["vault"].get("enabled"):
            ts += [
                {"name": "vault_read", "description": "Read/search S0/S1 Vault notes.", "inputSchema": {"type": "object", "additionalProperties": False, "required": ["mode", "vault_id"], "properties": {"mode": {"type": "string", "enum": ["search", "get"]}, "vault_id": {"type": "string"}, "target_scope": {"type": "string", "enum": ["host_only", "egress_gemini"]}, "query": {"type": "string"}, "rel_path": {"type": "string"}, "limit": {"type": "integer"}}}, "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}},
                {"name": "vault_propose_write", "description": "Create inbox draft or propose OOB overwrite.", "inputSchema": {"type": "object", "additionalProperties": False, "required": ["vault_id", "rel_path", "content"], "properties": {"vault_id": {"type": "string"}, "rel_path": {"type": "string"}, "content": {"type": "string"}, "base_sha256": {"type": ["string", "null"]}, "change_reason": {"type": "string"}}}, "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}},
                {"name": "vault_apply_write", "description": "Apply OOB-approved Vault write.", "inputSchema": {"type": "object", "additionalProperties": False, "required": ["vault_id", "rel_path", "approval_id", "content"], "properties": {"vault_id": {"type": "string"}, "rel_path": {"type": "string"}, "approval_id": {"type": "string"}, "expected_base_sha256": {"type": ["string", "null"]}, "content": {"type": "string"}}}, "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}},
            ]
        if cfg["features"].get("enable_evolution"):
            ts += [
                {"name": "feedback_log", "description": "Log unverified E0 task observation.", "inputSchema": {"type": "object", "additionalProperties": False, "required": ["task_id", "outcome"], "properties": {"task_id": {"type": "string"}, "outcome": {"type": "string"}, "defect_codes": {"type": "array", "items": {"type": "string"}}, "skill_version": {"type": "string"}}}, "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}},
                {"name": "evolution_manage", "description": "Inspect/propose Skill update (eval+OOB required).", "inputSchema": {"type": "object", "additionalProperties": False, "required": ["action"], "properties": {"action": {"type": "string", "enum": ["list_versions", "lint_skill", "propose_promote", "apply_promote"]}, "target_name": {"type": "string"}, "version_label": {"type": "string"}, "version_id": {"type": "string"}, "approval_id": {"type": "string"}, "eval_manifest_sha256": {"type": "string"}, "content": {"type": "string"}}}, "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False}},
            ]
        return ts

    def handle(self, msg):
        rid = msg.get("id") if isinstance(msg, dict) else None
        has_id = isinstance(msg, dict) and ("id" in msg)
        try:
            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
                return {"jsonrpc": "2.0", "id": rid if has_id else None, "error": {"code": -32600, "message": "Invalid Request"}} if (has_id or not isinstance(msg, dict)) else None
            if not has_id: return None
            m, p = msg["method"], msg.get("params") or {}
            if not isinstance(p, dict): return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "params must be object"}}
            cfg = load_config(self.dirs)
            if m == "initialize":
                pv = p.get("protocolVersion") if isinstance(p.get("protocolVersion"), str) else "2025-06-18"
                return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": pv, "capabilities": {"tools": {"listChanged": False}}, "serverInfo": {"name": "jovii-ai-core", "version": __version__}}}
            if m == "ping": return {"jsonrpc": "2.0", "id": rid, "result": {}}
            if m == "resources/list": return {"jsonrpc": "2.0", "id": rid, "result": {"resources": []}}
            if m == "resources/templates/list": return {"jsonrpc": "2.0", "id": rid, "result": {"resourceTemplates": []}}
            if m == "tools/list": return {"jsonrpc": "2.0", "id": rid, "result": {"tools": self._tools(cfg)}}
            if m == "tools/call":
                nm, args = p.get("name"), p.get("arguments") or {}
                if not isinstance(nm, str) or not isinstance(args, dict): return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid tool params"}}
                res = self._call(cfg, nm, args)
                if isinstance(res, tuple) and res[0] == "_err": return {"jsonrpc": "2.0", "id": rid, "error": {"code": res[1], "message": res[2]}}
                return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, separators=(",", ":"))}], "structuredContent": res, "isError": False}}
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}}
        except Exception as ex:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": sanitize(f"Internal error ({type(ex).__name__})")}} if has_id else None

    def _call(self, cfg, nm, args):
        if nm == "core_status":
            if set(args) - {"include_models", "refresh_models", "task_id_lookup"} or any(k in args and not isinstance(args[k], bool) for k in ("include_models", "refresh_models")) or ("task_id_lookup" in args and args["task_id_lookup"] is not None and not isinstance(args["task_id_lookup"], str)):
                return ("_err", -32602, "Invalid core_status args")
            slot = cfg["billing"]["mode"]
            k = self.key_override if self.key_override is not None else load_key(self.dirs, slot)
            att_ok, att_rule, _, cst = validate_attestation(cfg, k)
            brk, sp = self.store.breaker(), self.store.spend(cfg)
            ms = None
            if args.get("refresh_models"):
                ok_m, m_msg, ml = fetch_models(cfg, self.store, self.dirs, k, self.test_url)
                ms = {"refreshed": ok_m, "status": m_msg, "models": ml or cfg["api"]["allowed_models"]}
            elif args.get("include_models"):
                ms = {"refreshed": False, "models": cfg["api"]["allowed_models"], "slots": cfg["api"]["models"]}
            cp = dict(self.store.conn.execute("SELECT * FROM checkpoints WHERE task_id=?;", (args["task_id_lookup"],)).fetchone() or {}) if args.get("task_id_lookup") else None
            return {"version": __version__, "billing_mode": slot, "billing_status": "revoked_billing_event" if brk["status"] != "ok" else cst, "billing_attestation_ok": att_ok, "billing_attestation_rule": att_rule, "breaker": brk["status"], "monthly_cap_usd": eff_cap_usd(cfg), "monthly_spend_est_usd": round(sp["settled_usd"] + sp["reserved_usd"], 6), "routing_preset": cfg["api"]["routing_preset"], "egress_mode": cfg["privacy"]["egress_mode"], "grounding_enabled": False, "vault_enabled": cfg["vault"]["enabled"], "models": ms, "checkpoint": cp or None}

        if nm == "gemini_invoke":
            excerpts, csens = [], "unclassified"
            refs = args.get("context_refs")
            if refs is not None:
                if not isinstance(refs, list) or not all(isinstance(x, str) for x in refs): return ("_err", -32602, "Invalid context_refs")
                if refs:
                    if not cfg["vault"].get("enabled"): return {"status": "blocked", "error": {"code": "ERR_VAULT_OFFLINE", "safe_message": "Vault disabled"}}
                    import extras
                    sv = extras.SafeVault(cfg, self.store, self.dirs)
                    try:
                        mx = -1
                        for ref in refs[:10]:
                            vid, rp = ref.split(":", 1) if ":" in ref else ("main", ref)
                            n = sv.read_note(vid, rp, "egress_gemini", 4000)
                            excerpts.append(f"[{n['rel_path']}]\n{n['excerpt']}")
                            if SENS_RANK.get(n["effective_sensitivity"], 5) > mx:
                                mx = SENS_RANK.get(n["effective_sensitivity"], 5); csens = n["effective_sensitivity"]
                    except extras.VaultError as ve:
                        return {"status": "blocked", "error": {"code": ve.code, "policy_rule_id": ve.rule_id, "safe_message": ve.message}}
            return invoke_gemini(cfg, self.store, self.dirs, args, self.key_override, excerpts, csens, False, self.test_url)

        if nm in ("vault_read", "vault_propose_write", "vault_apply_write"):
            if not cfg["vault"].get("enabled"): return ("_err", -32602, "Vault disabled")
            import extras
            return extras.dispatch_vault(cfg, self.store, self.dirs, nm, args)
        if nm in ("feedback_log", "evolution_manage"):
            if not cfg["features"].get("enable_evolution"): return ("_err", -32602, "Evolution disabled")
            import extras
            return extras.dispatch_evolution(cfg, self.store, self.dirs, nm, args)
        return ("_err", -32602, f"Unknown tool: {nm}")

    def run_stdio(self):
        try:
            for ln in sys.stdin:
                ln = ln.strip()
                if not ln: continue
                try: msg = json.loads(ln)
                except Exception: sys.stdout.write('{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}\n'); sys.stdout.flush(); continue
                r = self.handle(msg)
                if r is not None: sys.stdout.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n"); sys.stdout.flush()
        finally: self.close()


# ── Unified 1-Line CLI ───────────────────────────────────────────────────────
ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))

def main():
    ap = argparse.ArgumentParser(prog="jovii.py")
    ap.add_argument("--data-dir", default=None)
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("stdio"); sub.add_parser("status"); sub.add_parser("doctor")
    p_ui = sub.add_parser("ui"); p_ui.add_argument("--port", type=int, default=0); p_ui.add_argument("--no-browser", action="store_true")
    p_c = sub.add_parser("config"); cs = p_c.add_subparsers(dest="ca", required=True); cs.add_parser("show")
    cb = cs.add_parser("set-billing"); cb.add_argument("--mode", choices=["prepay_grant", "free_only", "paused"]); cb.add_argument("--cap", type=float); cb.add_argument("--device", choices=["single", "dual"])
    ca = cs.add_parser("set-api"); ca.add_argument("--preset", choices=list(PRESETS)); ca.add_argument("--fast"); ca.add_argument("--smart"); ca.add_argument("--deep")
    cp = cs.add_parser("set-privacy"); cp.add_argument("--egress-mode", choices=["frozen_only", "strict_oob", "trusted_public_sources", "open_non_confidential"]); cp.add_argument("--add-blocked")
    p_ap = sub.add_parser("approve"); p_ap.add_argument("id")
    p_rj = sub.add_parser("reject"); p_rj.add_argument("id")
    sub.add_parser("reset-402")
    p_fb = sub.add_parser("feedback"); p_fb.add_argument("task_id"); p_fb.add_argument("outcome"); p_fb.add_argument("--skill-version", default=None); p_fb.add_argument("--hard-fail", action="store_true")
    p_m = sub.add_parser("migrate"); ms = p_m.add_subparsers(dest="ma", required=True)
    me = ms.add_parser("export"); me.add_argument("src"); me.add_argument("dst")
    mi = ms.add_parser("import"); mi.add_argument("src"); mi.add_argument("dst"); mi.add_argument("--dry-run", action="store_true")
    p_i = sub.add_parser("install-plugin"); p_i.add_argument("--format", choices=["portable", "codex"], default="portable"); p_i.add_argument("--target", default=None)
    p_u = sub.add_parser("uninstall-plugin"); p_u.add_argument("--target", default=None)
    a = ap.parse_args(); dirs = get_dirs(a.data_dir)

    if not a.cmd or a.cmd == "stdio": MCPServer(a.data_dir).run_stdio()
    elif a.cmd == "ui": import ui; ui.run_ui(dirs, a.port, not a.no_browser)
    elif a.cmd == "status":
        s = MCPServer(a.data_dir); print(json.dumps(s._call(load_config(dirs), "core_status", {"include_models": True}), indent=2, ensure_ascii=False)); s.close()
    elif a.cmd == "doctor":
        st = StateStore(dirs); cfg = load_config(dirs)
        ok_a, cnt = st.verify_audit_chain(); jm = st.conn.execute("PRAGMA journal_mode;").fetchone()[0]; ic = st.conn.execute("PRAGMA integrity_check;").fetchone()[0]
        opts = [r[0] for r in st.conn.execute("PRAGMA compile_options;").fetchall()]; st.close()
        chk = {"python_3_9_plus": sys.version_info >= (3, 9), "sqlite_wal": jm.lower() == "wal", "sqlite_ok": ic == "ok", "fts5": "ENABLE_FTS5" in opts, "audit_ok": ok_a, "audit_n": cnt, "grounding_off": not cfg["billing"]["allow_grounding"], "cap_le_8": eff_cap_usd(cfg) <= 8.0}
        print(json.dumps({"status": "healthy" if all([chk["python_3_9_plus"], chk["sqlite_wal"], chk["sqlite_ok"], chk["audit_ok"], chk["grounding_off"], chk["cap_le_8"]]) else "warning", "checks": chk}, indent=2))
    elif a.cmd == "config":
        cfg = load_config(dirs)
        if a.ca == "show": print(json.dumps(cfg, indent=2, ensure_ascii=False)); return
        if a.ca == "set-billing":
            if a.mode: cfg["billing"]["mode"] = a.mode
            if a.cap is not None: cfg["billing"]["monthly_cap_usd"] = a.cap
            if a.device: cfg["billing"]["device_mode"] = a.device; cfg["billing"]["device_share_pct"] = 40 if a.device == "dual" else 100
        elif a.ca == "set-api":
            if a.preset: cfg["api"]["routing_preset"] = a.preset
            for k in ("fast", "smart", "deep"):
                if getattr(a, k): cfg["api"]["models"][k] = getattr(a, k)
        elif a.ca == "set-privacy":
            if a.egress_mode:
                cfg["privacy"]["egress_mode"] = a.egress_mode
                cfg["billing"]["stage_b_per_call_confirm_required"] = (a.egress_mode != "open_non_confidential")
            if a.add_blocked and a.add_blocked not in cfg["privacy"]["blocked_terms"]: cfg["privacy"]["blocked_terms"].append(a.add_blocked)
        s = save_config(dirs, cfg); print(json.dumps({"ok": True, "mode": s["billing"]["mode"], "cap_usd": eff_cap_usd(s), "preset": s["api"]["routing_preset"], "egress": s["privacy"]["egress_mode"]}))
    elif a.cmd in ("approve", "reject", "reset-402"):
        st = StateStore(dirs); cfg = load_config(dirs)
        if a.cmd == "reset-402": st.clear_breaker(); print('{"ok":true}')
        elif a.cmd == "approve" and not cfg["privacy"]["oob_human_exclusivity_verified"]: print('{"ok":false,"error":"OOB_ISOLATION_UNVERIFIED"}')
        else: ok, m = st.approve_oob(a.id, a.cmd == "approve"); print(json.dumps({"ok": ok, "status": m}))
        st.close()
    elif a.cmd == "feedback":
        import extras; st = StateStore(dirs)
        ok, r = extras.EvolutionEngine(load_config(dirs), st, dirs).log_feedback({"task_id": a.task_id, "outcome": a.outcome, "skill_version": a.skill_version, "gate_hard_fail": a.hard_fail}, "human_oob")
        st.close(); print(json.dumps({"ok": ok, "result": r}))
    elif a.cmd == "migrate":
        import extras; cfg = load_config(dirs)
        print(json.dumps(extras.export_bundle(a.src, a.dst, cfg) if a.ma == "export" else extras.import_bundle(a.src, a.dst, dry_run=a.dry_run), indent=2))
    elif a.cmd == "install-plugin":
        tb = pathlib.Path(a.target).expanduser().resolve() if a.target else (pathlib.Path.home() / ".agents/plugins")
        dst = tb / ("jovii-ai-core" if a.format == "portable" else "jovii-ai-core-codex"); dst.mkdir(parents=True, exist_ok=True)
        for fn in ("jovii.py", "extras.py", "ui.py"): shutil.copy2(ROOT / fn, dst / fn)
        if (dst / "skills").exists(): shutil.rmtree(dst / "skills")
        shutil.copytree(ROOT / "skills", dst / "skills")
        mcp = {"mcpServers": {"jovii_ai_core": {"type": "stdio", "command": sys.executable, "args": ["${PLUGIN_ROOT}/jovii.py", "stdio"], "cwd": "${PLUGIN_ROOT}"}}}
        if a.format == "portable":
            shutil.copy2(ROOT / "plugin.json", dst / "plugin.json"); (dst / "mcp.json").write_text(json.dumps(mcp, indent=2) + "\n", "utf-8")
        else:
            (dst / ".codex-plugin").mkdir(exist_ok=True)
            csrc = ROOT / "codex-compat/.codex-plugin/plugin.json"
            if csrc.is_file(): shutil.copy2(csrc, dst / ".codex-plugin/plugin.json")
            else: (dst / ".codex-plugin/plugin.json").write_text(json.dumps({"name": "jovii-ai-core-codex", "version": __version__, "description": "Ultra-slim 3-file zero-dependency MCP plugin (Codex-compatible format).", "skills": "./skills/", "mcpServers": "./.mcp.json"}, indent=2) + "\n", "utf-8")
            (dst / ".mcp.json").write_text(json.dumps(mcp, indent=2) + "\n", "utf-8")
        print(json.dumps({"installed": True, "format": a.format, "dir": str(dst), "vault_untouched": True}))
    elif a.cmd == "uninstall-plugin":
        tb = pathlib.Path(a.target).expanduser().resolve() if a.target else (pathlib.Path.home() / ".agents/plugins")
        rm = []
        for n in ("jovii-ai-core", "jovii-ai-core-codex"):
            if (tb / n).exists(): shutil.rmtree(tb / n); rm.append(str(tb / n))
        print(json.dumps({"uninstalled": True, "removed": rm, "vault_untouched": True}))

if __name__ == "__main__": main()
