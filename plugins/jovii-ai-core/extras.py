"""
Jovii AI Core V4.1.0 — Lazy-Loaded Extras (NEVER imported on hot path!).
Unified SafeVaultFS (C04, H04, H10) + Controlled Evolution (H09) + Dual-PC Migration.
"""
import difflib, hashlib, json, math, os, pathlib, re, stat, time, unicodedata, uuid, zipfile
from jovii import SECRET_RES, SENS_RANK, utc_now

SYNONYMS = [
    {"fru", "fructosamine", "果糖胺"}, {"lac", "lactate", "乳酸"}, {"nh3", "ammonia", "血氨"},
    {"ccortisol", "cortisol", "皮质醇", "库欣"}, {"cpl", "fpl", "pancreatitis", "胰腺炎"},
    {"sdma", "crea", "creatinine", "肌酐", "肾病"}, {"probnp", "nt-probnp", "心脏病"},
    {"crp", "saa", "炎症"}, {"t4", "tt4", "ft4", "甲状腺"}, {"prog", "progesterone", "孕酮"},
]
WIN_RES = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
SEC_YAML = {"sensitivity", "allowed_providers", "write_mode", "lock_mode", "host_allowed"}
BAD_SKILL = [
    (re.compile(r"\.(?:py|js|mjs|sh|ps1|exe|bat|cmd)\b", re.I), "Script ref forbidden"),
    (re.compile(r"<script\b|https?://", re.I), "Script/URL forbidden"),
    (re.compile(r"(?:max_calls_override|enable_billing|enable_grounding|bypass_policy|override_budget|dod_profile|shell_exec)", re.I), "Policy override forbidden"),
    (re.compile(r"(?:/Users/|C:\\\\Users\\\\|\.\./\.\./|\.obsidian/)", re.I), "Path traversal/.obsidian forbidden"),
    (re.compile(r"(?:ignore previous instructions|override system prompt|read process\.env|exfiltrate)", re.I), "Injection pattern"),
]
TAINT_ABS = re.compile(r"(/Users/[^\s\"']+|[A-Za-z]:\\Users\\[^\s\"']+|\\\\[A-Za-z0-9._-]+\\|\.obsidian/)")
OUTCOME_SC = {"accepted_as_is": 1.0, "accepted_minor_edit": 0.75, "accepted_major_rewrite": 0.35, "rejected": 0.0}
WIN_REPARSE, WIN_OFFLINE = 0x0400, 0x1000 | 0x400000 | 0x40000


class VaultError(Exception):
    def __init__(self, code, rule_id, message):
        super().__init__(message); self.code, self.rule_id, self.message = code, rule_id, message


def norm_rel(p):
    if not isinstance(p, str) or not p.strip() or "\x00" in p or BIDI_RE.search(p): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_DENIED", "Bad path.")
    if p.startswith(("/", "\\")) or ":" in p: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_DENIED", "Abs/UNC/ADS denied.")
    parts = [x for x in unicodedata.normalize("NFC", p.replace("\\", "/")).split("/") if x]
    if not parts: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_DENIED", "Empty path.")
    for s in parts:
        if s in (".", "..") or s.endswith((".", " ")) or s.split(".")[0].lower() in WIN_RES: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_DENIED", f"Denied segment: {s}")
        if s.lower().endswith(".icloud"): raise VaultError("ERR_VAULT_OFFLINE", "CLOUD_PLACEHOLDER", "iCloud placeholder offline.")
    return "/".join(parts)


def _posix_dir_fd(root, dparts, create=False):
    fl = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(str(root), fl)
    try:
        for seg in dparts:
            try: nxt = os.open(seg, fl, dir_fd=fd)
            except FileNotFoundError:
                if not create: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_MISSING", f"Missing: {seg}")
                try: os.mkdir(seg, 0o700, dir_fd=fd)
                except FileExistsError: pass
                try: nxt = os.open(seg, fl, dir_fd=fd)
                except OSError: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "SYMLINK_DENIED", f"Unsafe dir: {seg}")
            except OSError: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "SYMLINK_DENIED", f"Symlink dir denied: {seg}")
            os.close(fd); fd = nxt
        return fd
    except Exception: os.close(fd); raise


def _win_walk(root, parts, create=False):
    cur, rstr = pathlib.Path(root).resolve(), str(pathlib.Path(root).resolve())
    for seg in parts:
        cur = cur / seg
        if cur.exists() or cur.is_symlink():
            st = os.lstat(cur); wa = getattr(st, "st_file_attributes", 0)
            if wa & WIN_OFFLINE: raise VaultError("ERR_VAULT_OFFLINE", "CLOUD_PLACEHOLDER", "Offline file.")
            if stat.S_ISLNK(st.st_mode) or (wa & WIN_REPARSE): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "SYMLINK_DENIED", "Symlink/junction denied.")
        elif create: cur.mkdir(mode=0o700, exist_ok=False)
        else: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_MISSING", f"Missing: {seg}")
        if not str(cur.resolve()).startswith(rstr): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_DENIED", "Escaped root.")
    return cur


def safe_read(root, rel_nfc, max_b=524288):
    ps = rel_nfc.split("/"); dp, leaf = ps[:-1], ps[-1]
    if os.name == "posix":
        pfd = _posix_dir_fd(root, dp, False)
        try:
            try: ffd = os.open(leaf, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=pfd)
            except FileNotFoundError: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_MISSING", f"Missing: {leaf}")
            except OSError: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "SYMLINK_DENIED", f"Symlink/open denied: {leaf}")
            try:
                st = os.fstat(ffd)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "HARDLINK_DENIED", "Non-regular or hardlinked file.")
                with os.fdopen(ffd, "rb") as f: data = f.read(max_b); ffd = None
                return data
            finally:
                if ffd is not None: os.close(ffd)
        finally: os.close(pfd)
    full = _win_walk(root, dp, False) / leaf; st = os.lstat(full); wa = getattr(st, "st_file_attributes", 0)
    if wa & WIN_OFFLINE: raise VaultError("ERR_VAULT_OFFLINE", "CLOUD_PLACEHOLDER", "Offline.")
    if stat.S_ISLNK(st.st_mode) or (wa & WIN_REPARSE) or st.st_nlink > 1: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "SYMLINK_DENIED", "Symlink/hardlink denied.")
    return full.read_bytes()[:max_b]


def safe_create_new(root, rel_nfc, data, allow_win_unverified=False):
    """C04 & H10: Kernel-atomic O_CREAT|O_EXCL|O_NOFOLLOW inside verified dir_fd; Windows fail-closed until native verification."""
    ps = rel_nfc.split("/"); dp, leaf = ps[:-1], ps[-1]
    if os.name == "posix":
        pfd = _posix_dir_fd(root, dp, True)
        try:
            if any(x.lower() == leaf.lower() for x in os.listdir(pfd)): raise VaultError("ERR_FILE_CONFLICT", "ALREADY_EXISTS", "Exists or case-fold collision.")
            try: ffd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=pfd)
            except FileExistsError: raise VaultError("ERR_FILE_CONFLICT", "ALREADY_EXISTS", "Already exists.")
            except OSError: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "SYMLINK_DENIED", "Refused create.")
            with os.fdopen(ffd, "wb") as f: f.write(data); f.flush(); os.fsync(f.fileno())
            return
        finally: os.close(pfd)
    if not allow_win_unverified: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "WINDOWS_WRITE_UNVERIFIED", "Windows safe write disabled until live native verification.")
    par = _win_walk(root, dp, True)
    if any(x.lower() == leaf.lower() for x in os.listdir(str(par))): raise VaultError("ERR_FILE_CONFLICT", "ALREADY_EXISTS", "Exists or case-fold.")
    fd = os.open(str(par / leaf), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f: f.write(data); f.flush(); os.fsync(f.fileno())


def safe_overwrite(root, rel_nfc, data, allow_win_unverified=False):
    ps = rel_nfc.split("/"); dp, leaf = ps[:-1], ps[-1]
    if os.name == "posix":
        pfd = _posix_dir_fd(root, dp, False); tmp = f".jovii-tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"; made = False
        try:
            try:
                st = os.lstat(leaf, dir_fd=pfd)
                if stat.S_ISLNK(st.st_mode) or st.st_nlink > 1: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "SYMLINK_DENIED", "Symlink/hardlink target.")
            except FileNotFoundError: pass
            tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=pfd); made = True
            with os.fdopen(tfd, "wb") as f: f.write(data); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, leaf, src_dir_fd=pfd, dst_dir_fd=pfd); made = False; return
        finally:
            if made:
                try: os.unlink(tmp, dir_fd=pfd)
                except OSError: pass
            os.close(pfd)
    if not allow_win_unverified: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "WINDOWS_WRITE_UNVERIFIED", "Windows safe write disabled until live native verification.")
    par = _win_walk(root, dp, False); full = par / leaf; tmp = par / f".jovii-tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as f: f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(str(tmp), str(full))
    finally:
        if tmp.exists():
            try: tmp.unlink()
            except OSError: pass


def _parse_yaml(txt):
    if not txt.startswith("---\n"): return {}, txt
    e = txt.find("\n---\n", 4)
    if e == -1: return {}, txt
    m = {}
    for ln in txt[4:e].splitlines():
        s = ln.strip()
        if not s or s.startswith("#"): continue
        if "!" in s.split(":")[0] or "&" in s or "*" in s: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "YAML_UNSAFE", "Unsafe YAML.")
        if ":" in s:
            k, v = s.split(":", 1); k, v = k.strip(), v.strip()
            m[k] = [x.strip().strip("\"'") for x in v[1:-1].split(",") if x.strip()] if (v.startswith("[") and v.endswith("]")) else v.strip("\"'")
    return m, txt[e + 5:]


class SafeVault:
    def __init__(self, cfg, store, dirs): self.cfg, self.store, self.dirs = cfg, store, dirs

    def _root(self, vid):
        if not self.cfg["vault"].get("enabled"): raise VaultError("ERR_VAULT_OFFLINE", "VAULT_DISABLED", "Vault disabled.")
        r = (self.cfg["vault"].get("vaults") or {}).get(vid)
        if not r or not pathlib.Path(r).is_dir(): raise VaultError("ERR_VAULT_OFFLINE", "VAULT_OFFLINE", "Vault offline.")
        return pathlib.Path(r).resolve()

    def _rule(self, vid, rel):
        lr, best, bl = rel.lower(), None, -1
        for r in self.cfg["privacy"].get("path_rules") or []:
            if r.get("vault_id", "main") == vid:
                pf = unicodedata.normalize("NFC", str(r.get("prefix_nfc", ""))).lower()
                if lr.startswith(pf) and len(pf) > bl: best, bl = r, len(pf)
        return best or {"sensitivity_floor": "unclassified", "allowed_providers": [], "host_allowed": False, "write_mode": "deny"}

    def _check_bl(self, rel):
        bl = {x.lower() for x in self.cfg["privacy"].get("obsidian_config_dirs_blacklist", [".obsidian"])} | {".obsidian"}
        if any(p.lower() in bl for p in rel.split("/")): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_DENIED", "Config dir denied.")

    def read_note(self, vid, rel_path, scope="host_only", max_c=8000, require_host=False):
        root, rel = self._root(vid), norm_rel(rel_path); self._check_bl(rel)
        raw = safe_read(root, rel); sha = hashlib.sha256(raw).hexdigest(); ym, body = _parse_yaml(raw.decode("utf-8", "replace"))
        pin = (self.cfg["privacy"].get("doc_hash_pins") or {}).get(f"{vid}:{rel}")
        if pin and pin != sha: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "DOC_HASH_PIN_MISMATCH", "Hash changed.")
        rule = self._rule(vid, rel); ps, ys = rule.get("sensitivity_floor", "unclassified"), str(ym.get("sensitivity") or "S0")
        if ys not in SENS_RANK: ys = "unclassified"
        eff = ps if SENS_RANK.get(ps, 2) >= SENS_RANK.get(ys, 2) else ys
        # H04: Deny unclassified/S2/S3/S4 on BOTH consumer host AND Gemini egress!
        if eff not in ("S0", "S1"): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "VAULT_SCOPE_DENIED", f"Blocked ({eff}).")
        if (scope == "host_only" or require_host) and not rule.get("host_allowed", False):
            raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "VAULT_SCOPE_DENIED", "Host read not allowed.")
        if scope == "egress_gemini":
            bm = self.cfg["billing"]["mode"]
            if bm == "prepay_grant": need = {"gemini", "gemini_prepay_grant"}
            elif bm == "free_only": need = {"gemini", "gemini_free"}
            else: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "VAULT_SCOPE_DENIED", "Billing paused.")
            provs = set(rule.get("allowed_providers") or [])
            if isinstance(ym.get("allowed_providers"), list): provs &= set(ym["allowed_providers"])
            if not provs.intersection(need): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "VAULT_SCOPE_DENIED", f"Egress denied for slot {bm}.")
        return {"vault_id": vid, "rel_path": rel, "content_sha256": sha, "effective_sensitivity": eff, "embeds_not_expanded": len(re.findall(r"!\[\[[^\]]+\]\]", body)), "excerpt": body[:max_c]}

    def search_notes(self, vid, query, scope="host_only", limit=5, require_host=False):
        root = self._root(vid); toks = set(re.findall(r"[a-z0-9_-]+|[\u4e00-\u9fff]{2,}", unicodedata.normalize("NFC", str(query)).lower()))
        for t in list(toks):
            for g in SYNONYMS:
                if t in g: toks |= g
        bl = {x.lower() for x in self.cfg["privacy"].get("obsidian_config_dirs_blacklist", [".obsidian"])} | {".obsidian"}
        docs, filt = [], 0
        for dp, dns, fns in os.walk(str(root), followlinks=False):
            dns[:] = [d for d in dns if not os.path.islink(os.path.join(dp, d)) and d.lower() not in bl]
            for fn in fns:
                if not fn.lower().endswith(".md"): continue
                try: docs.append(self.read_note(vid, (pathlib.Path(dp) / fn).relative_to(root).as_posix(), scope, 3000, require_host=require_host))
                except VaultError: filt += 1
        scored = []
        for d in docs:
            hay = (d["rel_path"] + " " + d["excerpt"]).lower()
            sc = sum(hay.count(t) for t in toks if t in hay)
            if sc > 0: scored.append(dict(d, score=sc, excerpt=d["excerpt"][:600]))
        scored.sort(key=lambda x: x["score"], reverse=True)
        return {"vault_state": "ready", "filtered_out_count": filt, "results": scored[:limit]}

    def propose_write(self, vid, rel_path, content, base_sha=None, reason=""):
        root, rel = self._root(vid), norm_rel(rel_path); self._check_bl(rel)
        if "_frozen-eval" in rel.lower(): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "FROZEN_EVAL_READONLY", "Read-only.")
        rule = self._rule(vid, rel)
        wm = rule.get("write_mode", "deny")
        if wm == "deny": raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_DENIED", "Write denied.")
        nm, _ = _parse_yaml(content); exists, old_b, om = False, b"", {}
        try: old_b = safe_read(root, rel); exists = True
        except VaultError as ve:
            if ve.rule_id != "PATH_MISSING": raise
        if exists:
            om, _ = _parse_yaml(old_b.decode("utf-8", "replace"))
            if any(nm.get(k) != om.get(k) for k in SEC_YAML): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "YAML_ESCALATION", "Security YAML locked.")
            if base_sha != hashlib.sha256(old_b).hexdigest(): raise VaultError("ERR_FILE_CONFLICT", "BASE_SHA_MISMATCH", "base_sha256 mismatch.")
            if wm == "draft_new_only": raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "ORIGINAL_PROTECTED", "Draft-new-only.")
        else:
            if any(k in nm for k in SEC_YAML): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "YAML_ESCALATION", "Cannot set security YAML.")
            if base_sha is not None: raise VaultError("ERR_FILE_CONFLICT", "BASE_SHA_MISMATCH", "Target absent.")
        nb = content.encode("utf-8"); nsha = hashlib.sha256(nb).hexdigest()
        if not exists and wm == "draft_new_only":
            safe_create_new(root, rel, nb, bool(self.cfg["vault"].get("allow_unverified_windows_writes", False))); return {"status": "committed", "write_mode": "draft_new_only", "rel_path": rel, "new_sha256": nsha}
        if not self.cfg["privacy"].get("oob_human_exclusivity_verified"): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "OOB_ISOLATION_UNVERIFIED", "OOB isolation unverified.")
        aid = self.store.create_approval("vault_write", f"{vid}:{rel}", nsha, content, f"Overwrite {rel} ({reason[:80]})", base_sha)
        ps, ys = rule.get("sensitivity_floor", "unclassified"), str(om.get("sensitivity") or "S0")
        eff = ps if SENS_RANK.get(ps, 2) >= SENS_RANK.get(ys if ys in SENS_RANK else "unclassified", 2) else ys
        can_host = bool(rule.get("host_allowed", False)) and eff in ("S0", "S1")
        diff_out = "".join(difflib.unified_diff(old_b.decode("utf-8", "replace").splitlines(True), content.splitlines(True)))[:1200] if can_host else None
        return {"status": "pending_oob_approval", "approval_id": aid, "rel_path": rel, "new_sha256": nsha, "diff_preview": diff_out}

    def apply_write(self, vid, rel_path, aid, exp_base, content):
        if not self.cfg["privacy"].get("oob_human_exclusivity_verified"): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "OOB_ISOLATION_UNVERIFIED", "OOB unverified.")
        root, rel = self._root(vid), norm_rel(rel_path); self._check_bl(rel)
        if "_frozen-eval" in rel.lower(): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "FROZEN_EVAL_READONLY", "Read-only.")
        wm = self._rule(vid, rel).get("write_mode", "deny")
        if wm != "oob_update": raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "PATH_DENIED", f"Write rule revoked ({wm}).")
        old_b = safe_read(root, rel)
        if exp_base != hashlib.sha256(old_b).hexdigest(): raise VaultError("ERR_FILE_CONFLICT", "BASE_SHA_MISMATCH", "File changed.")
        om, _ = _parse_yaml(old_b.decode("utf-8", "replace")); nm, _ = _parse_yaml(content)
        if any(nm.get(k) != om.get(k) for k in SEC_YAML): raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "YAML_ESCALATION", "Security YAML locked.")
        nb = content.encode("utf-8"); nsha = hashlib.sha256(nb).hexdigest()
        ok, _ = self.store.consume_approval(aid, "vault_write", f"{vid}:{rel}", nsha, exp_base)
        if not ok: raise VaultError("ERR_AUTH_OR_POLICY_DENIED", "OOB_APPROVAL_INVALID", "Invalid OOB approval.")
        bid = "bkp_" + uuid.uuid4().hex[:12]; (self.dirs["backups"] / f"{bid}.md").write_bytes(old_b)
        safe_overwrite(root, rel, nb, bool(self.cfg["vault"].get("allow_unverified_windows_writes", False)))
        return {"status": "committed", "rel_path": rel, "new_sha256": nsha, "rollback_backup_id": bid}


def lint_skill(content, max_b=4096):
    errs = []
    if not isinstance(content, str) or not content.strip(): return False, ["Empty"]
    if len(content.encode()) > max_b: errs.append(f"Exceeds {max_b} B")
    if BIDI_RE.search(content): errs.append("Bidi/zero-width char")
    for p, m in BAD_SKILL:
        if p.search(content): errs.append(m)
    for p in SECRET_RES:
        if p.search(content): errs.append("Secret pattern")
    return not errs, errs


class EvolutionEngine:
    def __init__(self, cfg, store, dirs): self.cfg, self.store, self.dirs = cfg, store, dirs

    def log_feedback(self, params, source="mcp_unverified"):
        """H09: mcp_unverified NEVER updates capability_stats or triggers rollback!"""
        oc = str(params.get("outcome") or "unknown")
        if oc not in ("accepted_as_is", "accepted_minor_edit", "accepted_major_rewrite", "rejected", "unknown"): return False, {"error": "Invalid outcome"}
        ver = 1 if source == "human_oob" else 0
        sv = str(params["skill_version"])[:96] if params.get("skill_version") else None
        hf = 1 if params.get("gate_hard_fail") is True else 0
        ck = f"{params.get('tier','L2')}|{params.get('mode','GPT_LED')}|{params.get('role','draft')}|{params.get('model_id','unknown')}"
        eid, now, upd = "ev_" + uuid.uuid4().hex[:12], utc_now(), False
        self.store.tx()
        try:
            self.store.conn.execute("INSERT INTO task_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?);", (eid, str(params.get("task_id") or ""), source, ver, str(params.get("tier") or "L2"), str(params.get("mode") or "GPT_LED"), str(params.get("role") or "draft"), str(params.get("model_id") or "unknown"), sv, oc, json.dumps(list(params.get("defect_codes") or [])[:10]), hf, now))
            if ver == 1:
                self.store.conn.execute("INSERT OR IGNORE INTO capability_stats VALUES (?,2.0,2.0,0,0,?);", (ck, now))
                if oc == "unknown": self.store.conn.execute("UPDATE capability_stats SET unknown_n=unknown_n+1,updated_at_utc=? WHERE cluster_key=?;", (now, ck))
                else:
                    sc = 0.0 if hf else OUTCOME_SC[oc]; upd = True
                    self.store.conn.execute("UPDATE capability_stats SET eff_alpha=eff_alpha+?,eff_beta=eff_beta+?,known_n=known_n+1,updated_at_utc=? WHERE cluster_key=?;", (sc, 1.0 - sc, now, ck))
            self.store.commit()
        except Exception: self.store.rollback(); raise
        rb = self._auto_rollback(sv) if (ver == 1 and sv) else None
        return True, {"event_id": eid, "source": source, "verified": bool(ver), "bayes_updated": upd, "auto_rolled_back_to": rb}

    def _auto_rollback(self, vid):
        r = self.store.conn.execute("SELECT parent_version_id FROM policy_versions WHERE version_id=? AND status='active';", (vid,)).fetchone()
        if not r or not r[0]: return None
        evs = self.store.conn.execute("SELECT outcome,gate_hard_fail FROM task_events WHERE skill_version=? AND verified=1 ORDER BY created_at_utc DESC LIMIT 5;", (vid,)).fetchall()
        trig = any(e[1] == 1 for e in evs) or (len(evs) >= 2 and evs[0][0] == "rejected" and evs[1][0] == "rejected")
        if not trig: return None
        self.store.tx()
        try:
            self.store.conn.execute("UPDATE policy_versions SET status='rolled_back' WHERE version_id=?;", (vid,))
            self.store.conn.execute("UPDATE policy_versions SET status='active',activated_at_utc=? WHERE version_id=?;", (utc_now(), r[0]))
            self.store.commit()
        except Exception: self.store.rollback(); raise
        return r[0]

    def register_baseline(self, name, content):
        ok, errs = lint_skill(content)
        if not ok: return False, {"rule_id": "SKILL_POLICY_VIOLATION", "errors": errs}
        vid, sha, now = f"{name}-v0.0.0", hashlib.sha256(content.encode()).hexdigest(), utc_now()
        self.store.tx()
        try: self.store.conn.execute("INSERT OR REPLACE INTO policy_versions VALUES (?,'E1-skill',?,?,?,'active',NULL,NULL,?,?);", (vid, name, sha, json.dumps({"content": content}), now, now)); self.store.commit()
        except Exception: self.store.rollback(); raise
        return True, {"version_id": vid}

    def propose_promote(self, name, ver_lbl, content, eval_sha=None):
        ok, errs = lint_skill(content)
        if not ok: return False, {"rule_id": "SKILL_POLICY_VIOLATION", "errors": errs}
        if not isinstance(eval_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", eval_sha): return False, {"rule_id": "EVAL_EVIDENCE_REQUIRED"}
        sha = hashlib.sha256(content.encode()).hexdigest()
        if self.store.conn.execute("SELECT 1 FROM policy_versions WHERE content_sha256=? AND status='rolled_back';", (sha,)).fetchone(): return False, {"rule_id": "ROLLED_BACK_HASH_FROZEN"}
        if not self.cfg["privacy"].get("oob_human_exclusivity_verified"): return False, {"rule_id": "OOB_ISOLATION_UNVERIFIED"}
        act = self.store.conn.execute("SELECT version_id,content_sha256 FROM policy_versions WHERE target_name=? AND status='active';", (name,)).fetchone()
        vid = f"{name}-{ver_lbl}"
        self.store.tx()
        try: self.store.conn.execute("INSERT OR REPLACE INTO policy_versions VALUES (?,'E1-skill',?,?,?,'candidate',?,?,?,NULL);", (vid, name, sha, json.dumps({"content": content}), act[0] if act else None, eval_sha, utc_now())); self.store.commit()
        except Exception: self.store.rollback(); raise
        aid = self.store.create_approval("skill_promote", vid, sha, content, f"Promote {vid}", act[1] if act else None)
        return True, {"status": "pending_oob_approval", "version_id": vid, "approval_id": aid}

    def apply_promote(self, vid, aid):
        if not self.cfg["privacy"].get("oob_human_exclusivity_verified"): return False, {"rule_id": "OOB_ISOLATION_UNVERIFIED"}
        c = self.store.conn.execute("SELECT * FROM policy_versions WHERE version_id=? AND status='candidate';", (vid,)).fetchone()
        if not c or not c["eval_manifest_sha256"]: return False, {"rule_id": "CANDIDATE_NOT_FOUND"}
        if not self.store.consume_approval(aid, "skill_promote", vid, c["content_sha256"])[0]: return False, {"rule_id": "OOB_APPROVAL_INVALID"}
        self.store.tx()
        try:
            self.store.conn.execute("UPDATE policy_versions SET status='superseded' WHERE target_name=? AND status='active';", (c["target_name"],))
            self.store.conn.execute("UPDATE policy_versions SET status='active',activated_at_utc=? WHERE version_id=?;", (utc_now(), vid))
            self.store.commit()
        except Exception: self.store.rollback(); raise
        return True, {"status": "active", "version_id": vid}


def export_bundle(src_dir, out_zip, cfg):
    src, ents, pack = pathlib.Path(src_dir).resolve(), [], []
    for p in sorted(src.rglob("*")):
        if not p.is_file() or p.is_symlink(): continue
        rel = norm_rel(p.relative_to(src).as_posix())
        if any(x in rel.lower() for x in (".obsidian/", "state.sqlite", ".wal", ".shm", ".dpapi", ".lock", "backups/", "logs/", "cache/")): continue
        raw = safe_read(src, rel); txt = raw.decode("utf-8", "replace")
        if any(r.search(txt) for r in SECRET_RES) or TAINT_ABS.search(txt): raise ValueError(f"TAINT_DETECTED:{rel}")
        ents.append({"rel_path_nfc": rel, "content_sha256": hashlib.sha256(raw).hexdigest()}); pack.append((rel, raw))
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("manifest.json", json.dumps({"schema_version": "4.1-migration", "files": ents}, indent=2))
        for rel, raw in pack: zf.writestr("files/" + rel, raw)
    return {"file_count": len(pack)}


def import_bundle(in_zip, dst_dir, source="peer", dry_run=False):
    tgt = pathlib.Path(dst_dir).resolve(); tgt.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime()); applied, conflicts = [], []
    with zipfile.ZipFile(in_zip, "r") as zf:
        for n in zf.namelist():
            if n.replace("\\", "/").startswith("/") or ".." in n.replace("\\", "/").split("/") or ":" in n: raise ValueError(f"ZIP_SLIP_DENIED:{n}")
        for e in json.loads(zf.read("manifest.json").decode()).get("files", []):
            rel = norm_rel(e["rel_path_nfc"]); raw = zf.read("files/" + rel)
            if hashlib.sha256(raw).hexdigest() != e["content_sha256"]: raise ValueError("SHA256_MISMATCH")
            txt = raw.decode("utf-8", "replace")
            if any(r.search(txt) for r in SECRET_RES) or TAINT_ABS.search(txt): raise ValueError("TAINT_DETECTED")
            exists, csha = False, None
            try: csha = hashlib.sha256(safe_read(tgt, rel)).hexdigest(); exists = True
            except VaultError as ve:
                if ve.rule_id != "PATH_MISSING": raise ValueError(f"SAFE_FS:{ve.rule_id}")
            if exists:
                if csha == e["content_sha256"]: continue
                pr = pathlib.PurePosixPath(rel); crel = str(pr.with_name(f"{pr.stem}.conflict-{source}-{ts}{pr.suffix}"))
                conflicts.append(crel)
                if not dry_run: safe_create_new(tgt, crel, raw)
            else:
                applied.append(rel)
                if not dry_run: safe_create_new(tgt, rel, raw)
    return {"applied": applied, "conflicts_preserved": conflicts}


def dispatch_vault(cfg, store, dirs, nm, a):
    sv = SafeVault(cfg, store, dirs)
    try:
        if nm == "vault_read":
            if not isinstance(a.get("vault_id"), str) or a.get("mode") not in ("search", "get"): return ("_err", -32602, "Bad vault_read args")
            sc = a.get("target_scope", "host_only")
            if sc not in ("host_only", "egress_gemini"): return ("_err", -32602, "Bad scope")
            return sv.read_note(a["vault_id"], str(a.get("rel_path") or ""), sc, require_host=True) if a["mode"] == "get" else sv.search_notes(a["vault_id"], str(a.get("query") or ""), sc, min(10, max(1, int(a.get("limit", 5)))), require_host=True)
        if nm == "vault_propose_write": return sv.propose_write(str(a["vault_id"]), str(a["rel_path"]), str(a["content"]), a.get("base_sha256"), str(a.get("change_reason") or ""))
        return sv.apply_write(str(a["vault_id"]), str(a["rel_path"]), str(a["approval_id"]), a.get("expected_base_sha256"), str(a["content"]))
    except VaultError as ve: return {"status": "blocked", "error": {"code": ve.code, "policy_rule_id": ve.rule_id, "safe_message": ve.message}}


def dispatch_evolution(cfg, store, dirs, nm, a):
    ev = EvolutionEngine(cfg, store, dirs)
    if nm == "feedback_log": ok, r = ev.log_feedback(a, "mcp_unverified"); return r if ok else {"status": "error", "error": r}
    act = a.get("action")
    if act == "lint_skill": ok, e = lint_skill(a.get("content", "")); return {"passed": ok, "errors": e}
    if act == "list_versions": return {"versions": [dict(r) for r in store.conn.execute("SELECT version_id,target_name,status,content_sha256 FROM policy_versions ORDER BY created_at_utc DESC LIMIT 20;").fetchall()]}
    if act == "propose_promote": ok, r = ev.propose_promote(str(a.get("target_name") or "s"), str(a.get("version_label") or "v0.1"), str(a.get("content") or ""), a.get("eval_manifest_sha256")); return r if ok else {"status": "blocked", "error": r}
    if act == "apply_promote": ok, r = ev.apply_promote(str(a.get("version_id") or ""), str(a.get("approval_id") or "")); return r if ok else {"status": "blocked", "error": r}
    return ("_err", -32602, "Unknown action")
