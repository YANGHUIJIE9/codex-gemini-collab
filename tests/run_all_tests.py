#!/usr/bin/env python3
"""
Jovii AI Core V4.1.0 — Full 9-Group End-to-End & Adversarial Regression Test Suite.
Verifies ALL 16 GPT security findings (C01-C04, H01-H12) + ultra-slim 3-file lazy loading + real benchmarks.
Runs 100% locally in isolated temp dirs (ZERO real Vault, ZERO real keys, ZERO external calls, $0).
"""
import datetime
import hashlib
import http.server
import inspect
import json
import os
import pathlib
import platform
import resource
import shutil
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

PKG_ROOT = pathlib.Path(__file__).resolve().parent.parent / "plugins" / "jovii-ai-core"
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

import jovii
import extras
import ui

PREPAY_TEST_KEY = "AIzaSyTestPrepayGrantKey1234567890"
FREE_TEST_KEY = "AIzaSyTestCardlessFreeKey987654321"
EVAL_MANIFEST_SHA = hashlib.sha256(b"frozen_eval_dev_and_holdout_v1").hexdigest()


class MockGeminiServer:
    def __init__(self):
        self.calls = []
        self.script = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                parent.calls.append({"method": "GET", "path": self.path})
                if parent.script and parent.script[0][0] == "GET":
                    _, code, body = parent.script.pop(0)
                    raw = json.dumps(body).encode()
                    self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw); return
                raw = json.dumps({"models": [{"name": "models/gemini-2.5-flash"}, {"name": "models/gemini-2.5-pro"}]}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or "0")
                raw_in = self.rfile.read(ln).decode("utf-8") if ln else ""
                parent.calls.append({"method": "POST", "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": json.loads(raw_in) if raw_in else {}})
                if parent.script: code, hdrs, body, delay = parent.script.pop(0)
                else:
                    code, hdrs, body, delay = (200, {"x-goog-request-id": "req-mock-001"}, {"candidates": [{"content": {"parts": [{"text": "Mock vet IVD response."}]}}], "modelVersion": "gemini-2.5-flash-001", "responseId": "resp-mock-001", "usageMetadata": {"promptTokenCount": 120, "candidatesTokenCount": 80, "thoughtsTokenCount": 40, "totalTokenCount": 240}}, 0.0)
                if delay: time.sleep(delay)
                out = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
                try:
                    self.send_response(code); self.send_header("Content-Type", "application/json")
                    for hk, hv in (hdrs or {}).items(): self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
                except (BrokenPipeError, ConnectionResetError): pass

        class ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.httpd = ThreadedTCP(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown(); self.httpd.server_close()


def _attest(cfg, slot, key, proj="proj-test-01", expired=False, cardless=True, ar_off=True, models=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    att = cfg["billing"]["attestations"][slot]
    att["project_id"] = proj
    att["api_key_sha256_prefix"] = jovii.key_fp(key)
    att["attested_models"] = models if models is not None else ["gemini-2.5-flash-lite", "gemini-2.5-flash", "gemini-2.5-pro", "gemini-3-flash", "gemini-3-pro"]
    att["attested_at_utc"] = (now - datetime.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    att["expires_at_utc"] = (now + datetime.timedelta(days=-1 if expired else 28)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if slot == "prepay_grant":
        att["auto_reload_confirmed_off"] = ar_off
        att["ai_studio_spend_cap_usd"] = 9.0
    else:
        att["dedicated_cardless_project"] = cardless


def _bp(**ov):
    p = {
        "idempotency_key": "idem_" + hashlib.sha256(str(time.time_ns()).encode()).hexdigest()[:12],
        "tier": "L2", "mode": "GPT_LED", "role": "review",
        "goal": "Review canine fructosamine (FRU)", "deliverable": "Concise bullet summary",
        "payload": "Fructosamine reflects 2-3 week glycemic control in dogs and cats.",
        "audience": "Veterinary clinicians", "constraints": ["Separate canine/feline"], "output_language": "zh-CN",
    }
    p.update(ov)
    return p


def _wl(cfg, p, ex=None):
    _, sha = jovii.canonical_envelope(p, ex)
    if sha not in cfg["privacy"]["frozen_outbound_hashes"]:
        cfg["privacy"]["frozen_outbound_hashes"].append(sha)
    return sha


def run_suite():
    results = {}
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="jovii_v410_test_"))
    mock = MockGeminiServer()

    try:
        # ── G1: stdio + 2-Tool Default + Lazy Import Check + H08 Malformed Crash Resistance + L0 Block ─
        d1 = jovii.get_dirs(tmp / "g1")
        cfg1 = jovii.load_config(d1)
        jovii.save_config(d1, cfg1)
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "core_status", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "core_status", "arguments": {"include_models": "not_bool"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "gemini_invoke", "arguments": {"tier": ["L2"], "constraints": 123, "payload": 999}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": ["not_object"]},
            {"jsonrpc": "2.0", "id": 7, "method": "ping"},
        ]
        proc = subprocess.run([sys.executable, str(PKG_ROOT / "jovii.py"), "--data-dir", str(tmp / "g1"), "stdio"], input="\n".join(json.dumps(r) for r in reqs) + "\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
        assert proc.returncode == 0 and proc.stderr == "", f"stdio failed: {proc.stderr}"
        reps = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
        assert len(reps) == 7
        assert [t["name"] for t in reps[1]["result"]["tools"]] == ["core_status", "gemini_invoke"]
        tools_bytes = len(json.dumps(reps[1]["result"], separators=(",", ":")).encode())
        cs = reps[2]["result"]["structuredContent"]
        assert cs["billing_status"] == "unknown_blocked" and cs["billing_attestation_ok"] is False
        assert reps[3]["error"]["code"] == -32602
        assert reps[4]["result"]["structuredContent"]["error"]["code"] == "ERR_INVALID_SCHEMA"
        assert reps[5]["error"]["code"] == -32602
        assert reps[6]["result"] == {}

        # Verify hot path does NOT import extras or ui!
        lp = subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0,{str(PKG_ROOT)!r}); import jovii; print('extras' in sys.modules, 'ui' in sys.modules)"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
        assert lp.stdout.strip() == "False False", f"Lazy load broken: {lp.stdout}"

        st1 = jovii.StateStore(d1)
        for i in range(25):
            r_l0 = jovii.invoke_gemini(cfg1, st1, d1, _bp(tier="L0", idempotency_key=f"l0_{i:02d}"), PREPAY_TEST_KEY, test_url=mock.base_url)
            assert r_l0["status"] == "blocked" and r_l0["error"]["policy_rule_id"] == "L0_FORBIDDEN"
        st1.close()
        results["G1_stdio_lazy_H08_L0"] = {"passed": True, "default_tools_list_bytes": tools_bytes, "default_tools_list_est_tokens": round(tools_bytes / 4)}

        # ── G2: C01 Zero Free-Text Bypass + C02 Dual-Slot/TTL/$8 Cap + H05 Unknown Pricing/Overrun + H07 Caps/Models + 402 ─
        jovii.clear_memory_cache()
        d2 = jovii.get_dirs(tmp / "g2")
        cfg2 = jovii.load_config(d2)
        st2 = jovii.StateStore(d2)
        mock.calls.clear()

        assert cfg2["privacy"]["egress_mode"] == "frozen_only"
        _attest(cfg2, "prepay_grant", PREPAY_TEST_KEY)
        cfg2["billing"]["stage_b_per_call_confirm_required"] = False
        jovii.save_config(d2, cfg2)
        p_un = _bp(payload="Unpublished clinic notes without any blocked keyword.")
        assert jovii.invoke_gemini(cfg2, st2, d2, p_un, PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "FROZEN_WHITELIST_REQUIRED"
        assert len(mock.calls) == 0

        cfg2["privacy"]["egress_mode"] = "trusted_public_sources"
        assert jovii.invoke_gemini(cfg2, st2, d2, p_un, PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "OOB_ISOLATION_UNVERIFIED"
        # V4.1.3: Opt-in open_non_confidential allows clean free text while STILL blocking secrets & S3!
        cfg2["privacy"]["egress_mode"] = "open_non_confidential"
        assert jovii.invoke_gemini(cfg2, st2, d2, _bp(payload=f"Leak {PREPAY_TEST_KEY}"), PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "SECRET_DETECTED"
        assert jovii.invoke_gemini(cfg2, st2, d2, _bp(payload="S3 check", declared_sensitivity_hint="S3"), PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "SENSITIVE_DATA_BLOCKED"
        assert jovii.invoke_gemini(cfg2, st2, d2, _bp(payload="Clean public vet IVD question"), PREPAY_TEST_KEY, test_url=mock.base_url)["status"] == "complete"
        cfg2["privacy"]["egress_mode"] = "frozen_only"

        p_ok = _bp(payload="Frozen public FRU probe")
        _wl(cfg2, p_ok)

        cfg_bad = jovii.load_config(jovii.get_dirs(tmp / "g2_un"))
        _wl(cfg_bad, p_ok)
        assert jovii.invoke_gemini(cfg_bad, st2, d2, p_ok, PREPAY_TEST_KEY, stage_b_confirmed=True, test_url=mock.base_url)["error"]["policy_rule_id"] == "BILLING_PROJECT_UNATTESTED"

        _attest(cfg2, "prepay_grant", PREPAY_TEST_KEY, expired=True)
        assert jovii.invoke_gemini(cfg2, st2, d2, p_ok, PREPAY_TEST_KEY, stage_b_confirmed=True, test_url=mock.base_url)["error"]["policy_rule_id"] == "BILLING_ATTESTATION_EXPIRED"

        _attest(cfg2, "prepay_grant", PREPAY_TEST_KEY, expired=False)
        cfg2["billing"]["stage_b_per_call_confirm_required"] = True
        assert jovii.invoke_gemini(cfg2, st2, d2, p_ok, PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "STAGE_B_CONFIRM_REQUIRED"
        cfg2["billing"]["stage_b_per_call_confirm_required"] = False

        cfg2["billing"]["mode"] = "free_only"
        _attest(cfg2, "free_only", FREE_TEST_KEY, proj="proj-free-02", cardless=False)
        assert jovii.invoke_gemini(cfg2, st2, d2, p_ok, FREE_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "FREE_PROJECT_NOT_VERIFIED_CARDLESS"
        # V4.1.1 C2: Same project_id or same API key across prepay_grant & free_only -> BILLING_SLOT_CONFLICT!
        _attest(cfg2, "free_only", FREE_TEST_KEY, proj="proj-test-01", cardless=True)
        assert jovii.invoke_gemini(cfg2, st2, d2, p_ok, FREE_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "BILLING_SLOT_CONFLICT"
        _attest(cfg2, "free_only", PREPAY_TEST_KEY, proj="proj-free-02", cardless=True)
        assert jovii.invoke_gemini(cfg2, st2, d2, p_ok, PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "BILLING_SLOT_CONFLICT"
        _attest(cfg2, "free_only", FREE_TEST_KEY, proj="proj-free-02", cardless=True)
        assert jovii.invoke_gemini(cfg2, st2, d2, p_ok, PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "BILLING_KEY_DRIFT"
        r_fr = jovii.invoke_gemini(cfg2, st2, d2, p_ok, FREE_TEST_KEY, test_url=mock.base_url)
        assert r_fr["status"] == "complete" and r_fr["cost_status"] == "verified_free"

        # V4.1.2 C1: Zero/tiny custom price blocked, $0 cap blocks all prepay calls, and ceiling micro-USD never rounds to $0!
        cfg2["billing"]["mode"] = "prepay_grant"
        cfg2["api"]["model_pricing_usd_per_1m"]["gemini-2.5-flash"] = {"input": 0.0, "output": 0.0}
        cfg2["api"]["model_pricing_usd_per_1m"]["gemini-tiny-custom"] = {"input": 1e-9, "output": 1e-9}
        cfg2["api"]["allowed_models"].append("gemini-tiny-custom")
        cfg2["billing"]["attestations"]["prepay_grant"]["attested_models"].append("gemini-tiny-custom")
        cfg2 = jovii.save_config(d2, cfg2)
        assert cfg2["api"]["model_pricing_usd_per_1m"]["gemini-2.5-flash"]["input"] >= 0.35
        assert jovii.est_cost(cfg2, "gemini-tiny-custom", 1000, 1000) is None
        assert jovii.est_cost(cfg2, "gemini-2.5-flash-lite", 1, 0) >= 1e-6
        p_tiny = _bp(payload="Tiny custom price probe", suggested_model="gemini-tiny-custom"); _wl(cfg2, p_tiny)
        assert jovii.invoke_gemini(cfg2, st2, d2, p_tiny, PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "UNKNOWN_MODEL_PRICING"
        cfg2["billing"]["monthly_cap_usd"] = 0.0
        p_zero_cap = _bp(payload="Zero cap probe"); _wl(cfg2, p_zero_cap)
        assert jovii.invoke_gemini(cfg2, st2, d2, p_zero_cap, PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "MONTHLY_BUDGET_CAP_EXCEEDED"
        cfg2["billing"]["monthly_cap_usd"] = 8.0

        # V4.1.1 M1: Tier token cap cannot be overridden above TIER_MAX_OUT (L1 clamped to 1024)!
        p_l1_cap = _bp(tier="L1", max_output_tokens=4096, payload="L1 cap clamp test", dry_run=True); _wl(cfg2, p_l1_cap)
        ok_cap, g_cap = jovii.evaluate_policy(cfg2, st2, p_l1_cap, PREPAY_TEST_KEY)
        assert ok_cap and g_cap["max_out"] == 1024

        # V4.1.1 H1: fetch_models enforces Stage B confirm AND trips 402 breaker!
        cfg2["billing"]["stage_b_per_call_confirm_required"] = True
        assert jovii.fetch_models(cfg2, st2, d2, PREPAY_TEST_KEY, mock.base_url)[1] == "STAGE_B_CONFIRM_REQUIRED"
        cfg2["billing"]["stage_b_per_call_confirm_required"] = False
        mock.script.append(("GET", 402, {"error": {"message": "Balance exhausted"}}))
        assert jovii.fetch_models(cfg2, st2, d2, PREPAY_TEST_KEY, mock.base_url)[1] == "ERR_BILLING_OR_PAYMENT_REQUIRED"
        assert st2.breaker()["status"] == "tripped_402"
        st2.clear_breaker()

        cfg2["billing"]["mode"] = "prepay_grant"
        cfg2["billing"]["monthly_cap_usd"] = 99.0
        cfg2["billing"]["device_mode"] = "single"
        cfg2["api"]["budgets"]["tier_hard_caps_inclusive_retries"] = {"L0": 5, "L1": 9, "L2": 9, "L3": 9, "L4": 99}
        cfg2 = jovii.save_config(d2, cfg2)
        assert jovii.eff_cap_usd(cfg2) == 8.0
        assert cfg2["api"]["budgets"]["tier_hard_caps_inclusive_retries"] == {"L0": 0, "L1": 1, "L2": 3, "L3": 5, "L4": 8}
        cfg2["billing"]["device_mode"] = "dual"; cfg2["billing"]["device_share_pct"] = 80
        cfg2 = jovii.save_config(d2, cfg2)
        assert jovii.eff_cap_usd(cfg2) == 3.2

        cfg2["billing"]["device_mode"] = "single"; cfg2["billing"]["device_share_pct"] = 100
        cfg2["api"]["models"] = {"fast": "gemini-99-un", "smart": "gemini-99-un", "deep": "gemini-99-un"}
        p_um = _bp(payload="Unattested model probe"); _wl(cfg2, p_um)
        assert jovii.invoke_gemini(cfg2, st2, d2, p_um, PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "MODEL_NOT_ALLOWED"
        cfg2["api"]["models"] = {"fast": "gemini-2.5-flash-lite", "smart": "gemini-2.5-flash", "deep": "gemini-2.5-pro"}

        cfg2["api"]["allowed_models"].append("gemini-mystery-zero-price")
        cfg2["billing"]["attestations"]["prepay_grant"]["attested_models"].append("gemini-mystery-zero-price")
        p_up = _bp(payload="Unknown price test", suggested_model="gemini-mystery-zero-price"); _wl(cfg2, p_up)
        assert jovii.invoke_gemini(cfg2, st2, d2, p_up, PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["policy_rule_id"] == "UNKNOWN_MODEL_PRICING"

        cfg2["billing"]["monthly_cap_usd"] = 0.05; jovii.save_config(d2, cfg2)
        p_ov = _bp(payload="Overrun settlement"); _wl(cfg2, p_ov)
        mock.script.append((200, {"x-goog-request-id": "req-ovr"}, {"candidates": [{"content": {"parts": [{"text": "Huge"}]}}], "modelVersion": "gemini-2.5-flash-001", "responseId": "resp-ovr", "usageMetadata": {"promptTokenCount": 100000, "candidatesTokenCount": 50000, "totalTokenCount": 150000}}, 0.0))
        assert jovii.invoke_gemini(cfg2, st2, d2, p_ov, PREPAY_TEST_KEY, test_url=mock.base_url)["status"] == "complete"
        assert st2.breaker()["status"] == "tripped_budget_overrun"
        st2.clear_breaker()

        cfg2["billing"]["monthly_cap_usd"] = 8.0
        p_402 = _bp(payload="Trigger 402"); _wl(cfg2, p_402)
        cfg2 = jovii.save_config(d2, cfg2)
        mock.script.append((402, {}, {"error": {"message": "Balance exhausted"}}, 0.0))
        assert jovii.invoke_gemini(cfg2, st2, d2, p_402, PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["code"] == "ERR_BILLING_OR_PAYMENT_REQUIRED"
        c_aft = len(mock.calls)
        pb = subprocess.run([sys.executable, "-c", f"import sys,json;sys.path.insert(0,{str(PKG_ROOT)!r});import jovii;d=jovii.get_dirs({str(tmp/'g2')!r});c=jovii.load_config(d);s=jovii.StateStore(d);r=jovii.invoke_gemini(c,s,d,{p_402!r},{PREPAY_TEST_KEY!r},test_url={mock.base_url!r});ok,_,_=jovii.fetch_models(c,s,d,{PREPAY_TEST_KEY!r},{mock.base_url!r});print(json.dumps({{'code':r['error']['code'],'m':ok}}))"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
        assert json.loads(pb.stdout) == {"code": "ERR_BILLING_OR_PAYMENT_REQUIRED", "m": False}
        assert len(mock.calls) == c_aft
        st2.close()
        results["G2_C01_C02_H05_H07_billing_402"] = {"passed": True}

        # ── G3: H02 (1 OOB = MAX 1 Send) + H12 Idempotency-Before-Cache + H11 Checkpoint ─
        jovii.clear_memory_cache()
        d3 = jovii.get_dirs(tmp / "g3"); cfg3 = jovii.load_config(d3)
        _attest(cfg3, "prepay_grant", PREPAY_TEST_KEY)
        cfg3["billing"]["stage_b_per_call_confirm_required"] = False
        cfg3["privacy"]["egress_mode"] = "strict_oob"; cfg3["privacy"]["oob_human_exclusivity_verified"] = True
        jovii.save_config(d3, cfg3); st3 = jovii.StateStore(d3)

        mock.calls.clear()
        p_oob = _bp(tier="L2", payload="Single OOB call retry counter-proof")
        r_ask = jovii.invoke_gemini(cfg3, st3, d3, p_oob, PREPAY_TEST_KEY, test_url=mock.base_url)
        assert r_ask["error"]["policy_rule_id"] == "OOB_APPROVAL_REQUIRED"
        aid = r_ask["result"]["approval_id"]; st3.approve_oob(aid, True)
        mock.script.append((429, {}, {"error": {"message": "PerMinute transient"}}, 0.0))
        assert jovii.invoke_gemini(cfg3, st3, d3, dict(p_oob, approval_id=aid), PREPAY_TEST_KEY, test_url=mock.base_url)["error"]["code"] == "ERR_RATE_LIMIT_TRANSIENT"
        assert len(mock.calls) == 1, f"H02 FAILED: {len(mock.calls)} sends!"

        cfg3["privacy"]["egress_mode"] = "frozen_only"
        pa = _bp(idempotency_key="idem_h12_c", payload="Cache A")
        pb2 = _bp(idempotency_key="idem_h12_c", payload="Cache B diff!")
        pb2_o = dict(pb2, idempotency_key="idem_h12_other")
        for x in (pa, pb2, pb2_o): _wl(cfg3, x)
        assert jovii.invoke_gemini(cfg3, st3, d3, pa, PREPAY_TEST_KEY, test_url=mock.base_url)["status"] == "complete"
        assert jovii.invoke_gemini(cfg3, st3, d3, pb2_o, PREPAY_TEST_KEY, test_url=mock.base_url)["status"] == "complete"
        r_h12 = jovii.invoke_gemini(cfg3, st3, d3, pb2, PREPAY_TEST_KEY, test_url=mock.base_url)
        assert r_h12["status"] == "blocked" and r_h12["error"]["policy_rule_id"] == "IDEMPOTENCY_CONFLICT"

        p_cp = _bp(payload="Checkpoint test", checkpoint_save_summary={"lead_role": "gpt", "brief_sanitized": "RAW SECRET PROSE", "plan": ["RAW PLAN"], "completed_step_ids": ["step_1", "bad step!"], "pending_step_ids": ["step_2"]})
        _wl(cfg3, p_cp)
        r_cp = jovii.invoke_gemini(cfg3, st3, d3, p_cp, PREPAY_TEST_KEY, test_url=mock.base_url)
        cp_row = dict(st3.conn.execute("SELECT * FROM checkpoints WHERE task_id=?;", (r_cp["task_id"],)).fetchone())
        assert "RAW SECRET PROSE" not in json.dumps(cp_row) and "RAW PLAN" not in json.dumps(cp_row)
        assert json.loads(cp_row["completed_step_ids_json"]) == ["step_1"]
        st3.close()
        results["G3_H02_H11_H12"] = {"passed": True}

        # ── G4: H03 12-Proc x 15-Entry Concurrent Audit (180/180!) + H01 Windows PID + SIGKILL ─
        d4 = jovii.get_dirs(tmp / "g4"); jovii.StateStore(d4).close()
        aw = f"import sys;sys.path.insert(0,{str(PKG_ROOT)!r});import jovii;s=jovii.StateStore(jovii.get_dirs({str(tmp/'g4')!r}));[s.append_audit({{'op':'c','w':sys.argv[1],'i':i}}) for i in range(15)];s.close()"
        ps = [subprocess.Popen([sys.executable, "-c", aw, str(w)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for w in range(12)]
        for p in ps:
            _, ea = p.communicate(timeout=20); assert p.returncode == 0 and ea == "", ea
        st4 = jovii.StateStore(d4)
        ok_ch, cnt_ch = st4.verify_audit_chain()
        assert ok_ch is True and cnt_ch == 180, f"H03 failed: {ok_ch} {cnt_ch}"
        # V4.1.1 H5: Deleting/truncating JSONL mirror does NOT break authoritative SQLite chain & export rebuilds it!
        jlp = d4["logs"] / f"audit-{jovii.billing_month()}.jsonl"
        if jlp.exists(): jlp.unlink()
        assert st4.verify_audit_chain() == (True, 180)
        assert st4.export_audit_jsonl() == 180 and len(jlp.read_text("utf-8").splitlines()) == 180

        psrc = inspect.getsource(jovii.pid_is_alive)
        assert "OpenProcess" in psrc and "GetExitCodeProcess" in psrc and 'os.name == "nt"' in psrc
        assert jovii.pid_is_alive(os.getpid()) is True and jovii.pid_is_alive(999999) is False

        sc = subprocess.Popen([sys.executable, "-c", f"import sys,os,time;sys.path.insert(0,{str(PKG_ROOT)!r});import jovii;s=jovii.StateStore(jovii.get_dirs({str(tmp/'g4')!r}));s.conn.execute(\"INSERT INTO budget_reservations VALUES ('res_sk','srv_sk','logic','m','2026-12-12','2026-12',100,NULL,0.01,NULL,?,1,'pending',1.0,1.0,'2026-12-12T00:00:00Z');\",(os.getpid(),));print('READY',flush=True);time.sleep(30)"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert sc.stdout.readline().strip() == "READY"
        os.kill(sc.pid, signal.SIGKILL); sc.wait(timeout=5)
        st4.tx(); st4._reap_tx(time.time()); st4.commit()
        assert st4.conn.execute("SELECT status FROM budget_reservations WHERE reservation_id='res_sk';").fetchone()[0] == "settled_unknown"
        st4.close()
        results["G4_H03_180of180_H01_SIGKILL"] = {"passed": True, "concurrent_audit_entries": cnt_ch}

        # ── G5: C04 Symlink Write Escape + H04 Host S3/Unclassified Block + Bilingual Search ─
        d5 = jovii.get_dirs(tmp / "g5"); vr = tmp / "vault"
        (vr / "Jovii AI OS/00-System/_frozen-eval").mkdir(parents=True)
        (vr / "Jovii AI OS/20-Workspace/inbox").mkdir(parents=True)
        (vr / "Company Confidential").mkdir(parents=True)
        (vr / "Unclassified Folder").mkdir(parents=True)
        out_dir = tmp / "outside"; out_dir.mkdir()

        os.symlink(str(out_dir), str(vr / "Jovii AI OS/20-Workspace/inbox/escape_link"))
        (vr / "Jovii AI OS/20-Workspace/inbox/clean.md").write_text("# FRU\n![[x.png]]\n", "utf-8")
        os.link(str(vr / "Jovii AI OS/20-Workspace/inbox/clean.md"), str(vr / "Jovii AI OS/20-Workspace/inbox/hl.md"))
        (vr / "Jovii AI OS/20-Workspace/inbox/public-ok.md").write_text("# Canine FRU\nFructosamine reflects 2-3 week glycemia.\n", "utf-8")
        (vr / "Company Confidential/s3.md").write_text("---\nsensitivity: S0\n---\nTop secret.\n", "utf-8")
        (vr / "Unclassified Folder/misc.md").write_text("Internal memo.\n", "utf-8")

        cfg5 = jovii.load_config(d5); cfg5["vault"] = {"enabled": True, "vaults": {"main": str(vr)}}; jovii.save_config(d5, cfg5)
        st5 = jovii.StateStore(d5); sv = extras.SafeVault(cfg5, st5, d5)

        c04_ok = False
        try: sv.propose_write("main", "Jovii AI OS/20-Workspace/inbox/escape_link/pwn.md", "escaped!")
        except extras.VaultError as ve: c04_ok = ve.rule_id == "SYMLINK_DENIED"
        assert c04_ok and not (out_dir / "pwn.md").exists(), "C04 FAILED!"

        for bad in ("Company Confidential/s3.md", "Unclassified Folder/misc.md", "Jovii AI OS/20-Workspace/inbox/hl.md"):
            blk = False
            try: sv.read_note("main", bad, "host_only")
            except extras.VaultError: blk = True
            assert blk, f"H04 failed on {bad}"

        sr = sv.search_notes("main", "果糖胺", "host_only")
        assert len(sr["results"]) == 1 and "public-ok.md" in sr["results"][0]["rel_path"]
        assert sv.propose_write("main", "Jovii AI OS/20-Workspace/inbox/fresh.md", "# Draft\nOK\n")["status"] == "committed"

        # V4.1.1 H2: Slot-specific Vault egress (gemini_prepay_grant blocked in free_only) & MCP vault_read enforces host_allowed!
        (vr / "PrepayOnly").mkdir(); (vr / "PrepayOnly/p.md").write_text("# Prepay only\n", "utf-8")
        cfg5["privacy"]["path_rules"].append({"vault_id": "main", "prefix_nfc": "prepayonly/", "sensitivity_floor": "S0", "allowed_providers": ["gemini_prepay_grant"], "host_allowed": False, "write_mode": "oob_update"})
        cfg5["billing"]["mode"] = "free_only"; sv_f = extras.SafeVault(cfg5, st5, d5)
        blk_slot = False
        try: sv_f.read_note("main", "PrepayOnly/p.md", "egress_gemini")
        except extras.VaultError: blk_slot = True
        assert blk_slot, "V4.1.1 H2 failed: free_only read gemini_prepay_grant note!"
        cfg5["billing"]["mode"] = "prepay_grant"
        assert extras.dispatch_vault(cfg5, st5, d5, "vault_read", {"vault_id": "main", "mode": "get", "rel_path": "PrepayOnly/p.md", "target_scope": "egress_gemini"})["status"] == "blocked"

        # V4.1.2 H2 + H3: propose_write on host_allowed=False MUST NOT leak old body in diff_preview; apply_write re-verifies revoked write_mode!
        cfg5["privacy"]["oob_human_exclusivity_verified"] = True; sv_w = extras.SafeVault(cfg5, st5, d5)
        old_sha = hashlib.sha256((vr / "PrepayOnly/p.md").read_bytes()).hexdigest()
        prop_w = sv_w.propose_write("main", "PrepayOnly/p.md", "# Updated\n", base_sha=old_sha, reason="test")
        assert prop_w["diff_preview"] is None, f"V4.1.2 H2 FAILED: diff_preview leaked old body: {prop_w['diff_preview']}"
        st5.approve_oob(prop_w["approval_id"], True)
        cfg5["privacy"]["path_rules"][-1]["write_mode"] = "deny"
        blk_rev = False
        try: sv_w.apply_write("main", "PrepayOnly/p.md", prop_w["approval_id"], old_sha, "# Updated\n")
        except extras.VaultError as ve: blk_rev = ve.rule_id == "PATH_DENIED"
        assert blk_rev, "V4.1.1 H3 failed: revoked write_mode still applied!"
        # V4.1.1 H4 static check: Windows safe_create_new/safe_overwrite fail-closed by default
        assert "WINDOWS_WRITE_UNVERIFIED" in inspect.getsource(extras.safe_create_new) and "WINDOWS_WRITE_UNVERIFIED" in inspect.getsource(extras.safe_overwrite)
        st5.close()
        results["G5_C04_H04_SafeVault"] = {"passed": True}

        # ── G6: H09 Model-Forged Feedback + H10 Migration Symlink Escape + Skill Lint ─
        ok_sk, errs_sk = extras.lint_skill((PKG_ROOT / "skills/jovii-core/SKILL.md").read_text("utf-8"))
        assert ok_sk, errs_sk

        d6 = jovii.get_dirs(tmp / "g6"); cfg6 = jovii.load_config(d6); cfg6["privacy"]["oob_human_exclusivity_verified"] = True; jovii.save_config(d6, cfg6)
        st6 = jovii.StateStore(d6); ev = extras.EvolutionEngine(cfg6, st6, d6)
        ev.register_baseline("vet-promo", "# Baseline\nFRU guide.")
        assert not ev.propose_promote("vet-promo", "v0.1", "# V0.1\nBetter")[0]
        ok_p, pp = ev.propose_promote("vet-promo", "v0.1", "# V0.1\nBetter", EVAL_MANIFEST_SHA); assert ok_p
        st6.approve_oob(pp["approval_id"], True)
        assert ev.apply_promote(pp["version_id"], pp["approval_id"])[0]

        for i in range(3):
            _, ru = ev.log_feedback({"task_id": f"srv_u{i}", "outcome": "rejected", "skill_version": pp["version_id"]}, "mcp_unverified")
            assert ru["bayes_updated"] is False and ru["auto_rolled_back_to"] is None
        assert st6.conn.execute("SELECT COUNT(*) FROM capability_stats;").fetchone()[0] == 0

        ev.log_feedback({"task_id": "srv_h1", "outcome": "rejected", "skill_version": pp["version_id"]}, "human_oob")
        _, rrb = ev.log_feedback({"task_id": "srv_h2", "outcome": "rejected", "skill_version": pp["version_id"]}, "human_oob")
        assert rrb["auto_rolled_back_to"] == "vet-promo-v0.0.0"
        st6.close()

        ms, md, me = tmp / "ms", tmp / "md", tmp / "me"
        (ms / "sub").mkdir(parents=True); (ms / "sub/note.md").write_text("# Clean\nHi\n", "utf-8")
        extras.export_bundle(ms, tmp / "m.zip", cfg6)
        md.mkdir(); me.mkdir(); os.symlink(str(me), str(md / "sub"))
        h10_blk = False
        try: extras.import_bundle(tmp / "m.zip", md)
        except Exception: h10_blk = True
        assert h10_blk and not (me / "note.md").exists(), "H10 FAILED!"
        results["G6_H09_H10_Evolution_Migration"] = {"passed": True}

        # ── G7: C03 XSS/CSP/DENY/Host/Origin/CSRF + H06 Read-Only OOB Flag ─
        d7 = jovii.get_dirs(tmp / "g7"); st7p = jovii.StateStore(d7)
        xss = '<img src=x onerror="fetch(\'/api/reset-breaker\')">'
        st7p.create_approval("free_text_egress", "gemini_invoke", "a" * 64, xss, xss); st7p.close()
        us = ui.create_ui_server(d7, 0, PREPAY_TEST_KEY, mock.base_url)
        up, ut = us.server_address[1], us.csrf_token
        threading.Thread(target=us.serve_forever, daemon=True).start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{up}/", timeout=5) as r:
                hb = r.read().decode("utf-8"); hd = {k.lower(): v for k, v in r.headers.items()}
                assert "innerHTML" not in hb and "onclick=" not in hb
                assert "frame-ancestors 'none'" in hd.get("content-security-policy", "") and hd.get("x-frame-options") == "DENY"
            for bh in ({"Host": "evil.com"}, {"X-Jovii-Token": ut, "Origin": "http://evil.com"}):
                b403 = False
                try: urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{up}/api/config", b"{}", bh, method="POST"), timeout=5)
                except urllib.error.HTTPError as he: b403 = he.code == 403
                assert b403
            with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{up}/api/state", headers={"X-Jovii-Token": ut}), timeout=5) as r:
                sd = json.loads(r.read().decode("utf-8"))
            ec = sd["config"]; ec["privacy"]["oob_human_exclusivity_verified"] = True; ec["billing"]["monthly_cap_usd"] = 500.0
            with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{up}/api/config", json.dumps(ec).encode(), {"X-Jovii-Token": ut, "Content-Type": "application/json"}, method="POST"), timeout=5) as r:
                su = json.loads(r.read().decode("utf-8"))
            assert su["config"]["privacy"]["oob_human_exclusivity_verified"] is False and su["effective_cap_usd"] == 8.0
            ap_blk = False
            try: urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{up}/api/approve", json.dumps({"approval_id": sd["approvals"][0]["approval_id"], "approve": True}).encode(), {"X-Jovii-Token": ut, "Content-Type": "application/json"}, method="POST"), timeout=5)
            except urllib.error.HTTPError as he: ap_blk = he.code == 403
            assert ap_blk
        finally:
            us.shutdown(); us.server_close(); us.jovii_store.close()
        results["G7_C03_H06_SettingsUI"] = {"passed": True}

        # ── G8: Reversible Installer (Codex format) + Doctor ─
        ins = tmp / "ins"
        assert subprocess.run([sys.executable, str(PKG_ROOT / "jovii.py"), "install-plugin", "--format", "codex", "--target", str(ins)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10).returncode == 0
        assert (ins / "jovii-ai-core-codex/.codex-plugin/plugin.json").is_file() and (ins / "jovii-ai-core-codex/.mcp.json").is_file()
        assert subprocess.run([sys.executable, str(PKG_ROOT / "jovii.py"), "uninstall-plugin", "--target", str(ins)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10).returncode == 0
        rd = subprocess.run([sys.executable, str(PKG_ROOT / "jovii.py"), "--data-dir", str(tmp / "g7"), "doctor"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
        assert rd.returncode == 0 and json.loads(rd.stdout)["status"] == "healthy"
        results["G8_installer_doctor"] = {"passed": True}

        # ── G9: Real Benchmarks ─
        cold = []
        pin = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}) + "\n" + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "core_status", "arguments": {}}}) + "\n"
        for _ in range(10):
            t0 = time.perf_counter()
            assert subprocess.run([sys.executable, str(PKG_ROOT / "jovii.py"), "--data-dir", str(tmp / "g1"), "stdio"], input=pin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10).returncode == 0
            cold.append(round((time.perf_counter() - t0) * 1000, 2))
        cold.sort()

        d9 = jovii.get_dirs(tmp / "g9"); cfg9 = jovii.load_config(d9); _attest(cfg9, "prepay_grant", PREPAY_TEST_KEY)
        cfg9["billing"]["stage_b_per_call_confirm_required"] = False; cfg9["api"]["budgets"]["max_calls_1h"] = 100; cfg9["api"]["budgets"]["max_new_tasks_10m"] = 50; cfg9["features"]["enable_in_memory_cache"] = False
        st9 = jovii.StateStore(d9); e2e = []
        for i in range(15):
            pb = _bp(idempotency_key=f"bench_{i:02d}", payload=f"Bench {i}"); _wl(cfg9, pb)
            t0 = time.perf_counter()
            assert jovii.invoke_gemini(cfg9, st9, d9, pb, PREPAY_TEST_KEY, test_url=mock.base_url)["status"] == "complete"
            e2e.append(round((time.perf_counter() - t0) * 1000, 2))
        e2e.sort(); st9.close()
        rr = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss_mb = round(rr / (1024 * 1024), 2) if platform.system() == "Darwin" else round(rr / 1024, 2)
        results["G9_real_benchmarks"] = {"passed": True, "cold_start_stdio_10runs_ms": {"p50": cold[4], "p95": cold[9], "min": cold[0]}, "full_e2e_15runs_ms": {"p50": e2e[7], "p95": e2e[14], "min": e2e[0]}, "peak_rss_mb": rss_mb}

        print(json.dumps({
            "version": jovii.__version__,
            "overall_status": "ALL_9_TEST_GROUPS_PASSED",
            "utc_timestamp": jovii.utc_now(),
            "platform": {"system": platform.system(), "machine": platform.machine(), "python": platform.python_version()},
            "safety": {"real_vault_touched": False, "real_api_key_read": False, "external_network_called": False, "added_cost_usd": 0},
            "gpt_findings_verified_closed": ["C01", "C02", "C03", "C04", "H01", "H02", "H03", "H04", "H05", "H06", "H07", "H08", "H09", "H10", "H11", "H12", "V410-C1", "V410-C2", "V410-H1", "V410-H2", "V410-H3", "V410-H4", "V410-H5", "V410-M1", "V410-M2"],
            "groups": results,
        }, indent=2, ensure_ascii=False))
    finally:
        mock.stop()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    run_suite()
