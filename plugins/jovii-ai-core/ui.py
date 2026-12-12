"""
Jovii AI Core V4.1.0 — Lazy-Loaded Ephemeral Local Settings UI (127.0.0.1 only).
Zero innerHTML, zero inline onclick, per-request CSP nonce + DENY iframe + Host/Origin/CSRF guard (C03),
separated Prepay/Free credential slots (C02), read-only OOB isolation flag (H06).
"""
import datetime, http.server, json, secrets, socketserver, threading, urllib.parse, webbrowser
from jovii import StateStore, __version__, delete_key, eff_cap_usd, fetch_models, key_fp, load_config, load_key, save_config, store_key, validate_attestation

HTML = """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Jovii AI Core V4.1 设置中心</title>
<style nonce="__N__">
:root{--bg:#0f172a;--c:#1e293b;--b:#334155;--t:#f1f5f9;--m:#94a3b8;--a:#38bdf8;--ok:#22c55e;--bad:#ef4444}
*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}
body{margin:0;background:var(--bg);color:var(--t);padding:20px;line-height:1.45}.w{max-width:900px;margin:0 auto}
header{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:16px}
h1{margin:0;font-size:20px}.s{color:var(--m);font-size:12px}.g{display:grid;grid-template-columns:repeat(auto-fit,minmax(390px,1fr));gap:14px}
.k{background:var(--c);border:1px solid var(--b);border-radius:10px;padding:16px}.k h2{margin:0 0 10px;font-size:15px;color:var(--a)}
label{display:block;font-size:12px;color:var(--m);margin:8px 0 3px}input,select,textarea{width:100%;padding:7px 9px;border-radius:7px;border:1px solid var(--b);background:#0b1220;color:var(--t);font-size:13px}
.r{display:grid;grid-template-columns:1fr 1fr;gap:8px}.chk{display:flex;align-items:center;gap:6px;margin-top:8px;font-size:12px;color:var(--t)}.chk input{width:auto}
button{background:var(--a);color:#082f49;border:0;border-radius:7px;padding:8px 12px;font-weight:600;cursor:pointer;font-size:12px}
button.sec{background:#334155;color:var(--t)}button.ok{background:var(--ok);color:#052e16}button.bad{background:var(--bad);color:#fff}
.bs{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}.box{border:1px solid var(--b);border-radius:7px;padding:9px;margin-top:8px;background:#0b1220}
pre{white-space:pre-wrap;word-break:break-all;font-size:11px;background:#020617;padding:6px;border-radius:5px;max-height:110px;overflow:auto}
.toast{position:fixed;right:16px;bottom:16px;background:#0284c7;color:#fff;padding:8px 14px;border-radius:8px;display:none}
</style></head><body><div class="w">
<header><div><h1>Jovii AI Core V4.1 · 极简设置中心</h1><div class="s">127.0.0.1 仅本机 · 零后台常驻 · 严格分槽凭据 · Grounding 永久关</div></div>
<div class="bs" style="margin:0"><button id="bSave" class="ok">保存设置</button><button id="bRef" class="sec">刷新</button><button id="bOff" class="bad">安全关闭</button></div></header>
<div class="g">
<section class="k"><h2>1. 费用模式与 $8 硬顶</h2><div id="spInfo" class="s"></div><div id="brkInfo" class="s"></div>
<label>活跃模式</label><select id="b_mode"><option value="prepay_grant">Google AI Pro $10 赠额优先（硬顶 <= $8）</option><option value="free_only">仅免费层 Free Tier（独立未绑卡项目）</option><option value="paused">全局暂停外呼</option></select>
<div class="r"><div><label>月上限 USD (<=8.0)</label><input id="b_cap" type="number" step="0.5" min="0" max="8"></div><div><label>设备模式</label><select id="b_dev"><option value="single">单电脑 (<= $8)</option><option value="dual">双电脑 (每机 <= $3.20)</option></select></div></div>
<div class="box"><div id="pgSt" class="s"></div><div class="r"><input id="pgP" placeholder="赠额 Project ID"><input id="pgK" type="password" placeholder="赠额槽 Key (直存钥匙串)"></div><label class="chk"><input id="pgAR" type="checkbox">已确认关闭 Auto-Reload 且 Spend Cap <= $9</label><div class="bs"><button id="bPgSave">存入赠额 Key</button><button id="bPgDel" class="sec">清除</button></div></div>
<div class="box"><div id="frSt" class="s"></div><div class="r"><input id="frP" placeholder="无卡免费 Project ID"><input id="frK" type="password" placeholder="免费槽 Key (独立凭据)"></div><label class="chk"><input id="frCL" type="checkbox">已核实专属未绑卡 Free Tier</label><div class="bs"><button id="bFrSave">存入免费 Key</button><button id="bFrDel" class="sec">清除</button></div></div>
<div class="bs"><button id="bRst" class="sec">人工解除熔断</button></div></section>
<section class="k"><h2>2. API 预设、隐私与模块</h2>
<label>一键工作模式</label><select id="a_pre"><option value="balanced">智能均衡（推荐日常）</option><option value="quality_max">深度质量优先</option><option value="speed_fast">极速响应优先</option><option value="ultra_saver">极省额度</option></select>
<div class="r"><div><label>fast 模型</label><input id="mF"></div><div><label>smart 模型</label><input id="mS"></div></div>
<div class="r"><div><label>deep 模型</label><input id="mD"></div><div><label>外传模式</label><select id="p_eg"><option value="frozen_only">仅冻结白名单 (默认)</option><option value="open_non_confidential">非机密顺滑模式 (免逐次审批·仍锁$8/密钥)</option><option value="trusted_public_sources">受信任公开源+模板</option><option value="strict_oob">严格 OOB 审批</option></select></div></div>
<label>敏感词黑名单（每行一词）</label><textarea id="p_bl" rows="2"></textarea>
<label class="chk"><input id="v_on" type="checkbox">启用本地 Obsidian Vault（仅 S0/S1）</label><input id="v_p" placeholder="Vault 本机路径">
<label class="chk"><input id="f_ev" type="checkbox">启用受控自主进化（须人工核验）</label>
<div id="sysInfo" class="s" style="margin-top:8px"></div><div class="bs"><button id="bTest" class="sec">测试当前槽连通</button></div></section></div>
<section class="k" style="margin-top:14px"><h2>3. 人工审批队列（纯文本安全渲染）</h2><div id="oob" class="s">暂无待审批项。</div></section>
</div><div id="toast" class="toast"></div>
<script nonce="__N__">
const T="__T__"; let C=null;
const $=id=>document.getElementById(id);
function msg(s,e){const t=$("toast");t.textContent=s;t.style.background=e?"#dc2626":"#0284c7";t.style.display="block";setTimeout(()=>{t.style.display="none";},3000);}
async function api(p,m="GET",b=null){const o={method:m,headers:{"X-Jovii-Token":T}};if(b!==null){o.headers["Content-Type"]="application/json";o.body=JSON.stringify(b);}const r=await fetch(p,o),d=await r.json();if(!r.ok)throw new Error(d.error||r.status);return d;}
function renderOOB(arr){const el=$("oob");el.replaceChildren();if(!arr.length){el.textContent="暂无待审批项。";return;}
for(const x of arr){const d=document.createElement("div");d.className="box";const h=document.createElement("div");h.textContent=`[${x.op_type}] ${x.approval_id} (${x.status}) - ${x.summary_text}`;const pr=document.createElement("pre");pr.textContent=x.preview||"";const bs=document.createElement("div");bs.className="bs";
const b1=document.createElement("button");b1.className="ok";b1.textContent="批准本次";b1.addEventListener("click",()=>dec(x.approval_id,true));
const b2=document.createElement("button");b2.className="bad";b2.textContent="拒绝";b2.addEventListener("click",()=>dec(x.approval_id,false));
bs.append(b1,b2);d.append(h,pr,bs);el.append(d);}}
async function load(){try{const d=await api("/api/state");C=d.config;const b=C.billing,a=C.api,p=C.privacy,pg=b.attestations.prepay_grant,fr=b.attestations.free_only;
$("b_mode").value=b.mode;$("b_cap").value=b.monthly_cap_usd;$("b_dev").value=b.device_mode;
$("pgP").value=pg.project_id||"";$("pgAR").checked=!!pg.auto_reload_confirmed_off;$("frP").value=fr.project_id||"";$("frCL").checked=!!fr.dedicated_cardless_project;
$("pgSt").textContent=`赠额槽：${d.slots.prepay_grant.att_ok?"已认证":"未认证("+d.slots.prepay_grant.att_rule+")"}`;
$("frSt").textContent=`免费槽：${d.slots.free_only.att_ok?"已认证":"未认证("+d.slots.free_only.att_rule+")"}`;
$("a_pre").value=a.routing_preset;$("mF").value=a.models.fast||"";$("mS").value=a.models.smart||"";$("mD").value=a.models.deep||"";
$("p_eg").value=p.egress_mode;$("p_bl").value=(p.blocked_terms||[]).join("\\n");$("v_on").checked=!!C.vault.enabled;$("v_p").value=(C.vault.vaults&&C.vault.vaults.main)||"";$("f_ev").checked=!!C.features.enable_evolution;
$("spInfo").textContent=`本月估值：$${(d.spend.settled_usd+d.spend.reserved_usd).toFixed(4)} / 硬上限 $${d.spend.hard_cap_usd.toFixed(2)}`;
$("brkInfo").textContent=`熔断器：${d.breaker.status} · 审计链：${d.audit_chain.ok?"完整":"异常"}(${d.audit_chain.count})`;
$("sysInfo").textContent=`OOB 隔离：${p.oob_human_exclusivity_verified?"已离线验证":"未验证(高风险功能禁用)"}`;renderOOB(d.approvals);}catch(e){msg(e.message,1);}}
async function save(){if(!C)return;const c=JSON.parse(JSON.stringify(C));c.billing.mode=$("b_mode").value;c.billing.monthly_cap_usd=Math.min(8,Math.max(0,parseFloat($("b_cap").value||"8")));c.billing.device_mode=$("b_dev").value;c.billing.device_share_pct=c.billing.device_mode==="dual"?40:100;
c.billing.attestations.prepay_grant.project_id=$("pgP").value.trim();c.billing.attestations.prepay_grant.auto_reload_confirmed_off=$("pgAR").checked;
c.billing.attestations.free_only.project_id=$("frP").value.trim();c.billing.attestations.free_only.dedicated_cardless_project=$("frCL").checked;
c.api.routing_preset=$("a_pre").value;c.api.models.fast=$("mF").value.trim();c.api.models.smart=$("mS").value.trim();c.api.models.deep=$("mD").value.trim();
c.privacy.egress_mode=$("p_eg").value;c.billing.stage_b_per_call_confirm_required=(c.privacy.egress_mode!=="open_non_confidential");c.privacy.blocked_terms=$("p_bl").value.split("\\n").map(s=>s.trim()).filter(Boolean);
c.vault.enabled=$("v_on").checked;c.vault.vaults=$("v_p").value.trim()?{main:$("v_p").value.trim()}:{};c.features.enable_evolution=$("f_ev").checked;
try{await api("/api/config","POST",c);msg("已保存");load();}catch(e){msg(e.message,1);}}
async function saveK(sl){const k=$(sl==="prepay_grant"?"pgK":"frK").value.trim();if(!k)return msg("请输入 Key",1);
try{const r=await api("/api/key","POST",{slot:sl,api_key:k,project_id:$(sl==="prepay_grant"?"pgP":"frP").value.trim(),auto_reload_confirmed_off:$("pgAR").checked,dedicated_cardless_project:$("frCL").checked});$(sl==="prepay_grant"?"pgK":"frK").value="";msg("已存入 "+r.backend);load();}catch(e){msg(e.message,1);}}
async function delK(sl){try{await api("/api/key?slot="+sl,"DELETE");msg("已清除");load();}catch(e){msg(e.message,1);}}
async function dec(id,ok){try{await api("/api/approve","POST",{approval_id:id,approve:ok});msg(ok?"已批准":"已拒绝");load();}catch(e){msg(e.message,1);}}
$("bSave").addEventListener("click",save);$("bRef").addEventListener("click",load);
$("bOff").addEventListener("click",async()=>{try{await api("/api/shutdown","POST",{});}catch(e){}document.body.textContent="已安全关闭，零后台进程。";});
$("bPgSave").addEventListener("click",()=>saveK("prepay_grant"));$("bPgDel").addEventListener("click",()=>delK("prepay_grant"));
$("bFrSave").addEventListener("click",()=>saveK("free_only"));$("bFrDel").addEventListener("click",()=>delK("free_only"));
$("bRst").addEventListener("click",async()=>{try{await api("/api/reset-breaker","POST",{});msg("已解除");load();}catch(e){msg(e.message,1);}});
$("bTest").addEventListener("click",async()=>{try{const r=await api("/api/test-models","POST",{});msg(r.ok?("连通 "+r.models.length+" 模型"):r.message,!r.ok);}catch(e){msg(e.message,1);}});
load();</script></body></html>"""


def create_ui_server(dirs, port=0, key_override=None, test_url=None):
    tok, st = secrets.token_hex(32), StateStore(dirs)

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _ok_host(self): return (self.headers.get("Host") or "").split(":")[0].lower() in ("127.0.0.1", "localhost")
        def _ok_orig(self):
            o = self.headers.get("Origin")
            if not o: return True
            u = urllib.parse.urlparse(o)
            return u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost") and u.port == self.server.server_address[1]
        def _hdrs(self, nonce=None):
            self.send_header("X-Frame-Options", "DENY"); self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer"); self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'" if nonce else "default-src 'none'; frame-ancestors 'none'")
        def _json(self, c, o):
            b = json.dumps(o, ensure_ascii=False).encode("utf-8")
            self.send_response(c); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self._hdrs(); self.end_headers(); self.wfile.write(b)
        def _body(self):
            n = int(self.headers.get("Content-Length") or "0")
            return json.loads(self.rfile.read(n).decode("utf-8")) if 0 < n <= 262144 else {}
        def do_GET(self):
            if not self._ok_host(): return self._json(403, {"error": "Bad Host"})
            p = urllib.parse.urlparse(self.path).path
            if p in ("/", "/index.html"):
                nc = secrets.token_hex(16); b = HTML.replace("__T__", tok).replace("__N__", nc).encode("utf-8")
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(b))); self._hdrs(nc); self.end_headers(); self.wfile.write(b); return
            if p == "/api/state":
                if self.headers.get("X-Jovii-Token") != tok: return self._json(403, {"error": "Bad CSRF"})
                cfg = load_config(dirs); slots = {}
                for sl in ("prepay_grant", "free_only"):
                    k = key_override if (key_override is not None and sl == cfg["billing"]["mode"]) else load_key(dirs, sl)
                    tc = json.loads(json.dumps(cfg)); tc["billing"]["mode"] = sl
                    ok, ru, _, _ = validate_attestation(tc, k)
                    slots[sl] = {"key_configured": bool(k), "fingerprint": key_fp(k), "att_ok": ok, "att_rule": ru}
                ao, ac = st.verify_audit_chain()
                return self._json(200, {"version": __version__, "config": cfg, "spend": st.spend(cfg), "breaker": st.breaker(), "slots": slots, "approvals": st.list_approvals(), "audit_chain": {"ok": ao, "count": ac}})
            self._json(404, {"error": "Not found"})
        def do_POST(self):
            if not (self._ok_host() and self._ok_orig() and self.headers.get("X-Jovii-Token") == tok): return self._json(403, {"error": "Forbidden"})
            p = urllib.parse.urlparse(self.path).path
            try: body = self._body()
            except Exception: return self._json(400, {"error": "Bad JSON"})
            if p == "/api/config":
                ex = load_config(dirs)
                if isinstance(body, dict) and isinstance(body.get("privacy"), dict): body["privacy"]["oob_human_exclusivity_verified"] = ex["privacy"]["oob_human_exclusivity_verified"]
                s = save_config(dirs, body); return self._json(200, {"ok": True, "config": s, "effective_cap_usd": eff_cap_usd(s)})
            if p == "/api/key":
                sl, k = str(body.get("slot") or ""), str(body.get("api_key") or "").strip()
                if sl not in ("prepay_grant", "free_only") or not k: return self._json(400, {"error": "Bad slot/key"})
                cfg = load_config(dirs)
                other = cfg["billing"]["attestations"]["free_only" if sl == "prepay_grant" else "prepay_grant"]
                pid = str(body.get("project_id") or cfg["billing"]["attestations"][sl].get("project_id") or "").strip()
                if other.get("api_key_sha256_prefix") and key_fp(k) == other["api_key_sha256_prefix"]: return self._json(400, {"error": "BILLING_SLOT_CONFLICT: API key already bound to other slot"})
                if pid and other.get("project_id") and pid.lower() == str(other["project_id"]).strip().lower(): return self._json(400, {"error": "BILLING_SLOT_CONFLICT: project_id already bound to other slot"})
                try: bk = store_key(dirs, k, sl)
                except Exception as ex: return self._json(500, {"error": str(ex)})
                att = cfg["billing"]["attestations"][sl]
                now = datetime.datetime.now(datetime.timezone.utc)
                att.update({"api_key_sha256_prefix": key_fp(k), "project_id": pid, "attested_models": list(cfg["api"]["allowed_models"]), "attested_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "expires_at_utc": (now + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")})
                if sl == "prepay_grant": att["auto_reload_confirmed_off"] = bool(body.get("auto_reload_confirmed_off", False))
                else: att["dedicated_cardless_project"] = bool(body.get("dedicated_cardless_project", False))
                save_config(dirs, cfg); return self._json(200, {"ok": True, "backend": bk})
            if p == "/api/reset-breaker": st.clear_breaker(); return self._json(200, {"ok": True})
            if p == "/api/approve":
                if not load_config(dirs)["privacy"]["oob_human_exclusivity_verified"]: return self._json(403, {"error": "OOB_ISOLATION_UNVERIFIED"})
                ok, m = st.approve_oob(str(body.get("approval_id") or ""), bool(body.get("approve", False))); return self._json(200 if ok else 400, {"ok": ok, "status": m})
            if p == "/api/test-models":
                ok, m, ml = fetch_models(load_config(dirs), st, dirs, key_override, test_url, stage_b_confirmed=True); return self._json(200, {"ok": ok, "message": m, "models": ml})
            if p == "/api/shutdown":
                self._json(200, {"ok": True}); threading.Thread(target=self.server.shutdown, daemon=True).start(); return
            self._json(404, {"error": "Not found"})
        def do_DELETE(self):
            if not (self._ok_host() and self._ok_orig() and self.headers.get("X-Jovii-Token") == tok): return self._json(403, {"error": "Forbidden"})
            u = urllib.parse.urlparse(self.path)
            if u.path == "/api/key":
                sl = (urllib.parse.parse_qs(u.query).get("slot") or [""])[0]
                if sl not in ("prepay_grant", "free_only"): return self._json(400, {"error": "Bad slot"})
                delete_key(dirs, sl); cfg = load_config(dirs); cfg["billing"]["attestations"][sl]["api_key_sha256_prefix"] = ""; save_config(dirs, cfg); return self._json(200, {"ok": True})
            self._json(404, {"error": "Not found"})

    class S(socketserver.TCPServer): allow_reuse_address = True
    srv = S(("127.0.0.1", port), H); srv.csrf_token = tok; srv.jovii_store = st; return srv


def run_ui(dirs, port=0, open_browser=True):
    srv = create_ui_server(dirs, port); url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print(f"Jovii AI Core V{__version__} 设置中心：{url}")
    if open_browser:
        try: webbrowser.open(url)
        except Exception: pass
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    finally: srv.server_close(); srv.jovii_store.close()
