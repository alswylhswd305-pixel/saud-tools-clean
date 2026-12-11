# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_modelrouter.py -- SAUD Hub MODEL ROUTER: fixed rules send each task to the local Ollama model that is
strongest for it, check the answer with fixed checks, and hand the task to the next stronger model when a check fails.

  No AI decides anything here. The route table is model_router.json (edit it with any text editor).

  python saud_hub.py --router plan  "prompt" [--category C] [--tools FILE] [--json-answer] [--image F] [--json]
  python saud_hub.py --router route "prompt" [same options] [--wait-lock SEC] [--keep-loaded] [--json]
  python saud_hub.py --router bench [--only CAT,CAT] [--wait-lock SEC]     real prompts through the router, writes a table
  python saud_hub.py --router models | config-check | log [--last N]
  START_MODELROUTER.bat "your prompt"      (same as route)

Rules in short
  1 category: explicit --category, else images -> vision, else the ordered keyword rules of model_router.json
    (code | play | dialect | hard | general; vision when an image is attached or screen words appear).
  2 candidates: the category ladder, then the shared escalation tail (weak -> strong). A model is skipped when it is not
    installed, lacks vision / tools, has tool_use=failed while tools are required, its context is too small, it would
    not fit in VRAM (estimate, unless --allow-spill) or GAME_LOCK is busy and it is not a small model.
  3 checks on every answer: timeout, error, empty, refusal, JSON parse (+ keys / allowed values), tool call present with a
    known tool name and its required arguments, optional regex. A failed check = one logged hop to the next candidate.
  4 every hop is appended to hub_cache/model_router_log.jsonl (time, task, category, model, ctx, reason, seconds, tok/s,
    GPU share). Models loaded by the router are unloaded at the end (models already loaded by someone else are left alone).
Only local Ollama models are used; nothing is sent anywhere else."""
import argparse, hashlib, json, math, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(HERE, "model_router.json")
LOGFILE = os.path.join(HERE, "hub_cache", "model_router_log.jsonl")
BENCHDIR = os.path.join(HERE, "hub_cache", "model_router_bench")
UNI = os.environ.get("SAUD_UNI") or os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(HERE))), "SAUD_Universal_Recomp")
LOCK = os.path.join(UNI, "GAME_LOCK.txt")
OLLAMA = os.environ.get("OLLAMA_HOST_URL", "http://localhost:11434")
# Basalt (MIT, local, OpenAI-compatible) serves Qwen4-35B-A3B. Models of it are named "basalt:<served id>" in model_router.json.
# Loopback only (offline by design); when Basalt is not running those models are simply skipped and the Ollama models take over.
BASALT = os.environ.get("SAUD_BASALT_URL", "http://127.0.0.1:8080/v1")
BASALT_PREFIX = "basalt:"
CTX_STEPS = [4096, 8192, 16384, 32768, 65536, 131072]
REFUSAL = re.compile(r"^\s*(i\s*(can'?t|cannot|am unable|'m unable|won'?t)|i'?m sorry|sorry,? (i|but)|as an ai)\b", re.I)
THINK = re.compile(r"<think>.*?</think>", re.S | re.I)


# ---------------------------------------------------------------------------------------------- config
def load_config(path=None):
    with open(path or CONFIG, encoding="utf-8") as f:
        cfg = json.load(f)
    problems = check_config(cfg)
    if problems:
        raise ValueError("model_router.json: " + "; ".join(problems))
    return cfg


def check_config(cfg):
    p = []
    models = cfg.get("models") or {}
    cats = cfg.get("categories") or {}
    for need in ("vram_total_gb", "vram_reserve_gb", "overhead_gb", "lock_small_gb", "max_hops", "rules", "escalation_tail"):
        if need not in cfg:
            p.append("missing key " + need)
    for name, m in models.items():
        for k in ("size_gb", "ctx_max", "tools", "vision", "tool_use", "kv_gb_per_1k"):
            if k not in m:
                p.append(f"model {name}: missing {k}")
        if m.get("tool_use") not in ("proven", "untested", "failed", None):
            p.append(f"model {name}: tool_use must be proven|untested|failed")
    for c, v in cats.items():
        for mm in v.get("ladder", []):
            if mm not in models:
                p.append(f"category {c}: unknown model {mm}")
    for mm in cfg.get("escalation_tail", []):
        if mm not in models:
            p.append(f"escalation_tail: unknown model {mm}")
    for r in cfg.get("rules", []):
        if r.get("category") not in cats:
            p.append(f"rule for unknown category {r.get('category')}")
        for rx in r.get("any", []):
            try:
                re.compile(rx)
            except re.error as e:
                p.append(f"bad regex {rx!r}: {e}")
    return p


def vram_budget(cfg):
    return cfg["vram_total_gb"] - cfg["vram_reserve_gb"]


def est_vram(cfg, name, num_ctx):
    m = cfg["models"][name]
    return m["size_gb"] + m["kv_gb_per_1k"] * num_ctx / 1000.0 + cfg["overhead_gb"]


def pick_ctx(m, need):
    for s in CTX_STEPS:
        if s >= need:
            return max(s, m.get("num_ctx_floor", 4096))
    return None


def norm_name(n):
    """Ollama lists untagged models as name:latest."""
    return n if ":" in n.split("/")[-1] else n + ":latest"


def estimate_tokens(text, n_images=0):
    return int(len(text) / 3.0) + 1000 * n_images


# ---------------------------------------------------------------------------------------------- categories
def pick_category(cfg, prompt, n_images=0, explicit=None):
    """-> (category, why). Pure and deterministic."""
    cats = cfg["categories"]
    if explicit:
        if explicit not in cats:
            raise ValueError("unknown category %r (have: %s)" % (explicit, ", ".join(cats)))
        return explicit, "explicit --category"
    if n_images:
        return "vision", "image attached"
    for r in cfg["rules"]:
        for rx in r.get("any", []):
            if re.search(rx, prompt, re.I):
                return r["category"], "keyword rule /%s/" % rx
        if "tokens_over" in r and estimate_tokens(prompt) > r["tokens_over"]:
            return r["category"], "long prompt (> %d tokens)" % r["tokens_over"]
        if "arabic_ratio_over" in r:
            letters = [ch for ch in prompt if ch.isalpha()]
            if letters and sum(1 for ch in letters if "\u0600" <= ch <= "\u06ff") / len(letters) > r["arabic_ratio_over"]:
                return r["category"], "Arabic script share > %s" % r["arabic_ratio_over"]
    return cfg.get("default_category", "general"), "no rule matched (default)"


# ---------------------------------------------------------------------------------------------- planning
def lock_is_busy(text):
    t = (text or "").strip().lower()
    return not (t.startswith("free") or t == "")


def plan(cfg, task, installed=None, lock_text="free", loaded=None):
    """Pure planner. task: dict(prompt, category?, images?, tools?, needs_json?, num_predict?, allow_spill?, force_ladder?).
    -> dict(category, why, need_ctx, lock_busy, candidates[{model,num_ctx,est_vram_gb,fits}], skipped[{model,reason}])"""
    prompt = task.get("prompt", "")
    n_img = len(task.get("images") or [])
    cat, why = pick_category(cfg, prompt, n_img, task.get("category"))
    cc = cfg["categories"][cat]
    num_predict = int(task.get("num_predict") or cc.get("num_predict", 300))
    need = estimate_tokens(prompt, n_img) + num_predict + int(cfg.get("system_tokens", 200))
    busy = lock_is_busy(lock_text)
    needs_tools = bool(task.get("tools"))
    needs_vision = n_img > 0 or bool(cc.get("needs_vision"))
    forced = task.get("force_ladder")
    ladder = list(forced) if forced else list(cc["ladder"]) + [x for x in cfg["escalation_tail"] if x not in cc["ladder"]]
    cands, skipped, seen = [], [], set()
    if needs_tools and cfg.get("prefer_proven_for_tools", True) and not forced:   # measured tool-use first (stable order otherwise)
        ladder.sort(key=lambda n: 0 if cfg["models"].get(n, {}).get("tool_use") == "proven" else 1)
    budget = vram_budget(cfg)
    for name in ladder:
        if name in seen:
            continue
        seen.add(name)
        m = cfg["models"].get(name)
        if m is None:
            skipped.append({"model": name, "reason": "not in model_router.json"}); continue
        if installed is not None and norm_name(name) not in {norm_name(x) for x in installed}:
            skipped.append({"model": name, "reason": "not installed in Ollama"}); continue
        if needs_vision and not m["vision"]:
            skipped.append({"model": name, "reason": "no vision"}); continue
        if needs_tools and not forced and (not m["tools"] or m["tool_use"] == "failed"):
            skipped.append({"model": name, "reason": "tools required: " + ("no tool support" if not m["tools"] else "tool_use=failed (measured)")}); continue
        nctx = pick_ctx(m, need)
        if nctx is None or nctx > m["ctx_max"]:
            skipped.append({"model": name, "reason": "context %d tokens needed > ctx_max %d" % (need, m["ctx_max"])}); continue
        ev = est_vram(cfg, name, nctx)
        if busy and ev > cfg["lock_small_gb"]:
            skipped.append({"model": name, "reason": "GAME_LOCK busy: est %.1f GB > small limit %.1f GB" % (ev, cfg["lock_small_gb"])}); continue
        fits = ev <= budget
        if not fits and not task.get("allow_spill"):
            skipped.append({"model": name, "reason": "would spill to CPU: est %.1f GB > budget %.1f GB at ctx %d (use --allow-spill)" % (ev, budget, nctx)}); continue
        cands.append({"model": name, "num_ctx": nctx, "est_vram_gb": round(ev, 1), "fits": fits})
    return {"category": cat, "why": why, "need_ctx": need, "num_predict": num_predict, "lock_busy": busy, "candidates": cands,
            "skipped": skipped, "max_hops": int(cfg["max_hops"])}


# ---------------------------------------------------------------------------------------------- validation
def validate(resp, task):
    """resp: dict(content, tool_calls). -> (ok, reason). Fixed checks only."""
    content = THINK.sub("", resp.get("content") or "").strip()
    calls = resp.get("tool_calls") or []
    tools = task.get("tools") or []
    if tools:
        names = {t["function"]["name"]: t["function"] for t in tools}
        if not calls:
            return False, "no tool call (tools required)" + (" - answered in text instead" if content else "")
        for c in calls:
            fn = c.get("function", {})
            if fn.get("name") not in names:
                return False, "unknown tool %r" % fn.get("name")
            args = fn.get("arguments")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    return False, "tool arguments not JSON"
            req = (names[fn["name"]].get("parameters") or {}).get("required", [])
            miss = [k for k in req if not isinstance(args, dict) or k not in args]
            if miss:
                return False, "tool call missing argument(s) " + ",".join(miss)
        return True, "ok"
    if not content:
        return False, "empty answer"
    if REFUSAL.search(content[:200]) and len(content) < 400:
        return False, "refusal"
    if task.get("needs_json"):
        txt = content
        try:
            obj = json.loads(txt)
        except ValueError:
            mm = re.search(r"\{.*\}", txt, re.S)
            try:
                obj = json.loads(mm.group(0)) if mm else None
            except ValueError:
                obj = None
            if obj is None:
                return False, "invalid JSON"
        if not isinstance(obj, dict) and task.get("json_keys"):
            return False, "JSON is not an object"
        for k in task.get("json_keys", []):
            if not isinstance(obj, dict) or k not in obj:
                return False, "JSON missing key " + k
        for k, allowed in (task.get("json_enum") or {}).items():
            if obj.get(k) not in allowed:
                return False, "JSON %s=%r not in allowed values" % (k, obj.get(k))
        for k, v in (task.get("json_equals") or {}).items():
            if obj.get(k) != v:
                return False, "JSON %s=%r expected %r" % (k, obj.get(k), v)
    rx = task.get("expect_regex")
    if rx:
        for r in ([rx] if isinstance(rx, str) else rx):
            if not re.search(r, content, re.I | re.S):
                return False, "answer lacks expected pattern /%s/" % r
    return True, "ok"


# ---------------------------------------------------------------------------------------------- backend (real Ollama)
class BackendTimeout(Exception):
    pass


class BackendError(Exception):
    pass


class OllamaBackend:
    def __init__(self, host=OLLAMA):
        self.host = host

    def _req(self):
        import requests
        return requests

    def installed(self):
        r = self._req().get(self.host + "/api/tags", timeout=10); r.raise_for_status()
        return {m["name"] for m in r.json().get("models", [])}

    def loaded(self):
        try:
            r = self._req().get(self.host + "/api/ps", timeout=10); r.raise_for_status()
            return {m["name"]: m for m in r.json().get("models", [])}
        except Exception:
            return {}

    def gpu_share(self, name):
        m = {norm_name(k): v for k, v in self.loaded().items()}.get(norm_name(name))
        if not m or not m.get("size"):
            return None
        return round(100.0 * m.get("size_vram", 0) / m["size"], 1)

    def unload(self, name):
        try:
            self._req().post(self.host + "/api/generate", json={"model": name, "keep_alive": 0}, timeout=30)
        except Exception:
            pass

    def chat(self, model, messages, tools=None, fmt=None, num_ctx=4096, num_predict=300, timeout=120, thinking_cap=False, images=None):
        rq = self._req()
        msgs = [dict(m) for m in messages]
        if images:
            import base64
            for m in reversed(msgs):
                if m["role"] == "user":
                    m["images"] = [base64.b64encode(open(p, "rb").read()).decode() for p in images]; break
        body = {"model": model, "messages": msgs, "stream": False, "keep_alive": "5m",
                "options": {"temperature": 0, "num_predict": num_predict, "num_ctx": num_ctx}}
        if thinking_cap:
            body["think"] = False
        if tools:
            body["tools"] = tools
        if fmt:
            body["format"] = fmt
        t0 = time.time()
        try:
            r = rq.post(self.host + "/api/chat", json=body, timeout=timeout)
        except rq.exceptions.Timeout:
            raise BackendTimeout("no answer within %.1fs" % timeout)
        except rq.exceptions.RequestException as e:
            raise BackendError("connection: %s" % e)
        if r.status_code != 200:
            raise BackendError("HTTP %d: %s" % (r.status_code, r.text[:200]))
        j = r.json(); dt = time.time() - t0
        msg = j.get("message", {})
        n = j.get("eval_count") or 0
        ed = (j.get("eval_duration") or 0) / 1e9
        return {"content": msg.get("content", ""), "thinking_chars": len(msg.get("thinking") or ""), "tool_calls": msg.get("tool_calls") or [], "seconds": dt, "eval_count": n,
                "tok_s": round(n / ed, 1) if ed > 0 else None}


def _loopback(url):
    from urllib.parse import urlparse
    return (urlparse(url).hostname or "") in ("127.0.0.1", "localhost", "::1")


class BasaltBackend:
    """Basalt server (OpenAI-style /v1). Same interface as OllamaBackend. Loopback only. Vision needs Basalt started with --vision dynamic."""
    def __init__(self, base=BASALT):
        if not _loopback(base):
            raise ValueError("Basalt URL must be loopback (offline by design): " + base)
        self.base = base.rstrip("/")

    def _req(self):
        import requests
        return requests

    @staticmethod
    def _sid(name):
        return name[len(BASALT_PREFIX):] if name.startswith(BASALT_PREFIX) else name

    def _models(self):
        r = self._req().get(self.base + "/models", timeout=5); r.raise_for_status()
        return r.json().get("data", [])

    def installed(self):
        return {BASALT_PREFIX + m["id"] for m in self._models()}

    def loaded(self):
        try:
            return {BASALT_PREFIX + m["id"]: m for m in self._models() if (m.get("status") or {}).get("value") == "loaded"}
        except Exception:
            return {}

    def gpu_share(self, name):
        return None

    def unload(self, name):
        pass            # Basalt manages its own memory; never stopped by the router

    def chat(self, model, messages, tools=None, fmt=None, num_ctx=4096, num_predict=300, timeout=120, thinking_cap=False, images=None):
        rq = self._req()
        msgs = [dict(m) for m in messages]
        if images:
            import base64
            for m in reversed(msgs):
                if m["role"] == "user":
                    parts = [{"type": "text", "text": m["content"]}]
                    for p in images:
                        parts.append({"type": "image_url", "image_url": {"url": "data:image/png;base64," + base64.b64encode(open(p, "rb").read()).decode()}})
                    m["content"] = parts; break
        body = {"model": self._sid(model), "messages": msgs, "max_tokens": max(int(num_predict), 64) * (4 if thinking_cap else 1), "temperature": 0}
        if thinking_cap:
            body["chat_template_kwargs"] = {"enable_thinking": False}     # measured on Basalt: 0 reasoning tokens
        if tools:
            body["tools"] = tools
        if fmt:
            body["response_format"] = {"type": "json_object"}
        t0 = time.time()
        try:
            r = rq.post(self.base + "/chat/completions", json=body, timeout=timeout)
        except rq.exceptions.Timeout:
            raise BackendTimeout("no answer within %.1fs" % timeout)
        except rq.exceptions.RequestException as e:
            raise BackendError("connection: %s" % e)
        if r.status_code != 200:
            raise BackendError("HTTP %d: %s" % (r.status_code, r.text[:200]))
        j = r.json(); dt = time.time() - t0
        msg = (j.get("choices") or [{}])[0].get("message", {})
        n = (j.get("usage") or {}).get("completion_tokens") or 0
        calls = []
        for c in msg.get("tool_calls") or []:
            f = dict(c.get("function") or {})
            if isinstance(f.get("arguments"), str):
                try:
                    f["arguments"] = json.loads(f["arguments"])
                except ValueError:
                    pass
            calls.append({"function": f})
        think = msg.get("reasoning_content") or msg.get("reasoning") or ""
        return {"content": msg.get("content") or "", "thinking_chars": len(think), "tool_calls": calls, "seconds": dt, "eval_count": n,
                "tok_s": round(n / dt, 1) if dt > 0 and n else None}


class MultiBackend:
    """Ollama + Basalt behind one interface: names starting with "basalt:" go to Basalt, everything else to Ollama.
    Either side may be down; installed() then lists only the other side, so the ladder falls back by itself."""
    def __init__(self, ollama=None, basalt=None):
        self.ollama = ollama or OllamaBackend()
        self.basalt = basalt or BasaltBackend()

    def _b(self, name):
        return self.basalt if name.startswith(BASALT_PREFIX) else self.ollama

    def installed(self):
        out, err = set(), []
        for b in (self.ollama, self.basalt):
            try:
                out |= set(b.installed())
            except Exception as e:
                err.append(e)
        if len(err) == 2:
            raise err[0]
        return out

    def loaded(self):
        d = {}
        for b in (self.ollama, self.basalt):
            d.update(b.loaded())
        return d

    def gpu_share(self, name):
        return self._b(name).gpu_share(name)

    def unload(self, name):
        self._b(name).unload(name)

    def chat(self, model, messages, **kw):
        return self._b(model).chat(model, messages, **kw)


def default_backend():
    return MultiBackend()


# ---------------------------------------------------------------------------------------------- lock
def read_lock():
    try:
        return open(LOCK, encoding="utf-8", errors="replace").read().strip()
    except OSError:
        return "free (no lock file)"


# ---------------------------------------------------------------------------------------------- run
def log_event(ev, path=None):
    path = path or LOGFILE
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(ev, ensure_ascii=False) + "\n")


def route(cfg, task, backend=None, lock_reader=read_lock, wait_lock=0, keep_loaded=False, logpath=None, sleep=time.sleep):
    """Run one task through the ladder. -> dict(status, model, answer, hops[], plan...)."""
    backend = backend or default_backend()
    try:
        installed = backend.installed()
    except Exception:
        installed = None
    pre_loaded = {norm_name(x) for x in backend.loaded().keys()} if hasattr(backend, "loaded") else set()
    waited = 0.0
    while True:
        lock_text = lock_reader()
        pl = plan(cfg, task, installed, lock_text, pre_loaded)
        if pl["candidates"] or not pl["lock_busy"] or waited >= wait_lock:
            break
        sleep(5); waited += 5
    tid = task.get("id") or hashlib.sha1((task.get("prompt", "") + str(time.time())).encode("utf-8")).hexdigest()[:8]
    base = {"task": tid, "category": pl["category"], "prompt": task.get("prompt", "")[:80]}
    hops, answer, final = [], None, None
    t_all = time.time()
    used = []
    msgs = ([{"role": "system", "content": task["system"]}] if task.get("system") else []) + [{"role": "user", "content": task.get("prompt", "")}]
    cands = pl["candidates"][: pl["max_hops"]]
    for i, c in enumerate(cands):
        name, m = c["model"], cfg["models"][c["model"]]
        to = float(task.get("first_hop_timeout") if (i == 0 and task.get("first_hop_timeout")) else m.get("timeout_s", cfg.get("default_timeout_s", 120)))
        if norm_name(name) not in pre_loaded and name not in used:
            used.append(name)
        try:
            resp = backend.chat(name, msgs, tools=task.get("tools"), fmt="json" if task.get("needs_json") else None, num_ctx=c["num_ctx"],
                                num_predict=pl["num_predict"], timeout=to, thinking_cap=bool(m.get("thinking")), images=task.get("images"))
            ok, reason = validate(resp, task)
            if not ok and reason == "empty answer" and resp.get("thinking_chars"):
                reason += " (only thinking text: tokens used up, model needs think=false in model_router.json)"
            secs, toks = resp["seconds"], resp.get("tok_s")
        except BackendTimeout as e:
            resp, ok, reason, secs, toks = None, False, "timeout (%s)" % e, to, None
        except BackendError as e:
            resp, ok, reason, secs, toks = None, False, "error: %s" % e, 0.0, None
        gpu = backend.gpu_share(name) if hasattr(backend, "gpu_share") else None
        hop = {"hop": i + 1, "model": name, "num_ctx": c["num_ctx"], "ok": ok, "reason": reason, "seconds": round(secs, 2), "tok_s": toks, "gpu_pct": gpu}
        hops.append(hop)
        log_event(dict(base, ts=time.strftime("%Y-%m-%d %H:%M:%S"), event="hop", lock=lock_text[:40], **hop), logpath)
        if ok:
            answer = resp; final = name
            break
        nxt = cands[i + 1]["model"] if i + 1 < len(cands) else None
        if nxt and nxt != name and name in used and hasattr(backend, "unload"):
            backend.unload(name)             # free VRAM before the stronger model loads (never touches models loaded by others)
    status = "ok" if final else ("blocked" if not cands else "failed")
    total = round(time.time() - t_all, 2)
    log_event(dict(base, ts=time.strftime("%Y-%m-%d %H:%M:%S"), event="task", status=status, model=final, hops=len(hops),
                   escalations=max(0, len(hops) - 1), seconds=total, skipped=[s["model"] for s in pl["skipped"]]), logpath)
    if not keep_loaded and hasattr(backend, "unload"):
        for n in used:
            backend.unload(n)
    out = {"status": status, "model": final, "category": pl["category"], "why": pl["why"], "hops": hops, "escalations": max(0, len(hops) - 1),
           "seconds": total, "skipped": pl["skipped"], "lock_busy": pl["lock_busy"], "waited_lock_s": waited}
    if answer:
        out["answer"] = THINK.sub("", answer.get("content") or "").strip()
        out["tool_calls"] = answer.get("tool_calls") or []
    if status == "blocked":
        out["blocked_reason"] = "no candidate model allowed (see skipped)"
    return out


# ---------------------------------------------------------------------------------------------- bench
def _font(sz):
    from PIL import ImageFont
    for f in ("arial.ttf", "C:\\Windows\\Fonts\\arial.ttf", "DejaVuSans.ttf"):
        try:
            return ImageFont.truetype(f, sz)
        except OSError:
            pass
    return ImageFont.load_default(size=sz)


def make_bench_images(folder):
    """Two synthetic screens drawn here (no game assets, no third-party images)."""
    from PIL import Image, ImageDraw
    os.makedirs(folder, exist_ok=True)
    a = Image.new("RGB", (640, 360), (15, 15, 25)); d = ImageDraw.Draw(a)
    d.text((110, 120), "GAME OVER", fill=(230, 30, 30), font=_font(80))
    d.rectangle((120, 250, 520, 280), outline=(255, 255, 255)); d.rectangle((122, 252, 150, 278), fill=(40, 200, 60))
    pa = os.path.join(folder, "bench_screen_gameover.png"); a.save(pa)
    b = Image.new("RGB", (640, 360), (20, 30, 60)); d = ImageDraw.Draw(b)
    d.text((170, 20), "MAIN MENU", fill=(255, 255, 255), font=_font(50))
    for i, t in enumerate(["NEW GAME", "CONTINUE", "OPTIONS"]):
        y = 120 + i * 70
        d.text((200, y), t, fill=(255, 220, 0) if t == "CONTINUE" else (180, 180, 180), font=_font(44))
    d.text((150, 120 + 70), ">", fill=(255, 220, 0), font=_font(44))
    pb = os.path.join(folder, "bench_screen_menu.png"); b.save(pb)
    return pa, pb


PLAY_CMDS = ["menu_confirm", "menu_back", "menu_move", "go", "attack", "musou", "dodge", "wait", "report"]
TOOL_READ = [{"type": "function", "function": {"name": "read_file", "description": "Read a text file from disk and return its content.",
              "parameters": {"type": "object", "properties": {"path": {"type": "string", "description": "file path"}}, "required": ["path"]}}}]
TOOL_CALC = [{"type": "function", "function": {"name": "calc", "description": "Evaluate an arithmetic expression exactly.",
              "parameters": {"type": "object", "properties": {"expression": {"type": "string"}}, "required": ["expression"]}}}]
AR1 = "\u0634\u0644\u0648\u0646\u0643 \u064a\u0627 \u0628\u0648 \u0641\u0647\u062f\u061f \u0648\u064a\u0646 \u0631\u0627\u064a\u062d \u0627\u0644\u064a\u0648\u0645\u061f \u062c\u0627\u0648\u0628\u0646\u064a \u0628\u0633\u0637\u0631 \u0648\u0627\u062d\u062f \u0628\u0627\u0644\u0644\u0647\u062c\u0629 \u0627\u0644\u0643\u0648\u064a\u062a\u064a\u0629."
AR2 = "\u0627\u0643\u062a\u0628 \u0644\u064a \u0631\u0633\u0627\u0644\u0629 \u0642\u0635\u064a\u0631\u0629 \u0628\u0644\u0647\u062c\u0629 \u0643\u0648\u064a\u062a\u064a\u0629 \u0623\u0642\u0648\u0644 \u0641\u064a\u0647\u0627 \u0644\u0635\u062f\u064a\u0642\u064a \u0625\u0646\u064a \u0628\u062a\u0623\u062e\u0631 \u0646\u0635 \u0633\u0627\u0639\u0629."
ARX = r"[\u0600-\u06ff]{3,}"


def bench_tasks(folder):
    pa, pb = make_bench_images(folder)
    return [
        {"id": "code-1", "prompt": "Write a Python function is_power_of_two(n) that returns True or False. Reply with code only.", "expect_regex": [r"def\s+is_power_of_two"]},
        {"id": "code-2", "prompt": "In PowerPC assembly, what does the instruction lwzx r3,r4,r5 do? One sentence.", "expect_regex": [r"load", r"(indexed|r4.{0,20}r5)"]},
        {"id": "code-tools", "prompt": "Use the read_file tool to read C:\\temp\\notes.py and tell me what the python file does.", "tools": TOOL_READ},
        {"id": "vision-1", "prompt": "What text is shown on this screen? Answer with the text only.", "images": [pa], "expect_regex": [r"game\s*over"]},
        {"id": "vision-2", "prompt": "This is a game menu. Which menu item is highlighted in yellow? Answer with the item name only.", "images": [pb], "expect_regex": [r"continue"]},
        {"id": "play-1", "category": "play", "prompt": "Game state: battle, enemy is close on the right, my health is low. Choose ONE command from: " + ", ".join(PLAY_CMDS) + '. Reply JSON like {"cmd":"wait"}.', "needs_json": True, "json_keys": ["cmd"], "json_enum": {"cmd": PLAY_CMDS}},
        {"id": "play-2", "category": "play", "prompt": "Game state: title screen with a menu, the cursor is on NEW GAME. Choose ONE command from: " + ", ".join(PLAY_CMDS) + '. Reply JSON like {"cmd":"wait"}.', "needs_json": True, "json_keys": ["cmd"], "json_enum": {"cmd": PLAY_CMDS}},
        {"id": "dialect-1", "prompt": AR1, "expect_regex": [ARX]},
        {"id": "dialect-2", "prompt": AR2, "expect_regex": [ARX]},
        {"id": "hard-1", "category": "hard", "prompt": 'Plan the schedule: task A takes 2 hours, task B takes 1 hour and needs A finished first, task C takes 3 hours and is independent. Two workers work in parallel. What is the minimum total time in hours? Reply JSON {"hours": N}.', "needs_json": True, "json_keys": ["hours"], "json_equals": {"hours": 3}},
        {"id": "hard-tools", "category": "hard", "prompt": "Analyze this carefully and use the calc tool: what is 17*23+41?", "tools": TOOL_CALC},
        {"id": "general-1", "prompt": "What is the capital of France? One word.", "expect_regex": [r"paris"]},
        {"id": "general-2", "prompt": "What is 12 times 12? Reply with the number only.", "expect_regex": [r"\b144\b"]},
        # failure-injection with REAL models (forced ladder, so the failure is genuine, not faked)
        {"id": "inject-tools", "category": "code", "prompt": "Use the read_file tool to read C:\\temp\\notes.py and tell me what it does.", "tools": TOOL_READ,
         "force_ladder": ["hf.co/bartowski/Qwen2.5-Coder-32B-Instruct-GGUF:IQ3_XXS", "qwen3:14b", "qwen3-14b-64k"], "note": "starts on the coder IQ3 that failed the tool test earlier"},
        {"id": "inject-timeout", "category": "hard", "prompt": "What is the capital of Japan? One word.", "expect_regex": [r"tokyo"],
         "force_ladder": ["qwen3:14b", "qwen3-14b-64k"], "first_hop_timeout": 0.3, "note": "first hop given a 0.3 s limit"},
    ]


def run_bench(cfg, only=None, wait_lock=0, backend=None):
    os.makedirs(BENCHDIR, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    rows = []
    for t in bench_tasks(BENCHDIR):
        cat_guess = t.get("category") or pick_category(cfg, t["prompt"], len(t.get("images") or []))[0]
        if only and cat_guess not in only and not t["id"].split("-")[0] in only:
            continue
        r = route(cfg, t, backend=backend, wait_lock=wait_lock)
        ok_hop = next((h for h in r["hops"] if h["ok"]), None)
        rows.append({"id": t["id"], "category": r["category"], "expected_category": cat_guess, "model": r["model"], "status": r["status"],
                     "seconds": r["seconds"], "hops": len(r["hops"]), "escalations": r["escalations"],
                     "path": " > ".join("%s[%s]" % (h["model"].split("/")[-1], "ok" if h["ok"] else h["reason"][:40]) for h in r["hops"]) or r.get("blocked_reason", ""),
                     "tok_s": ok_hop["tok_s"] if ok_hop else None, "gpu_pct": ok_hop["gpu_pct"] if ok_hop else None,
                     "answer": (r.get("answer") or json.dumps(r.get("tool_calls"), ensure_ascii=False))[:120].replace("\n", " ")})
        print("%-15s %-8s %-30s %-7s %6.1fs esc=%d" % (t["id"], r["category"], (r["model"] or "-").split("/")[-1], r["status"], r["seconds"], r["escalations"]), flush=True)
    summary = {"stamp": stamp, "tasks": len(rows), "passed": sum(1 for x in rows if x["status"] == "ok"),
               "escalated": sum(1 for x in rows if x["escalations"]), "lock": read_lock()[:60]}
    with open(os.path.join(BENCHDIR, "bench_%s.json" % stamp), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "rows": rows}, f, indent=1, ensure_ascii=False)
    md = ["# Model router bench %s" % stamp, "", "passed %d/%d, tasks with escalation %d" % (summary["passed"], summary["tasks"], summary["escalated"]), "",
          "| task | category | model | status | s | hops | tok/s | GPU% | path |", "|---|---|---|---|---|---|---|---|---|"]
    for x in rows:
        md.append("| %s | %s | %s | %s | %.1f | %d | %s | %s | %s |" % (x["id"], x["category"], (x["model"] or "-").split("/")[-1], x["status"], x["seconds"], x["hops"], x["tok_s"], x["gpu_pct"], x["path"]))
    with open(os.path.join(BENCHDIR, "bench_%s.md" % stamp), "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    return summary, rows


# ---------------------------------------------------------------------------------------------- CLI
def _task_from_args(a):
    t = {"prompt": a.prompt, "category": a.category, "allow_spill": a.allow_spill}
    if a.image:
        t["images"] = a.image
    if a.tools:
        t["tools"] = json.load(open(a.tools, encoding="utf-8"))
    if a.json_answer:
        t["needs_json"] = True
    if a.expect:
        t["expect_regex"] = a.expect
    if a.start_at:
        t["force_ladder"] = [a.start_at]
    return t


def main(argv=None):
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="saud_hub.py --router", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["plan", "route", "bench", "models", "config-check", "log"])
    ap.add_argument("prompt", nargs="?", default="")
    ap.add_argument("--category"); ap.add_argument("--image", action="append"); ap.add_argument("--tools"); ap.add_argument("--json-answer", action="store_true")
    ap.add_argument("--expect", action="append", help="regex the answer must contain"); ap.add_argument("--allow-spill", action="store_true")
    ap.add_argument("--start-at", help="force one model first (still escalates only inside the forced list)")
    ap.add_argument("--wait-lock", type=int, default=0); ap.add_argument("--keep-loaded", action="store_true")
    ap.add_argument("--only"); ap.add_argument("--last", type=int, default=20); ap.add_argument("--config"); ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    out = lambda o: print(json.dumps(o, indent=1, ensure_ascii=False) if a.json else o if isinstance(o, str) else json.dumps(o, indent=1, ensure_ascii=False))
    if a.cmd == "config-check":
        p = check_config(cfg); out({"ok": not p, "problems": p}); return 0 if not p else 1
    if a.cmd == "models":
        be = default_backend()
        try:
            inst = be.installed()
        except Exception:
            inst = set()
        ld = be.loaded(); rows = []
        for n, m in cfg["models"].items():
            rows.append({"model": n, "installed": norm_name(n) in {norm_name(x) for x in inst}, "loaded": norm_name(n) in {norm_name(x) for x in ld}, "size_gb": m["size_gb"], "ctx_max": m["ctx_max"], "vision": m["vision"], "tools": m["tools"], "tool_use": m["tool_use"], "role": m.get("role", "")})
        out(rows); return 0
    if a.cmd == "log":
        try:
            lines = open(LOGFILE, encoding="utf-8").read().splitlines()[-a.last:]
        except OSError:
            lines = []
        print("\n".join(lines)); return 0
    if a.cmd == "bench":
        s, rows = run_bench(cfg, set(a.only.split(",")) if a.only else None, a.wait_lock)
        out({"summary": s}); return 0 if s["passed"] == s["tasks"] else 2
    if not a.prompt:
        ap.error("a prompt is required")
    t = _task_from_args(a)
    if a.cmd == "plan":
        be = default_backend()
        try:
            inst = be.installed()
        except Exception:
            inst = None
        out(plan(cfg, t, inst, read_lock())); return 0
    r = route(cfg, t, wait_lock=a.wait_lock, keep_loaded=a.keep_loaded)
    out(r if a.json else {k: r[k] for k in ("status", "model", "category", "why", "escalations", "seconds", "hops", "answer", "tool_calls", "blocked_reason") if k in r})
    return 0 if r["status"] == "ok" else 2


if __name__ == "__main__":
    sys.exit(main())
