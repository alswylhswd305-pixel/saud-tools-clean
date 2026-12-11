# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for hub_modelrouter.py. A fake backend stands in for Ollama: no model is loaded, no network, no GPU."""
import json, os, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_modelrouter as R  # noqa: E402

# The planner/escalation tests below run against a frozen copy of the router table from before Qwen4/Basalt (2026-12-09), so they keep
# testing the planner logic; the live table is checked by LiveQwen4 at the end.
CFG = R.load_config(os.path.join(HERE, "model_router.test_fixture_pre_qwen4.json"))
LIVE = R.load_config()
CODER_IQ3 = "hf.co/bartowski/Qwen2.5-Coder-32B-Instruct-GGUF:IQ3_XXS"
TOOLS = [{"type": "function", "function": {"name": "calc", "parameters": {"type": "object", "properties": {"expression": {"type": "string"}}, "required": ["expression"]}}}]


class Fake:
    """script: model -> list of responses/exceptions (consumed in order)."""
    def __init__(self, script, installed=None, preloaded=()):
        self.script, self.calls, self.unloaded = script, [], []
        self._inst = installed if installed is not None else set(CFG["models"])
        self._pre = {n: {} for n in preloaded}
    def installed(self): return self._inst
    def loaded(self): return self._pre
    def gpu_share(self, n): return 100.0
    def unload(self, n): self.unloaded.append(n)
    def chat(self, model, messages, **kw):
        self.calls.append((model, kw))
        r = self.script[model].pop(0)
        if isinstance(r, Exception): raise r
        d = {"content": "", "tool_calls": [], "seconds": 0.5, "eval_count": 10, "tok_s": 20.0}; d.update(r); return d


def run(script, task, **kw):
    log = os.path.join(tempfile.mkdtemp(prefix="routertest_"), "log.jsonl")
    be = Fake(script, kw.pop("installed", None), kw.pop("preloaded", ()))
    r = R.route(CFG, task, backend=be, lock_reader=kw.pop("lock", lambda: "free"), logpath=log, sleep=lambda s: None, **kw)
    lines = [json.loads(x) for x in open(log, encoding="utf-8").read().splitlines()] if os.path.exists(log) else []
    return r, be, lines


class Config(unittest.TestCase):
    def test_real_config_valid(self): self.assertEqual(R.check_config(CFG), [])
    def test_bad_config_found(self):
        bad = json.loads(json.dumps(CFG)); bad["categories"]["code"]["ladder"].append("nope"); bad["rules"][0]["any"] = ["("]
        p = R.check_config(bad); self.assertTrue(any("unknown model nope" in x for x in p)); self.assertTrue(any("bad regex" in x for x in p))
    def test_coder_ladder_models_exist_in_ollama_names(self): self.assertIn(CODER_IQ3, CFG["models"])


class Category(unittest.TestCase):
    def cat(self, p, n=0, e=None): return R.pick_category(CFG, p, n, e)[0]
    def test_code(self):
        self.assertEqual(self.cat("What does lwzx r3,r4,r5 do in PowerPC assembly?"), "code")
        self.assertEqual(self.cat("fix this:\n```c\nint x;\n```"), "code")
    def test_image_is_vision(self): self.assertEqual(self.cat("what is this?", 1), "vision")
    def test_play(self): self.assertEqual(self.cat("Game state: battle. Choose ONE command from menu_confirm, attack"), "play")
    def test_dialect(self): self.assertEqual(self.cat("\u0634\u0644\u0648\u0646\u0643 \u064a\u0627 \u0631\u0641\u064a\u062c\u064a \u0648\u064a\u0646 \u0631\u0627\u064a\u062d"), "dialect")
    def test_code_beats_dialect(self): self.assertEqual(self.cat("\u0627\u0643\u062a\u0628 \u0644\u064a python function"), "code")
    def test_hard(self): self.assertEqual(self.cat("Design the architecture of the whole thing."), "hard")
    def test_long_is_hard(self): self.assertEqual(self.cat("word " * 4000), "hard")
    def test_general(self): self.assertEqual(self.cat("capital of France?"), "general")
    def test_explicit_wins(self): self.assertEqual(self.cat("python function", 0, "hard"), "hard")
    def test_explicit_unknown(self):
        with self.assertRaises(ValueError): self.cat("x", 0, "nonsense")
    def test_deterministic(self):
        t = {"prompt": "Plan the schedule step by step"}
        self.assertEqual(R.plan(CFG, t), R.plan(CFG, t))


class Plan(unittest.TestCase):
    def names(self, p): return [c["model"] for c in p["candidates"]]
    def skip(self, p): return {s["model"]: s["reason"] for s in p["skipped"]}
    def test_code_ladder_order(self):
        p = R.plan(CFG, {"prompt": "write python code", "category": "code"})
        self.assertEqual(self.names(p)[:3], ["qwen2.5-coder:7b", CODER_IQ3, "qwen3:14b"])
    def test_tools_skip_failed_and_prefer_proven(self):
        p = R.plan(CFG, {"prompt": "x", "category": "code", "tools": TOOLS})
        self.assertNotIn(CODER_IQ3, self.names(p)); self.assertIn("tool_use=failed", self.skip(p)[CODER_IQ3])
        self.assertEqual(self.names(p)[0], "qwen3-14b-64k")
    def test_image_needs_vision(self):
        p = R.plan(CFG, {"prompt": "what", "images": ["a.png"]})
        self.assertEqual(p["category"], "vision"); self.assertEqual(self.names(p)[0], "qwen3.5:4b")
        self.assertTrue(all(CFG["models"][n]["vision"] for n in self.names(p)))
    def test_spill_models_skipped_unless_allowed(self):
        p = R.plan(CFG, {"prompt": "x", "category": "hard"}); self.assertNotIn("qwen3.6:latest", self.names(p))
        self.assertIn("spill", self.skip(p)["qwen3.6:latest"])
        p = R.plan(CFG, {"prompt": "x", "category": "hard", "allow_spill": True}); self.assertIn("qwen3.6:latest", self.names(p))
    def test_context_too_long(self):
        p = R.plan(CFG, {"prompt": "word " * 40000, "category": "code"}); self.assertNotIn("qwen3:14b", self.names(p))
    def test_ctx_choice_and_floor(self):
        p = R.plan(CFG, {"prompt": "hi", "category": "hard"}); c = {x["model"]: x for x in p["candidates"]}
        self.assertEqual(c["qwen3:14b"]["num_ctx"], 4096); self.assertEqual(c["qwen3-14b-64k"]["num_ctx"], 16384)
    def test_vram_fit_flag(self):
        p = R.plan(CFG, {"prompt": "x", "category": "hard", "allow_spill": True}); c = {x["model"]: x for x in p["candidates"]}
        self.assertTrue(c["qwen3:14b"]["fits"]); self.assertFalse(c["qwen3.6:latest"]["fits"])
    def test_lock_busy_only_small(self):
        p = R.plan(CFG, {"prompt": "x", "category": "general"}, lock_text="SW3Z test running")
        self.assertTrue(p["lock_busy"]); self.assertEqual(self.names(p), ["qwen3.5:2b", "qwen3.5:4b"]); self.assertIn("GAME_LOCK", self.skip(p)["qwen3:14b"])
    def test_lock_busy_blocks_big_only_category(self):
        p = R.plan(CFG, {"prompt": "x", "category": "hard"}, lock_text="busy"); self.assertEqual(p["candidates"], [])
    def test_lock_free_variants(self):
        for t in ("free", "free (Salem released)", "", "free (no lock file)"): self.assertFalse(R.lock_is_busy(t))
        self.assertTrue(R.lock_is_busy("Salem: AI player run"))
    def test_not_installed_skipped(self):
        p = R.plan(CFG, {"prompt": "x", "category": "code"}, installed={"qwen3:14b"}); self.assertEqual(self.names(p), ["qwen3:14b"])
    def test_latest_tag_normalised(self):
        p = R.plan(CFG, {"prompt": "x", "category": "play"}, installed={"qwen3:14b", "qwen3-14b-64k:latest"}); self.assertEqual(self.names(p), ["qwen3:14b", "qwen3-14b-64k"])
        self.assertEqual(R.norm_name("a/b:IQ3"), "a/b:IQ3"); self.assertEqual(R.norm_name("coder32-iq3-16k"), "coder32-iq3-16k:latest")
    def test_forced_ladder_respects_lock(self):
        p = R.plan(CFG, {"prompt": "x", "force_ladder": ["qwen3:14b"]}, lock_text="busy"); self.assertEqual(p["candidates"], [])


class Validate(unittest.TestCase):
    def v(self, content="", calls=None, **t): return R.validate({"content": content, "tool_calls": calls or []}, t)
    def test_ok(self): self.assertEqual(self.v("fine"), (True, "ok"))
    def test_empty(self): self.assertEqual(self.v("  <think>x</think> ")[1], "empty answer")
    def test_refusal(self): self.assertEqual(self.v("I'm sorry, I can't help with that.")[1], "refusal")
    def test_long_text_starting_sorry_is_not_refusal(self): self.assertTrue(self.v("Sorry, but here is the answer. " + "x" * 500)[0])
    def test_json_bad(self): self.assertEqual(self.v("not json", needs_json=True)[1], "invalid JSON")
    def test_json_ok_in_text(self): self.assertTrue(self.v('ok {"cmd": "wait"} done', needs_json=True, json_keys=["cmd"])[0])
    def test_json_key_missing(self): self.assertIn("missing key", self.v('{"a":1}', needs_json=True, json_keys=["cmd"])[1])
    def test_json_enum(self): self.assertIn("not in allowed", self.v('{"cmd":"fly"}', needs_json=True, json_enum={"cmd": ["go"]})[1])
    def test_json_equals(self): self.assertIn("expected", self.v('{"h":4}', needs_json=True, json_equals={"h": 3})[1])
    def test_regex(self): self.assertIn("lacks expected", self.v("hello", expect_regex=["paris"])[1])
    def test_tool_missing_text_instead(self): self.assertIn("answered in text", self.v("calc(1+1)", tools=TOOLS)[1])
    def test_tool_unknown(self): self.assertIn("unknown tool", self.v("", [{"function": {"name": "zzz", "arguments": {}}}], tools=TOOLS)[1])
    def test_tool_missing_arg(self): self.assertIn("missing argument", self.v("", [{"function": {"name": "calc", "arguments": {}}}], tools=TOOLS)[1])
    def test_tool_ok(self): self.assertTrue(self.v("", [{"function": {"name": "calc", "arguments": {"expression": "1+1"}}}], tools=TOOLS)[0])
    def test_tool_args_string(self): self.assertTrue(self.v("", [{"function": {"name": "calc", "arguments": '{"expression":"1"}'}}], tools=TOOLS)[0])


class Route(unittest.TestCase):
    def test_first_model_ok_no_escalation(self):
        r, be, log = run({"qwen3.5:2b": [{"content": "Paris"}]}, {"prompt": "capital of France?"})
        self.assertEqual((r["status"], r["model"], r["escalations"]), ("ok", "qwen3.5:2b", 0))
        self.assertEqual([x["event"] for x in log], ["hop", "task"]); self.assertEqual(be.unloaded, ["qwen3.5:2b"])
    def test_escalate_on_bad_json_then_ok(self):
        sc = {"qwen3:14b": [{"content": "nope"}], "qwen3-14b-64k": [{"content": '{"cmd":"wait"}'}]}
        r, be, log = run(sc, {"prompt": "x", "category": "play", "needs_json": True, "json_keys": ["cmd"]})
        self.assertEqual((r["status"], r["model"], r["escalations"]), ("ok", "qwen3-14b-64k", 1))
        hops = [x for x in log if x["event"] == "hop"]; self.assertEqual(hops[0]["reason"], "invalid JSON"); self.assertFalse(hops[0]["ok"])
        self.assertIn("qwen3:14b", be.unloaded)
    def test_timeout_and_error_escalate(self):
        sc = {"qwen3:14b": [R.BackendTimeout("slow")], "qwen3-14b-64k": [R.BackendError("boom")], "qwen3.6:latest": [{"content": "yes"}]}
        r, be, log = run(sc, {"prompt": "x", "category": "hard", "allow_spill": True})
        self.assertEqual([h["reason"][:7] for h in r["hops"]], ["timeout", "error: "] + ["ok"]); self.assertEqual(r["model"], "qwen3.6:latest")
    def test_all_fail(self):
        sc = {"qwen3:14b": [{"content": ""}], "qwen3-14b-64k": [{"content": ""}]}
        r, be, log = run(sc, {"prompt": "x", "category": "play", "needs_json": True})
        self.assertEqual(r["status"], "failed"); self.assertEqual(log[-1]["status"], "failed"); self.assertEqual(log[-1]["escalations"], 1)
    def test_max_hops(self):
        sc = {n: [{"content": ""}] for n in CFG["models"]}
        r, be, log = run(sc, {"prompt": "x", "category": "code", "allow_spill": True}); self.assertEqual(len(r["hops"]), CFG["max_hops"])
    def test_tools_flow_picks_proven_and_validates(self):
        call = {"function": {"name": "calc", "arguments": {"expression": "17*23+41"}}}
        r, be, log = run({"qwen3-14b-64k": [{"tool_calls": [call]}]}, {"prompt": "x", "category": "hard", "tools": TOOLS})
        self.assertEqual((r["status"], r["model"]), ("ok", "qwen3-14b-64k")); self.assertEqual(be.calls[0][1]["tools"], TOOLS)
    def test_blocked_by_lock(self):
        r, be, log = run({}, {"prompt": "x", "category": "hard"}, lock=lambda: "busy game test")
        self.assertEqual(r["status"], "blocked"); self.assertEqual(be.calls, []); self.assertEqual(log[-1]["status"], "blocked")
    def test_wait_lock_then_proceeds(self):
        seq = iter(["busy", "busy", "free"]); 
        r, be, log = run({"qwen3:14b": [{"content": "ok"}]}, {"prompt": "x", "category": "hard"}, lock=lambda: next(seq), wait_lock=60)
        self.assertEqual(r["status"], "ok"); self.assertEqual(r["waited_lock_s"], 10)
    def test_never_unload_models_loaded_by_others(self):
        r, be, log = run({"qwen3:14b": [{"content": "ok"}]}, {"prompt": "x", "category": "hard"}, preloaded=["qwen3:14b"])
        self.assertEqual(be.unloaded, [])
    def test_first_hop_timeout_passed(self):
        r, be, log = run({"qwen3:14b": [{"content": "ok"}]}, {"prompt": "x", "category": "hard", "first_hop_timeout": 0.3})
        self.assertEqual(be.calls[0][1]["timeout"], 0.3)
    def test_empty_with_thinking_gets_clear_reason(self):
        r, be, log = run({"qwen3.5:2b": [{"content": "", "thinking_chars": 900}], "qwen3.5:4b": [{"content": "ok"}]}, {"prompt": "capital of France?"})
        self.assertIn("only thinking text", r["hops"][0]["reason"]); self.assertEqual(r["model"], "qwen3.5:4b")
    def test_dialect_model_gets_think_false(self):
        self.assertTrue(CFG["models"]["hf.co/qalduaij/lolo_Q8y_Dialect_v5_E2B:Q4_K_M"]["thinking"])
    def test_log_has_required_fields(self):
        r, be, log = run({"qwen3.5:2b": [{"content": "ok"}]}, {"prompt": "capital of France?"})
        for k in ("ts", "task", "category", "model", "reason", "seconds", "num_ctx", "hop"): self.assertIn(k, log[0])


class LiveQwen4(unittest.TestCase):
    """The live model_router.json after repointing to Qwen4 (Basalt). No network: fake backends only."""
    Q4 = "basalt:Qwen4-35B-A3B"

    def names(self, p): return [c["model"] for c in p["candidates"]]

    def test_live_config_valid(self): self.assertEqual(R.check_config(LIVE), [])

    def test_qwen4_first_for_main_categories(self):
        for cat in ("code", "play", "hard", "general"):
            p = R.plan(LIVE, {"prompt": "x", "category": cat}); self.assertEqual(self.names(p)[0], self.Q4, cat)

    def test_dialect_keeps_dialect_model_first(self):
        p = R.plan(LIVE, {"prompt": "x", "category": "dialect"}); self.assertEqual(self.names(p)[:2], ["hf.co/qalduaij/lolo_Q8y_Dialect_v5_E2B:Q4_K_M", self.Q4])

    def test_vision_qwen4_then_ollama_vision(self):
        p = R.plan(LIVE, {"prompt": "what do you see", "images": ["a.png"]})
        self.assertEqual(p["category"], "vision"); self.assertEqual(self.names(p)[:3], [self.Q4, "qwen3.5:4b", "gemma4:12b"])

    def test_basalt_down_falls_back_to_ollama(self):
        inst = set(LIVE["models"]) - {self.Q4}
        for cat in ("code", "play", "hard", "general"):
            p = R.plan(LIVE, {"prompt": "x", "category": cat}, installed=inst)
            self.assertNotIn(self.Q4, self.names(p)); self.assertIn("qwen3:14b", self.names(p), cat)
        p = R.plan(LIVE, {"prompt": "x", "category": "vision"}, installed=inst); self.assertEqual(self.names(p)[0], "qwen3.5:4b")

    def test_removed_models_not_in_live_table(self):
        for n in ("qwen3.6:latest", "qwen2.5-coder:32b", "qwen2.5-coder:7b", "qwen3.5:2b", "llama3.1:8b"):
            self.assertNotIn(n, LIVE["models"])

    def test_loopback_only(self):
        with self.assertRaises(ValueError): R.BasaltBackend("http://" + ".".join(["192", "168", "1", "5"]) + ":8080/v1")
        with self.assertRaises(ValueError): R.BasaltBackend("https://example.com/v1")
        R.BasaltBackend("http://127.0.0.1:8080/v1")

    def test_multibackend_dispatch_and_one_side_down(self):
        class O:
            def installed(self): return {"qwen3:14b"}
            def loaded(self): return {}
            def gpu_share(self, n): return 100.0
            def unload(self, n): self.u = n
            def chat(self, model, messages, **kw): return {"content": "ollama:" + model}
        class B:
            def installed(self): return {"basalt:Qwen4-35B-A3B"}
            def loaded(self): return {}
            def gpu_share(self, n): return None
            def unload(self, n): pass
            def chat(self, model, messages, **kw): return {"content": "basalt:" + model}
        class Down(B):
            def installed(self): raise OSError("refused")
        m = R.MultiBackend(O(), B())
        self.assertEqual(m.installed(), {"qwen3:14b", "basalt:Qwen4-35B-A3B"})
        self.assertEqual(m.chat("basalt:Qwen4-35B-A3B", [])["content"], "basalt:basalt:Qwen4-35B-A3B"); self.assertEqual(m.chat("qwen3:14b", [])["content"], "ollama:qwen3:14b")
        self.assertEqual(R.MultiBackend(O(), Down()).installed(), {"qwen3:14b"})
        class ODown(O):
            def installed(self): raise OSError("refused")
        self.assertEqual(R.MultiBackend(ODown(), B()).installed(), {"basalt:Qwen4-35B-A3B"})
        with self.assertRaises(OSError): R.MultiBackend(ODown(), Down()).installed()

    def test_route_end_to_end_with_basalt_then_fallback(self):
        log = os.path.join(tempfile.mkdtemp(prefix="routertest_"), "log.jsonl")
        class F:
            def __init__(s): s.calls = []
            def installed(s): return set(LIVE["models"])
            def loaded(s): return {}
            def gpu_share(s, n): return None
            def unload(s, n): pass
            def chat(s, model, messages, **kw):
                s.calls.append(model)
                if model.startswith("basalt:"): raise R.BackendError("connection: refused")
                return {"content": "hello", "tool_calls": [], "seconds": 0.1, "eval_count": 5, "tok_s": 50.0}
        be = F()
        r = R.route(LIVE, {"prompt": "x", "category": "general"}, backend=be, lock_reader=lambda: "free", logpath=log, sleep=lambda s: None)
        self.assertEqual((r["status"], r["model"], r["escalations"]), ("ok", "qwen3:14b", 1)); self.assertEqual(be.calls[0], self.Q4)


if __name__ == "__main__":
    unittest.main(verbosity=1)