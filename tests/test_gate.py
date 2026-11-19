"""DECISIONS D33: a call is reserved BEFORE it is sent, per attempt, across all workers; retries count; the attempt log reconciles with the daily counter."""
import tempfile
import threading
import time
import unittest
from pathlib import Path

from evicf.llm.backends import LLMResponse
from evicf.llm.cache import LLMCache
from evicf.llm.client import LLMClient
from evicf.llm.ledger import AttemptLog, CallGate, CallLimitReached, SpendCapReached, reconcile_day
from evicf.llm.limits import DailyCounter, DailyQuotaExhausted


class Slow:
    """A backend that takes a moment (so several workers are really in flight at once) and counts every call it receives."""

    name, model = "fake", "fake-1"

    def __init__(self, fail_first=0, in_tok=1000, out_tok=100):
        self.calls, self.fail_first, self.in_tok, self.out_tok = 0, fail_first, in_tok, out_tok
        self.lock = threading.Lock()

    def generate(self, system, prompt, temperature, json_mode):
        with self.lock:
            self.calls += 1
            n = self.calls
        time.sleep(0.01)
        if n <= self.fail_first:
            raise RuntimeError("500 Internal Server Error")
        return LLMResponse('{"ok": 1}', self.in_tok, self.out_tok)


def make(tmp, backend, run_limit=None, spend_cap=None, daily=1000):
    d = Path(tmp)
    gate = CallGate(d / "ledger.json", 0.30, 2.50, spend_cap_usd=spend_cap, run_limit=run_limit)
    counter = DailyCounter(d / "daily.json", daily)
    log = AttemptLog(d / "attempts.jsonl")
    c = LLMClient(backend, LLMCache(":memory:"), max_retries=3, sleep=lambda s: None, counter=counter, gate=gate, attempt_log=log)
    return c, gate, counter, d / "attempts.jsonl"


class TestGate(unittest.TestCase):
    def test_parallel_workers_can_never_pass_the_run_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            b = Slow()
            c, gate, counter, _ = make(tmp, b, run_limit=10)
            sent, refused = [], []

            def work(i):
                for j in range(10):
                    try:
                        c.complete(f"prompt {i}-{j}")
                        sent.append(1)
                    except CallLimitReached:
                        refused.append(1)

            ts = [threading.Thread(target=work, args=(i,)) for i in range(4)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            self.assertEqual(b.calls, 10)  # exactly the limit, not 10 plus the calls that were in flight
            self.assertEqual(counter.used(), 10)
            self.assertEqual(len(sent), 10)
            self.assertEqual(len(refused), 30)

    def test_retries_and_repairs_each_count_as_a_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            b = Slow(fail_first=2)  # two server errors, then success: 3 attempts for one answer
            c, gate, counter, log = make(tmp, b)
            c.complete("p")
            self.assertEqual(b.calls, 3)
            self.assertEqual(counter.used(), 3)
            self.assertEqual(gate.reserved, 3)
            self.assertEqual([r["outcome"] for r in AttemptLog.read(log)], ["server_500", "server_500", "ok"])

    def test_limit_applies_to_retries_too(self):
        with tempfile.TemporaryDirectory() as tmp:
            b = Slow(fail_first=5)
            c, gate, counter, _ = make(tmp, b, run_limit=2)
            with self.assertRaises(CallLimitReached):
                c.complete("p")
            self.assertEqual(b.calls, 2)

    def test_attempt_log_reconciles_with_the_daily_counter(self):
        with tempfile.TemporaryDirectory() as tmp:
            b = Slow(fail_first=1)
            c, gate, counter, log = make(tmp, b)
            for i in range(6):
                c.complete(f"prompt {i}")
            r = reconcile_day(counter, log)
            self.assertTrue(r["ok"], r)
            self.assertEqual((r["counter_used"], r["attempt_log_rows"]), (7, 7))

    def test_spend_is_settled_from_real_tokens_and_capped_including_in_flight(self):
        with tempfile.TemporaryDirectory() as tmp:
            b = Slow(in_tok=1_000_000, out_tok=100_000)  # one call = 0.30 + 0.25 = $0.55
            c, gate, counter, _ = make(tmp, b, spend_cap=1.0)
            c.expected_out_tokens = 10
            c.complete("a")
            self.assertAlmostEqual(gate.spend(), 0.55, places=6)
            c.complete("b")
            self.assertAlmostEqual(gate.spend(), 1.10, places=6)
            with self.assertRaises(SpendCapReached):  # spend (1.10) is already over the cap of 1.0: nothing more is sent
                c.complete("c")
            self.assertEqual(b.calls, 2)
            self.assertEqual(gate.status()["billed_calls"], 2)

    def test_ledger_survives_a_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            c, gate, _, _ = make(tmp, Slow())
            c.complete("a")
            spent = gate.spend()
            again = CallGate(Path(tmp) / "ledger.json", 0.30, 2.50)
            self.assertAlmostEqual(again.spend(), spent)

    def test_daily_refusal_gives_the_reservation_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            c, gate, counter, _ = make(tmp, Slow(), daily=1)
            c.complete("a")
            with self.assertRaises(DailyQuotaExhausted):
                c.complete("b")
            self.assertEqual(gate.reserved, 1)  # the refused attempt was never sent, so it is not counted
            self.assertEqual(gate.status()["pending_usd"], 0.0)


if __name__ == "__main__":
    unittest.main()


class TestBillingAndAblation(unittest.TestCase):
    def test_billing_messages_are_recognised_but_ordinary_429_text_is_not(self):
        from evicf.llm.ledger import is_billing_error

        self.assertTrue(is_billing_error(402, "x"))
        self.assertTrue(is_billing_error(429, "Your prepayment credits are depleted. Please go to AI Studio"))
        self.assertFalse(is_billing_error(429, "Quota exceeded for metric ... please check your plan and billing details"))
        self.assertFalse(is_billing_error(500, "Internal error"))

    def test_a_billing_error_stops_at_once_and_is_not_retried(self):
        from evicf.llm.ledger import BillingError

        class Broke:
            name, model, calls = "fake", "fake-1", 0

            def generate(self, system, prompt, temperature, json_mode):
                self.calls += 1
                raise RuntimeError("402 Payment Required")

        with tempfile.TemporaryDirectory() as tmp:
            b = Broke()
            c, gate, counter, _ = make(tmp, b)
            with self.assertRaises(BillingError):
                c.complete("p")
            self.assertEqual(b.calls, 1)

    def test_a_402_is_logged_as_billing_error_not_as_a_rate_limit(self):  # D40 (B1): the attempt log used to label HTTP 402 replies 'rate_limit_429'
        from evicf.llm.health import classify_error
        from evicf.llm.ledger import AttemptLog, BillingError

        class E(Exception):
            def __init__(self, msg, code):
                super().__init__(msg)
                self.code = code

        self.assertEqual(classify_error(E("402 RESOURCE_EXHAUSTED. Your prepayment credits are depleted.", 402)).cls, "billing_error")
        self.assertEqual(classify_error(E("429 RESOURCE_EXHAUSTED PerMinute retryDelay: '20s' check your plan and billing details", 429)).cls, "rate_limit_429")

        class Broke:
            name, model, calls = "fake", "fake-1", 0

            def generate(self, system, prompt, temperature, json_mode):
                self.calls += 1
                raise E("402 RESOURCE_EXHAUSTED. Your prepayment credits are depleted.", 402)

        with tempfile.TemporaryDirectory() as tmp:
            c, gate, counter, attempts = make(tmp, Broke())
            with self.assertRaises(BillingError):
                c.complete("p")
            rows = AttemptLog.read(attempts)
            self.assertEqual([r["outcome"] for r in rows], ["billing_error"])

    def test_relabelling_the_saved_log_keeps_the_row_count(self):
        import json
        import sys
        from pathlib import Path

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from fix_attempt_log_labels import relabel

        with tempfile.TemporaryDirectory() as tmp:
            ap, hp = Path(tmp) / "a.jsonl", Path(tmp) / "h.jsonl"
            ap.write_text("".join(json.dumps(r) + "\n" for r in (
                {"ts": "2026-11-02T20:16:16+00:00", "scenario_id": "s1", "system": "evicf", "outcome": "rate_limit_429"},
                {"ts": "2026-11-02T20:16:30+00:00", "scenario_id": "s2", "system": "evicf", "outcome": "rate_limit_429"},  # a genuine 429: no billing row -> untouched
                {"ts": "2026-11-02T20:16:40+00:00", "scenario_id": "s3", "system": "evicf", "outcome": "ok"})), encoding="utf-8")
            hp.write_text(json.dumps({"ts": "2026-11-02T20:16:16+00:00", "scenario_id": "s1", "system": "evicf", "http_status": 402, "raw_error": "402 RESOURCE_EXHAUSTED"}) + "\n", encoding="utf-8")
            n, before, after, rows = relabel(ap, hp)
        self.assertEqual((n, rows), (1, 3))
        self.assertEqual(dict(after), {"billing_error": 1, "rate_limit_429": 1, "ok": 1})

    def test_the_ablation_system_never_calls_the_counterfactual_agent(self):
        from evicf.agents.mock import mock_client
        from evicf.agents.pipeline import AGENTS_OF, run_case

        self.assertEqual(AGENTS_OF["evicf_nocf"], ("analyst", "requester"))
        res = run_case("syn-0001", "evicf_nocf", "anon", 0.3, False, client=mock_client(), allow_fallback=False)
        agents = [e["agent"] for e in res.trace if e["type"] == "call_finished"]
        self.assertNotIn("counterfactual", agents)
        self.assertIn("analyst", agents)
        self.assertEqual(res.system, "evicf_nocf")
        self.assertEqual(res.final.counterfactuals, [])
