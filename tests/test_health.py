import json
import tempfile
import unittest
from pathlib import Path

from _fixtures import make_case_data
from evicf.agents.mock import mock_backend, mock_client, respond
from evicf.agents.pipeline import CaseRunError, run_case
from evicf.config import Settings
from evicf.eval.metrics import row_from_case_result, summarise
from evicf.llm.backends import LLMResponse, MockBackend
from evicf.llm.cache import LLMCache
from evicf.llm.client import LLMClient, LLMOutputError
from evicf.llm.health import (
    BACKOFF_S, CLASSES, CircuitBreaker, CircuitBreakerOpen, HealthLog, InfraError, SafetyBlocked, classify_error,
)
from evicf.llm.limits import DailyCounter, DailyQuotaExhausted
from evicf.runner import Job, run_jobs


class Err(Exception):
    def __init__(self, msg, code=None):
        super().__init__(msg)
        self.code = code


class TestClassify(unittest.TestCase):
    def test_every_class_the_owner_listed(self):
        cases = {
            "rate_limit_429": Err("429 RESOURCE_EXHAUSTED PerMinute retryDelay: '20s'", 429),
            "quota_daily": Err("429 RESOURCE_EXHAUSTED GenerateRequestsPerDay", 429),
            "server_500": Err("500 INTERNAL. {'error': {'message': 'Internal error encountered.'}}", 500),
            "server_503": Err("503 UNAVAILABLE. The model is overloaded", 503),
            "deadline_504": Err("504 DEADLINE_EXCEEDED. Deadline expired", 504),
            "timeout": TimeoutError("ReadTimeout: the request took longer than 120 s"),
            "empty_response": RuntimeError("empty response"),
            "safety_block": SafetyBlocked("blocked: SAFETY"),
            "other": ValueError("something nobody expected"),
        }
        for want, exc in cases.items():
            self.assertEqual(classify_error(exc).cls, want, want)
        self.assertEqual({"invalid_json_repaired", "invalid_json_failed", "schema_mismatch"} | set(cases), set(CLASSES))

    def test_status_and_retry_after_and_raw_text_are_kept(self):
        i = classify_error(Err("429 RESOURCE_EXHAUSTED PerMinute retryDelay: '37s'", 429))
        self.assertEqual((i.status, i.retry_after_s), (429, 37.0))
        self.assertIn("Err", i.text)
        self.assertEqual(classify_error(Err("boom", 502)).status, 502)

    def test_a_number_deep_in_the_message_is_not_a_status(self):
        self.assertIsNone(classify_error(ValueError("the reply could not be understood because it was cut off " + "x " * 40 + "after 500 tokens of reasoning")).status)


class Flaky:
    name, model = "gemini", "m"

    def __init__(self, errors, text='{"ok": 1}'):
        self.errors, self.text, self.calls = list(errors), text, 0

    def generate(self, system, prompt, temperature, json_mode):
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return LLMResponse(self.text, 10, 20)


def client(backend, **kw):
    slept = []
    d = tempfile.TemporaryDirectory()
    kw.setdefault("health", HealthLog(Path(d.name) / "h.jsonl"))
    c = LLMClient(backend, LLMCache(":memory:"), sleep=slept.append, **kw)
    c._tmp, c.slept = d, slept
    c.context = {"scenario_id": "syn-1", "system": "evicf", "agent": "analyst"}
    return c


class TestHandlingRules(unittest.TestCase):
    def rows(self, c):
        return HealthLog.read(c.health.path)

    def test_a_per_minute_429_waits_as_told_and_is_never_an_error(self):
        b = Flaky([Err("429 PerMinute retryDelay: '12s'", 429)] * 20)  # more than 12 consecutive waits would be a different story
        b.errors = b.errors[:3]
        c = client(b)
        self.assertEqual(c.complete("p"), '{"ok": 1}')
        self.assertTrue(all(12 <= s <= 13.5 for s in c.slept))
        self.assertEqual([r["class"] for r in self.rows(c)], ["rate_limit_429"] * 3)
        self.assertTrue(all(r["recovered"] and r["retry_delay_s"] == 12.0 for r in self.rows(c)))
        self.assertEqual(c.stats["live_calls"], 1)

    def test_it_does_not_wait_forever_on_a_429(self):
        c = client(Flaky([Err("429 PerMinute", 429)] * 100))
        with self.assertRaises(InfraError):
            c.complete("p")

    def test_the_daily_quota_stops_cleanly_and_is_logged_as_not_recovered(self):
        with tempfile.TemporaryDirectory() as d:
            counter = DailyCounter(Path(d) / "c.json", 450)
            c = client(Flaky([Err("429 RESOURCE_EXHAUSTED GenerateRequestsPerDay", 429)]), counter=counter)
            with self.assertRaises(DailyQuotaExhausted):
                c.complete("p")
            self.assertEqual([(r["class"], r["recovered"]) for r in self.rows(c)], [("quota_daily", False)])
            self.assertEqual(counter.remaining(), 0)

    def test_server_errors_retry_three_times_with_backoff_5_15_45_then_fail_as_infra(self):
        b = Flaky([Err("500 INTERNAL", 500)] * 10)
        c = client(b)
        with self.assertRaises(InfraError) as cm:
            c.complete("p")
        self.assertEqual(c.slept, [5.0, 15.0, 45.0])
        self.assertEqual(b.calls, 4)  # first try + 3 retries
        self.assertEqual(cm.exception.cls, "server_500")
        rows = self.rows(c)
        self.assertEqual([r["attempt"] for r in rows], [1, 2, 3, 4])
        self.assertEqual([r["retry_delay_s"] for r in rows], [5.0, 15.0, 45.0, None])
        self.assertTrue(all(r["recovered"] is False for r in rows))

    def test_a_server_error_that_recovers_is_logged_as_recovered(self):
        c = client(Flaky([Err("503 UNAVAILABLE", 503), Err("504 DEADLINE_EXCEEDED", 504)]))
        self.assertEqual(c.complete("p"), '{"ok": 1}')
        self.assertEqual([(r["class"], r["recovered"]) for r in self.rows(c)], [("server_503", True), ("deadline_504", True)])

    def test_our_own_timeout_and_an_empty_reply_follow_the_same_rule(self):
        for exc, cls in ((TimeoutError("ReadTimeout"), "timeout"), (RuntimeError("empty response"), "empty_response")):
            c = client(Flaky([exc] * 10))
            with self.assertRaises(InfraError) as cm:
                c.complete("p")
            self.assertEqual(cm.exception.cls, cls)

    def test_a_safety_block_is_not_retried(self):
        b = Flaky([SafetyBlocked("blocked")] * 3)
        c = client(b)
        with self.assertRaises(SafetyBlocked):
            c.complete("p")
        self.assertEqual(b.calls, 1)
        self.assertEqual(self.rows(c)[0]["class"], "safety_block")

    def test_wasted_tokens_are_recorded_for_bad_json_and_everything_has_a_label(self):
        c = client(Flaky([], text="not json at all"))
        with self.assertRaises(LLMOutputError):
            c.complete_json("p", lambda o: o, system="s")
        rows = self.rows(c)
        self.assertEqual([r["class"] for r in rows], ["invalid_json_failed"] * 2)
        self.assertEqual((rows[0]["in_tokens_wasted"], rows[0]["out_tokens_wasted"]), (10, 20))
        self.assertTrue(all(r["scenario_id"] == "syn-1" and r["agent"] == "analyst" and r["system"] == "evicf" and r["model"] == "m" for r in rows))

    def test_json_that_the_repair_fixes_is_logged_as_repaired(self):
        replies = iter(['{"a": ', '{"a": 1}'])

        class Seq(Flaky):
            def generate(self, *a):
                return LLMResponse(next(replies), 5, 6)

        c = client(Seq([]))
        self.assertEqual(c.complete_json("p", lambda o: o), {"a": 1})
        self.assertEqual([(r["class"], r["recovered"]) for r in self.rows(c)], [("invalid_json_repaired", True)])

    def test_valid_json_with_the_wrong_fields_is_a_schema_mismatch(self):
        from evicf.agents.models import AnalystOutput

        c = client(Flaky([], text='{"hello": "world"}'))
        with self.assertRaises(LLMOutputError):
            c.complete_json("p", AnalystOutput.model_validate)
        self.assertEqual({r["class"] for r in self.rows(c)}, {"schema_mismatch"})

    def test_raw_error_text_is_truncated_to_300_characters(self):
        c = client(Flaky([ValueError("x" * 2000)] * 10), max_retries=0)
        with self.assertRaises(InfraError):
            c.complete("p")
        self.assertLessEqual(len(self.rows(c)[0]["raw_error"]), 300)

    def test_nothing_is_hidden_an_unknown_error_is_logged_as_other_with_its_message(self):
        c = client(Flaky([ValueError("something nobody expected")] * 10), max_retries=0)
        with self.assertRaises(InfraError):
            c.complete("p")
        r = self.rows(c)[0]
        self.assertEqual(r["class"], "other")
        self.assertIn("something nobody expected", r["raw_error"])


class TestCircuitBreaker(unittest.TestCase):
    def setUp(self):
        self.t, self.slept = [0.0], []

        def sleep(s):
            self.slept.append(s)
            self.t[0] += s

        self.b = CircuitBreaker(clock=lambda: self.t[0], sleep=sleep)

    def test_five_failures_pause_five_minutes(self):
        for _ in range(4):
            self.b.record(False)
        self.b.before_call()
        self.assertEqual(self.slept, [])
        self.b.record(False)
        self.b.before_call()
        self.assertEqual(self.slept, [300.0])

    def test_a_success_resets_everything(self):
        for _ in range(4):
            self.b.record(False)
        self.b.record(True)
        for _ in range(4):
            self.b.record(False)
        self.b.before_call()
        self.assertEqual(self.slept, [])

    def test_three_trips_in_a_row_stop_the_run(self):
        for _ in range(5):
            self.b.record(False)  # trip 1
        self.b.before_call()
        self.b.record(False)  # the probe after the pause fails: trip 2
        self.b.before_call()
        with self.assertRaises(CircuitBreakerOpen):
            self.b.record(False)  # trip 3
        self.assertEqual(self.slept, [300.0, 300.0])

    def test_a_successful_probe_closes_it(self):
        for _ in range(5):
            self.b.record(False)
        self.b.before_call()
        self.b.record(True)
        self.assertEqual((self.b.trips, self.b.consecutive, self.b.half_open), (0, 0, False))

    def test_the_client_feeds_it_but_429_does_not(self):
        c = client(Flaky([Err("429 PerMinute", 429)] * 8 + [Err("500 INTERNAL", 500)] * 10), breaker=self.b, max_retries=0)
        with self.assertRaises(InfraError):
            c.complete("p")
        self.assertEqual(self.b.consecutive, 1)  # eight 429 waits did not count; one 500 did

    def test_an_open_breaker_surfaces_as_its_own_exception_through_the_client(self):
        c = client(Flaky([Err("500 INTERNAL", 500)] * 100), breaker=self.b, max_retries=3)
        with self.assertRaises(CircuitBreakerOpen):
            for _ in range(6):
                try:
                    c.complete("p")
                except InfraError:
                    pass


class TestFailedCasesAreNotScored(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data, cls.real, cls.syn = make_case_data()

    @classmethod
    def tearDownClass(cls):
        cls.data.close()

    def failing_client(self, exc):
        def boom(system, prompt):
            raise exc

        return LLMClient(MockBackend(responder=boom), LLMCache(":memory:"), max_retries=0, sleep=lambda s: None)

    def test_each_failure_kind_is_carried_on_the_error(self):
        for exc, kind in ((RuntimeError("500 INTERNAL"), "failed_infra"), (SafetyBlocked("blocked"), "failed_safety")):
            with self.assertRaises(CaseRunError) as cm:
                run_case(self.syn[0], "evicf", "anon", 0, client=self.failing_client(exc), data=self.data, allow_fallback=False)
            self.assertEqual(cm.exception.kind, kind)

    def test_unfixable_json_is_failed_format(self):
        c = LLMClient(MockBackend(responder=lambda s, p: "not json"), LLMCache(":memory:"), sleep=lambda s: None)
        with self.assertRaises(CaseRunError) as cm:
            run_case(self.syn[0], "baseline_single", "anon", 0, client=c, data=self.data, allow_fallback=False)
        self.assertEqual(cm.exception.kind, "failed_format")

    def test_the_runner_reports_failed_cases_apart_from_answers_and_keeps_going(self):
        calls = {"n": 0}

        def sometimes(system, prompt):
            calls["n"] += 1
            if calls["n"] % 3 == 0:
                raise RuntimeError("503 UNAVAILABLE")
            return respond(system, prompt)

        c = LLMClient(MockBackend(responder=sometimes), LLMCache(":memory:"), max_retries=0, sleep=lambda s: None)
        jobs = [Job(s, "baseline_single", "anon", 0, False) for s in (self.syn + self.real)[:9]]
        rep = run_jobs(jobs, c, Settings(), workers=1, allowed_ids=set(self.syn + self.real), data_factory=lambda: self.data)
        self.assertEqual(len(rep.done) + len(rep.failures), 9)
        self.assertEqual(len(rep.failures), 3)
        self.assertEqual(rep.failed_by_kind, {"failed_infra": 3})
        # a failed case is in neither the right nor the wrong column: metrics are computed from completed cases only, with the failure count shown separately
        m = summarise([row_from_case_result(r) for r in rep.done], with_ci=False)
        self.assertEqual(m["n"], 6)
        self.assertEqual(sum(1 for r in rep.done if r.correct) / 6, m["accuracy"])

    def test_the_breaker_stops_the_whole_run_and_says_why(self):
        b = CircuitBreaker(threshold=2, pause_s=0.0, max_trips=2, sleep=lambda s: None)

        def boom(system, prompt):
            raise RuntimeError("500 INTERNAL")

        c = LLMClient(MockBackend(responder=boom), LLMCache(":memory:"), max_retries=0, sleep=lambda s: None, breaker=b)
        jobs = [Job(s, "baseline_single", "anon", 0, False) for s in (self.syn + self.real)[:12]]
        rep = run_jobs(jobs, c, Settings(), workers=1, allowed_ids=set(self.syn + self.real), data_factory=lambda: self.data)
        self.assertIn("CircuitBreakerOpen", rep.stopped)
        self.assertLess(len(rep.failures), 12)  # it stopped instead of failing every remaining case


class TestResume(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data, cls.real, cls.syn = make_case_data()

    @classmethod
    def tearDownClass(cls):
        cls.data.close()

    def jobs(self, n=6):
        return [Job(s, "evicf", "anon", 0, False) for s in (self.syn + self.real)[:n]]

    def go(self, d, client, jobs, **kw):
        return run_jobs(jobs, client, Settings(), workers=1, out_dirs=(Path(d),), allowed_ids=set(self.syn + self.real), data_factory=lambda: self.data, **kw)

    def test_a_rerun_skips_completed_cases_and_calls_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            first = self.go(d, mock_client(), self.jobs())
            c2 = mock_client()
            second = self.go(d, c2, self.jobs())
            self.assertEqual((len(first.done), second.resumed, len(second.done)), (6, 6, 6))
            self.assertEqual(c2.stats["live_calls"], 0)
            self.assertEqual([r.final for r in first.done], [r.final for r in second.done])

    def test_a_stopped_run_can_be_resumed_and_the_progress_file_says_what_is_left(self):
        with tempfile.TemporaryDirectory() as d:
            counter = DailyCounter(Path(d) / "c.json", limit=6)
            c = LLMClient(mock_backend(), LLMCache(":memory:"), counter=counter)
            rep = self.go(d, c, self.jobs(6))
            self.assertIn("DailyQuotaExhausted", rep.stopped)
            prog = json.loads((Path(d) / "progress.json").read_text())
            self.assertEqual(len(prog["completed"]) + len(prog["still_to_run"]), 6)
            self.assertTrue(prog["still_to_run"])
            self.assertIn("DailyQuotaExhausted", prog["stopped"])
            counter2 = DailyCounter(Path(d) / "c2.json", limit=1000)  # "after the reset"
            c3 = LLMClient(mock_backend(), LLMCache(":memory:"), counter=counter2)
            rep2 = self.go(d, c3, self.jobs(6))
            self.assertEqual((len(rep2.done), rep2.resumed), (6, len(prog["completed"])))
            self.assertIsNone(rep2.stopped)

    def test_a_result_from_different_prompts_is_not_reused(self):
        with tempfile.TemporaryDirectory() as d:
            self.go(d, mock_client(), self.jobs(2))
            f = next(Path(d).glob("*evicf*.json"))
            data = json.loads(f.read_text())
            data["condition"]["prompt_hashes"]["analyst"] = "0" * 64  # as if the prompt had been edited since
            f.write_text(json.dumps(data))
            c = mock_client()
            rep = self.go(d, c, self.jobs(2))
            self.assertEqual(rep.resumed, 1)
            self.assertGreater(c.stats["live_calls"], 0)

    def test_a_failed_case_is_listed_for_a_rerun_in_the_progress_file(self):
        with tempfile.TemporaryDirectory() as d:
            def boom(system, prompt):
                raise RuntimeError("503 UNAVAILABLE")

            c = LLMClient(MockBackend(responder=boom), LLMCache(":memory:"), max_retries=0, sleep=lambda s: None)
            rep = self.go(d, c, self.jobs(2))
            prog = json.loads((Path(d) / "progress.json").read_text())
            self.assertEqual(len(prog["failed_to_run"]), 2)
            self.assertEqual(prog["failed_to_run"][0]["kind"], "failed_infra")
            self.assertEqual(len(rep.done), 0)


if __name__ == "__main__":
    unittest.main()
