import tempfile
import threading
import unittest
from pathlib import Path

from evicf.config import MODEL_LIMITS, UNKNOWN_MODEL_LIMITS, Settings
from evicf.llm.backends import LLMResponse, SystemInstructionUnsupported, is_system_instruction_error
from evicf.llm.cache import LLMCache
from evicf.llm.client import LLMClient
from evicf.llm.limits import DailyCounter, DailyQuotaExhausted, QuotaLimiter, estimate_tokens


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


class TestModelLimitsInConfig(unittest.TestCase):
    def test_the_owners_dashboard_numbers_are_stored_per_model(self):
        self.assertEqual((MODEL_LIMITS["gemini-3.5-flash-lite"].rpm, MODEL_LIMITS["gemini-3.5-flash-lite"].tpm, MODEL_LIMITS["gemini-3.5-flash-lite"].rpd), (15, 250_000, 500))
        for m in ("gemma-4-26b-a4b-it", "gemma-4-31b-it"):
            self.assertEqual((MODEL_LIMITS[m].rpm, MODEL_LIMITS[m].tpm, MODEL_LIMITS[m].rpd), (30, 16_000, 14_400))

    def test_effective_caps_are_85_percent_per_minute_and_90_percent_per_day(self):
        s = Settings(model="gemma-4-31b-it")
        self.assertEqual((s.rpm_cap(), s.tpm_cap(), s.daily_cap()), (25, 13_600, 12_960))
        f = Settings(model="gemini-3.5-flash-lite")
        self.assertEqual((f.rpm_cap(), f.tpm_cap(), f.daily_cap()), (12, 212_500, 450))
        self.assertLessEqual(f.rpm_cap(), 0.85 * 15)  # never above 85%

    def test_unknown_model_gets_the_strictest_limits_and_its_own_counter(self):
        s = Settings(model="some-new-model")
        self.assertEqual(s.limits(), UNKNOWN_MODEL_LIMITS)
        self.assertEqual(s.tpm_cap(), int(16_000 * 0.85))
        self.assertNotEqual(s.counter_path(), Settings(model="gemma-4-31b-it").counter_path())

    def test_each_model_has_its_own_counter_file(self):
        s = Settings()
        paths = {s.counter_path(m) for m in MODEL_LIMITS}
        self.assertEqual(len(paths), 3)
        self.assertTrue(all("daily_calls__" in p.name for p in paths))


class TestQuotaLimiter(unittest.TestCase):
    def test_the_token_budget_binds_before_the_request_budget(self):
        clk = FakeClock()
        lim = QuotaLimiter(rpm=100, tpm=10_000, window_s=61.0, clock=clk.now, sleep=clk.sleep)  # like Gemma: tokens, not requests, are scarce
        stamps = []
        for _ in range(6):
            lim.acquire(3_000)
            stamps.append(clk.t)
        self.assertEqual(stamps[:3], [0.0, 0.0, 0.0])  # 3 x 3000 = 9000 fit in one minute
        self.assertGreaterEqual(stamps[3], 61.0)  # the 4th needs the first to leave the window
        for s in stamps:
            window = [x for x in stamps if s <= x < s + 60]
            self.assertLessEqual(len(window) * 3_000, 10_000)

    def test_settle_corrects_the_estimate_with_the_real_usage(self):
        clk = FakeClock()
        lim = QuotaLimiter(rpm=100, tpm=10_000, clock=clk.now, sleep=clk.sleep)
        lim.acquire(9_000)
        lim.settle(1_000)  # the model used far less than estimated
        self.assertEqual(lim.tokens_in_window(), 1_000)
        lim.acquire(8_000)
        self.assertEqual(clk.t, 0.0)  # fits at once now

    def test_hidden_reasoning_counts_when_the_real_usage_is_larger(self):
        clk = FakeClock()
        lim = QuotaLimiter(rpm=100, tpm=10_000, clock=clk.now, sleep=clk.sleep)
        lim.acquire(1_000)
        lim.settle(9_500)  # input + output + reasoning turned out big
        lim.acquire(1_000)
        self.assertGreaterEqual(clk.t, 61.0)

    def test_a_request_larger_than_the_whole_budget_does_not_wait_forever(self):
        clk = FakeClock()
        lim = QuotaLimiter(rpm=10, tpm=1_000, clock=clk.now, sleep=clk.sleep)
        self.assertEqual(lim.acquire(5_000), 0.0)

    def test_request_budget_still_applies(self):
        clk = FakeClock()
        lim = QuotaLimiter(rpm=3, tpm=1_000_000, clock=clk.now, sleep=clk.sleep)
        for _ in range(4):
            lim.acquire(10)
        self.assertGreaterEqual(clk.t, 61.0)

    def test_threads_share_the_token_budget(self):
        lim = QuotaLimiter(rpm=1000, tpm=3_000, window_s=0.4)
        stamps, lock = [], threading.Lock()

        def work():
            import time

            for _ in range(3):
                lim.acquire(1_000)
                with lock:
                    stamps.append(time.monotonic())
                lim.settle(1_000)

        ts = [threading.Thread(target=work) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        stamps.sort()
        self.assertEqual(len(stamps), 12)
        for s in stamps:
            self.assertLessEqual(sum(1 for x in stamps if s <= x < s + 0.4), 3)

    def test_estimate_is_conservative_and_grows_with_the_prompt(self):
        self.assertEqual(estimate_tokens("a" * 3000, "b" * 3000, 800), 2_800)
        self.assertGreater(estimate_tokens("", "x" * 6000, 0), estimate_tokens("", "x" * 3000, 0))


class TestSystemInstructionFallback(unittest.TestCase):
    def test_error_detection(self):
        self.assertTrue(is_system_instruction_error(Exception("400 INVALID_ARGUMENT: Developer instruction is not enabled for models/gemma-4")))
        self.assertTrue(is_system_instruction_error(Exception("system_instruction is not supported for this model")))
        self.assertFalse(is_system_instruction_error(Exception("429 RESOURCE_EXHAUSTED quota")))
        self.assertFalse(is_system_instruction_error(Exception("connection reset")))

    def test_client_retries_once_after_the_backend_switches_to_inline_and_counts_both_attempts(self):
        class Gemmaish:
            name, model = "gemini", "gemma-x"
            system_mode = "native"
            calls = 0

            def generate(self, system, prompt, temperature, json_mode):
                self.calls += 1
                if self.system_mode == "native" and system:
                    self.system_mode = "inline"
                    raise SystemInstructionUnsupported("developer instruction is not enabled")
                return LLMResponse('{"ok": 1}', 10, 5, 2)

        with tempfile.TemporaryDirectory() as d:
            counter = DailyCounter(Path(d) / "c.json", 100)
            b = Gemmaish()
            c = LLMClient(b, LLMCache(":memory:"), counter=counter, sleep=lambda s: None)
            self.assertEqual(c.complete("p", system="rules"), '{"ok": 1}')
            self.assertEqual((b.calls, counter.used(), b.system_mode), (2, 2, "inline"))  # both requests reached the API, both counted

    def test_daily_cap_is_ninety_percent_and_fails_loudly(self):
        with tempfile.TemporaryDirectory() as d:
            s = Settings(model="gemini-3.5-flash-lite")
            counter = DailyCounter(Path(d) / "c.json", s.daily_cap())
            for _ in range(450):
                counter.reserve()
            with self.assertRaisesRegex(DailyQuotaExhausted, "450 of 450"):
                counter.reserve()


if __name__ == "__main__":
    unittest.main()
