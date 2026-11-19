import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from evicf.llm.backends import LLMResponse, MockBackend
from evicf.llm.cache import LLMCache
from evicf.llm.client import LLMClient
from evicf.llm.limits import PACIFIC, DailyCounter, DailyQuotaExhausted, QuotaHit, RateLimiter, classify_quota_error


class FakeClock:
    def __init__(self):
        self.t = 1000.0
        self.slept: list[float] = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


class TestRateLimiter(unittest.TestCase):
    def test_never_more_than_the_limit_in_any_window(self):
        clk = FakeClock()
        lim = RateLimiter(13, window_s=61.0, clock=clk.now, sleep=clk.sleep)
        stamps = []
        for _ in range(60):
            lim.acquire()
            stamps.append(clk.t)
        for i, s in enumerate(stamps):  # in any 60-second window there are at most 13 requests
            self.assertLessEqual(sum(1 for x in stamps if s <= x < s + 60), 13)
        self.assertEqual(stamps[12], stamps[0])  # the first 13 go out immediately
        self.assertGreater(stamps[13] - stamps[0], 60)  # the 14th must wait for the window

    def test_threads_share_one_budget(self):
        lim = RateLimiter(5, window_s=0.5)
        stamps, lock = [], threading.Lock()

        def work():
            for _ in range(3):
                lim.acquire()
                with lock:
                    import time
                    stamps.append(time.monotonic())

        threads = [threading.Thread(target=work) for _ in range(4)]  # 12 requests, budget 5 per 0.5 s
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(len(stamps), 12)
        stamps.sort()
        for s in stamps:
            self.assertLessEqual(sum(1 for x in stamps if s <= x < s + 0.5), 5)

    def test_invalid_limit(self):
        with self.assertRaises(ValueError):
            RateLimiter(0)


class TestDailyCounter(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.path = Path(self.d.name) / "daily.json"
        self.now = datetime(2026, 10, 30, 14, 0, tzinfo=PACIFIC)

    def tearDown(self):
        self.d.cleanup()

    def counter(self, limit=3):
        return DailyCounter(self.path, limit, now=lambda: self.now)

    def test_counts_and_stops_loudly_at_the_limit(self):
        c = self.counter(3)
        self.assertEqual([c.reserve(), c.reserve(), c.reserve()], [2, 1, 0])
        with self.assertRaisesRegex(DailyQuotaExhausted, "3 of 3 used"):
            c.reserve()
        self.assertEqual((c.used(), c.remaining()), (3, 0))

    def test_survives_a_restart(self):
        self.counter(5).reserve()
        self.counter(5).reserve()
        self.assertEqual(self.counter(5).used(), 2)  # a new object reads the file

    def test_resets_at_midnight_pacific_not_utc(self):
        c = self.counter(2)
        c.reserve()
        c.reserve()
        self.now = datetime(2026, 10, 30, 23, 59, tzinfo=PACIFIC)  # still the same Pacific day (already tomorrow in UTC)
        with self.assertRaises(DailyQuotaExhausted):
            self.counter(2).reserve()
        self.now = self.now + timedelta(minutes=2)  # 00:01 Pacific on the 31st
        self.assertEqual(self.counter(2).used(), 0)
        self.assertEqual(self.counter(2).reserve(), 1)

    def test_mark_exhausted_blocks_the_rest_of_the_day(self):
        c = self.counter(10)
        c.reserve()
        c.mark_exhausted()
        with self.assertRaises(DailyQuotaExhausted):
            c.reserve()

    def test_thread_safe(self):
        c = self.counter(1000)
        ts = [threading.Thread(target=lambda: [c.reserve() for _ in range(25)]) for _ in range(8)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(c.used(), 200)

    def test_status_line_is_readable_and_the_file_is_plain_json(self):
        c = self.counter(450)
        c.reserve()
        self.assertIn("1 used, 449 remaining of 450", c.status_line())
        self.assertEqual(json.loads(self.path.read_text())["count"], 1)


class TestClassify(unittest.TestCase):
    def test_which_quota(self):
        per_min = Exception("429 RESOURCE_EXHAUSTED ... quota metric generate_content_free_tier_requests ... PerMinutePerProjectPerModel-FreeTier ... retryDelay: '37s'")
        per_day = Exception("429 RESOURCE_EXHAUSTED ... GenerateRequestsPerDayPerProjectPerModel-FreeTier")
        tokens = Exception("429 quota exceeded: input_token_count PerMinute limit 250000")
        self.assertEqual((classify_quota_error(per_min).kind, classify_quota_error(per_min).retry_after_s), ("per_minute", 37.0))
        self.assertEqual(classify_quota_error(per_day).kind, "per_day")
        self.assertEqual(classify_quota_error(tokens).kind, "tokens_per_minute")
        self.assertEqual(classify_quota_error(Exception("429 something odd")).kind, "unknown")
        self.assertIsNone(classify_quota_error(Exception("connection reset")))
        self.assertIsInstance(classify_quota_error(per_day), QuotaHit)


class Flaky:
    """A backend that raises the given errors first, then answers."""
    name, model = "mock", "m"

    def __init__(self, errors):
        self.errors, self.calls = list(errors), 0

    def generate(self, system, prompt, temperature, json_mode):
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return LLMResponse('{"ok": 1}', 10, 20, reasoning_tokens=5)


def _client(backend, counter=None, limiter=None, retries=3):
    slept = []
    c = LLMClient(backend, LLMCache(":memory:"), max_retries=retries, sleep=slept.append, limiter=limiter, counter=counter)
    return c, slept


class TestClientGuards(unittest.TestCase):
    def test_a_per_minute_429_is_waited_out_and_reported(self):
        b = Flaky([Exception("429 PerMinute retryDelay: '12s'")])
        c, slept = _client(b)
        self.assertEqual(c.complete("p"), '{"ok": 1}')
        self.assertEqual([e.kind for e in c.quota_events], ["per_minute"])
        self.assertTrue(any(12 <= s <= 13.5 for s in slept))  # waited as the API asked
        self.assertEqual(b.calls, 2)

    def test_a_daily_429_stops_everything_and_marks_the_counter(self):
        with tempfile.TemporaryDirectory() as d:
            counter = DailyCounter(Path(d) / "c.json", 450)
            c, _ = _client(Flaky([Exception("429 RESOURCE_EXHAUSTED PerDay")]), counter=counter)
            with self.assertRaises(DailyQuotaExhausted):
                c.complete("p")
            self.assertEqual(counter.remaining(), 0)  # nothing more today, even from another script
            self.assertEqual(c.quota_events[0].kind, "per_day")

    def test_the_daily_limit_blocks_before_the_call_is_made(self):
        with tempfile.TemporaryDirectory() as d:
            counter = DailyCounter(Path(d) / "c.json", 2)
            b = Flaky([])
            c, _ = _client(b, counter=counter)
            c.complete("a"), c.complete("b")
            with self.assertRaises(DailyQuotaExhausted):
                c.complete("c")
            self.assertEqual(b.calls, 2)  # the third call never reached the API

    def test_cache_hits_are_free_and_do_not_use_the_daily_quota(self):
        with tempfile.TemporaryDirectory() as d:
            counter = DailyCounter(Path(d) / "c.json", 450)
            c, _ = _client(Flaky([]), counter=counter)
            for _ in range(5):
                c.complete("same prompt")
            self.assertEqual(counter.used(), 1)
            self.assertEqual((c.stats["live_calls"], c.stats["cache_hits"]), (1, 4))

    def test_every_attempt_including_retries_counts(self):
        with tempfile.TemporaryDirectory() as d:
            counter = DailyCounter(Path(d) / "c.json", 450)
            c, _ = _client(Flaky([Exception("boom"), Exception("boom")]), counter=counter)
            c.complete("p")
            self.assertEqual(counter.used(), 3)

    def test_reasoning_tokens_are_recorded_and_survive_the_cache(self):
        c, _ = _client(Flaky([]))
        c.complete("p")
        c.complete("p")
        self.assertEqual([x.reasoning_tokens for x in c.calls], [5, 5])
        self.assertEqual([x.cache_hit for x in c.calls], [False, True])
        self.assertEqual(c.cache.usage_summary()["reasoning_tokens_total"], 10)

    def test_call_records_are_per_thread(self):
        c = LLMClient(MockBackend(), LLMCache(":memory:"))
        seen = {}

        def work(i):
            for j in range(5):
                c.complete(f"prompt {i}-{j}")
            seen[i] = len(c.calls)

        ts = [threading.Thread(target=work, args=(i,)) for i in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(seen, {0: 5, 1: 5, 2: 5, 3: 5})  # each thread sees only its own calls
        self.assertEqual(c.stats["live_calls"], 20)

    def test_old_cache_database_is_migrated(self):
        import sqlite3

        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "old.sqlite"
            con = sqlite3.connect(p)
            con.executescript("CREATE TABLE responses (key TEXT PRIMARY KEY, text TEXT NOT NULL, in_tokens INTEGER NOT NULL, out_tokens INTEGER NOT NULL, model TEXT NOT NULL, created_at REAL NOT NULL);"
                              "CREATE TABLE call_log (id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT NOT NULL, key TEXT NOT NULL, hit INTEGER NOT NULL, in_tokens INTEGER NOT NULL, out_tokens INTEGER NOT NULL, latency_s REAL NOT NULL, model TEXT NOT NULL, ts REAL NOT NULL);"
                              "INSERT INTO responses VALUES ('k','t',1,2,'m',0);")
            con.commit()
            con.close()
            cache = LLMCache(p)
            self.assertEqual(cache.get("k").reasoning_tokens, 0)
            cache.close()


if __name__ == "__main__":
    unittest.main()
