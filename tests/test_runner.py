import tempfile
import threading
import unittest
from pathlib import Path

from _fixtures import make_case_data
from evicf.agents.mock import mock_backend
from evicf.config import Settings
from evicf.llm.cache import LLMCache
from evicf.llm.client import LLMClient
from evicf.llm.limits import DailyCounter
from evicf.runner import Budget, BudgetExceeded, Job, TestSplitBlocked, dev_ids, pick_dev_ids, run_jobs


def _client(counter=None, limiter=None):
    return LLMClient(mock_backend(), LLMCache(":memory:"), counter=counter, limiter=limiter)


class RunnerBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data, cls.real, cls.syn = make_case_data()
        cls.settings = Settings()
        cls.allowed = set(cls.real) | set(cls.syn)

    @classmethod
    def tearDownClass(cls):
        cls.data.close()

    def jobs(self, n=8, system="evicf"):
        return [Job(sid, system, "anon", 0.3 if i % 2 else 0, False) for i, sid in enumerate((self.syn + self.real)[:n])]

    def run_it(self, jobs, client=None, workers=1, **kw):
        # every thread needs its own stores (an SQLite connection belongs to one thread), so build fresh in-memory data per thread
        return run_jobs(jobs, client or _client(), self.settings, workers=workers, allowed_ids=self.allowed,
                        data_factory=lambda: make_case_data()[0], **kw)


class TestSafetyGuards(RunnerBase):
    def test_a_non_dev_scenario_is_refused_before_anything_runs(self):
        client = _client()
        with self.assertRaises(TestSplitBlocked):
            run_jobs([Job("syn-0001", "evicf")], client, self.settings, allowed_ids={"syn-0000"}, data_factory=lambda: self.data)
        self.assertEqual(client.stats["live_calls"], 0)

    def test_real_manifests_can_never_put_a_test_scenario_in_the_dev_set(self):
        import pandas as pd

        s = Settings()
        if not (s.manifest_path.exists() and s.manifest_synth_path.exists()):
            self.skipTest("manifests not present")
        ids = dev_ids(s)
        test = set(pd.read_csv(s.manifest_path).query("split != 'dev'")["scenario_id"]) | set(pd.read_csv(s.manifest_synth_path).query("split != 'dev'")["scenario_id"])
        self.assertFalse(ids & test)
        real, syn = pick_dev_ids(s, 6, 2)
        self.assertTrue(set(real + syn) <= ids)
        self.assertEqual((len(real), len(syn)), (6, 4))  # 2 whole twin pairs = 4 scenarios
        self.assertEqual(pick_dev_ids(s, 6, 2), (real, syn))  # seeded

    def test_the_call_budget_stops_the_run_and_says_why(self):
        rep = self.run_it(self.jobs(8), budget=Budget(max_calls=4), workers=1)
        self.assertIsNotNone(rep.stopped)
        self.assertIn("call budget", rep.stopped)
        self.assertLess(len(rep.done), 8)
        self.assertGreater(len(rep.done), 0)

    def test_a_time_budget_stops_the_run(self):
        import time

        b = Budget(max_seconds=0.05)
        time.sleep(0.1)
        with self.assertRaisesRegex(BudgetExceeded, "time budget"):
            b.check()

    def test_any_failure_of_one_case_is_recorded_and_does_not_crash_the_pool(self):
        from evicf.llm.backends import LLMResponse

        class Hangs:
            name, model = "mock", "m"

            def generate(self, system, prompt, temperature, json_mode):
                raise TimeoutError("ReadTimeout: the request took longer than 120 s")  # what a hung call becomes

        client = LLMClient(Hangs(), LLMCache(":memory:"), max_retries=0, sleep=lambda s: None)
        rep = self.run_it(self.jobs(4), client=client, workers=2)
        self.assertEqual(len(rep.failures), 4)
        self.assertEqual(rep.done, [])
        self.assertTrue(all("Timeout" in f["error"] for f in rep.failures))
        self.assertIsNone(rep.stopped)

    def test_the_cost_budget_uses_the_estimate(self):
        b = Budget(max_usd=0.01)
        b.add(0, 0.02)
        with self.assertRaises(BudgetExceeded):
            b.check()

    def test_daily_quota_stops_every_worker_and_is_reported_not_swallowed(self):
        with tempfile.TemporaryDirectory() as d:
            counter = DailyCounter(Path(d) / "c.json", limit=3)
            client = _client(counter=counter)
            rep = self.run_it(self.jobs(8), client=client, workers=4)
            self.assertIn("DailyQuotaExhausted", rep.stopped)
            self.assertEqual(counter.used(), 3)  # exactly the limit, never beyond it
            self.assertEqual(client.stats["live_calls"], 3)
            self.assertEqual(rep.failures, [])  # it is a stop, not a per-case failure


class TestParallelism(RunnerBase):
    def test_parallel_results_equal_sequential_results(self):
        seq = self.run_it(self.jobs(8), workers=1)
        par = self.run_it(self.jobs(8), client=_client(), workers=4)
        self.assertEqual(len(seq.done), 8)
        self.assertEqual(len(par.done), 8)
        for a, b in zip(seq.results, par.results):
            self.assertEqual(a.final, b.final)
            self.assertEqual((a.usage.calls, a.usage.in_tokens, a.usage.out_tokens), (b.usage.calls, b.usage.in_tokens, b.usage.out_tokens))

    def test_each_case_accounts_only_for_its_own_calls_under_concurrency(self):
        rep = self.run_it(self.jobs(8), workers=4)
        for r in rep.done:
            self.assertEqual(r.usage.calls, len([e for e in r.trace if e["type"] == "call_finished"]))

    def test_workers_really_overlap(self):
        seen, lock, peak = set(), threading.Lock(), [0]

        class Slow(type(mock_backend())):
            def generate(self, *a, **k):
                with lock:
                    seen.add(threading.get_ident())
                import time
                time.sleep(0.05)
                return super().generate(*a, **k)

        from evicf.agents.mock import respond

        client = LLMClient(Slow(responder=respond, model="m"), LLMCache(":memory:"))
        self.run_it(self.jobs(8), client=client, workers=4)
        self.assertGreater(len(seen), 1)

    def test_results_are_saved_to_every_output_directory(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            rep = self.run_it(self.jobs(3), out_dirs=(Path(a), Path(b)))
            self.assertEqual(len([f for f in Path(a).glob("*.json") if f.name != "progress.json"]), len(rep.done))
            self.assertEqual(len([f for f in Path(b).glob("*.json") if f.name != "progress.json"]), len(rep.done))


if __name__ == "__main__":
    unittest.main()
