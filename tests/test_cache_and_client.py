import tempfile
import unittest
from pathlib import Path

from evicf.llm.backends import LLMResponse, MockBackend
from evicf.llm.cache import LLMCache, estimate_cost, make_key
from evicf.llm.client import LLMClient, LLMOutputError


def _client(responder=None, cache=None, **kw):
    backend = MockBackend(responder)
    return backend, LLMClient(backend, cache or LLMCache(), sleep=lambda s: None, **kw)


class TestKey(unittest.TestCase):
    def test_deterministic_and_sensitive(self):
        a = make_key("m", "x", "sys", "p", 0.0, True)
        self.assertEqual(a, make_key("m", "x", "sys", "p", 0.0, True))
        for changed in (
            make_key("m", "y", "sys", "p", 0.0, True),
            make_key("m", "x", "sys2", "p", 0.0, True),
            make_key("m", "x", "sys", "p2", 0.0, True),
            make_key("m", "x", "sys", "p", 0.7, True),
            make_key("m", "x", "sys", "p", 0.0, False),
            make_key("m", "x", "sys", "p", 0.0, True, sample_id=1),
        ):
            self.assertNotEqual(a, changed)


class TestClientCaching(unittest.TestCase):
    def test_identical_call_hits_cache(self):
        backend, c = _client()
        c.complete("hello", tag="t")
        c.complete("hello", tag="t")
        self.assertEqual(backend.calls, 1)
        u = c.cache.usage_summary("t")
        self.assertEqual((u["calls"], u["cache_hits"]), (2, 1))
        self.assertEqual(u["in_tokens_total"], 2 * u["in_tokens_billed"])

    def test_sample_id_bypasses_cache(self):
        backend, c = _client()
        c.complete("hello", sample_id=0)
        c.complete("hello", sample_id=1)
        self.assertEqual(backend.calls, 2)

    def test_cost_total_vs_billed(self):
        _, c = _client()
        c.complete("x" * 4000, tag="t")
        c.complete("x" * 4000, tag="t")
        u = c.cache.usage_summary("t")
        total = estimate_cost(u, 1.0, 1.0)
        billed = estimate_cost(u, 1.0, 1.0, billed_only=True)
        self.assertAlmostEqual(total, 2 * billed)

    def test_persists_on_disk(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "c.sqlite"
            cache1 = LLMCache(path)
            b1, c1 = _client(cache=cache1)
            c1.complete("persist me")
            cache1.close()
            cache2 = LLMCache(path)
            b2, c2 = _client(cache=cache2)
            c2.complete("persist me")
            cache2.close()
            self.assertEqual((b1.calls, b2.calls), (1, 0))


class TestJsonRepair(unittest.TestCase):
    def test_fenced_json_parses(self):
        _, c = _client(lambda s, p: '```json\n{"a": 1}\n```')
        self.assertEqual(c.complete_json("q", lambda d: d), {"a": 1})

    def test_repair_attempt_succeeds(self):
        replies = iter(["not json at all", '{"verdict": "ABSTAIN"}'])
        backend, c = _client(lambda s, p: next(replies))
        out = c.complete_json("q", lambda d: d["verdict"])
        self.assertEqual(out, "ABSTAIN")
        self.assertEqual(backend.calls, 2)

    def test_gives_up_after_repair(self):
        _, c = _client(lambda s, p: "still not json")
        with self.assertRaises(LLMOutputError):
            c.complete_json("q", lambda d: d)

    def test_schema_failure_triggers_repair(self):
        replies = iter(['{"wrong": 1}', '{"verdict": "ALERT"}'])
        _, c = _client(lambda s, p: next(replies))
        self.assertEqual(c.complete_json("q", lambda d: d["verdict"]), "ALERT")


class TestRetry(unittest.TestCase):
    def test_retries_transient_error(self):
        class Flaky(MockBackend):
            def generate(self, system, prompt, temperature, json_mode):
                self.calls += 1
                if self.calls == 1:
                    raise RuntimeError("429 RESOURCE_EXHAUSTED")
                return LLMResponse("ok", 1, 1)

        b = Flaky()
        c = LLMClient(b, LLMCache(), sleep=lambda s: None)
        self.assertEqual(c.complete("hi"), "ok")
        self.assertEqual(b.calls, 2)

    def test_empty_response_not_cached(self):
        replies = iter(["", "fine"])
        b, c = _client(lambda s, p: next(replies))
        self.assertEqual(c.complete("hi"), "fine")
        self.assertEqual(c.cache.total_entries(), 1)


if __name__ == "__main__":
    unittest.main()
