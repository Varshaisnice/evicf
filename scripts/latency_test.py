import sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from evicf.config import Settings
from evicf.llm.client import make_client

c = make_client(Settings())
for i in range(4):
    t = time.time()
    out = c.complete(f"Reply with the single word OK. Test number {i}.", tag="lat")
    print(i, round(time.time() - t, 1), "s total", repr(out[:20]))
print(c.cache.usage_summary("lat"))