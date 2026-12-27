"""Hide known detections, let NEX close the gaps, then grade every rule it deploys.

    python benchmark.py

NEX reads each event's ATT&CK label, so finding a gap is easy here. The grade that matters is
whether the deployed rule matches the attack it was written for, judged on real log fields only.
"""
import re
import time

from agent.loop import run_investigation
from config import settings
from mock_mcp.server import MockMCP

LABELS = {"technique", "index"}  # the answer key, and a field the demo events do not carry


def matches(spl: str, event: dict) -> bool:
    """Grade a rule by its field=value filters before the first pipe. Kept separate from the
    demo search engine on purpose, so NEX is not marking its own work."""
    terms = [(k, v.strip('"')) for k, v in re.findall(r'(\w+)=("[^"]*"|\S+)', spl.split("|")[0])]
    if any(k == "technique" for k, _ in terms):
        return False  # real logs have no ATT&CK label, so such a rule never fires
    terms = [(k, v) for k, v in terms if k not in LABELS]
    return bool(terms) and all(str(event.get(k, "")).lower() == v.lower() for k, v in terms)


def run_case(hidden: set[str]) -> dict:
    mcp = MockMCP()
    events = mcp._scenario["events"]
    everything = {e["technique"] for e in events}
    mcp._detections = [{"name": f"baseline {t}", "technique": t} for t in sorted(everything - hidden)]
    start, base = time.perf_counter(), len(mcp._detections)
    for _ in range(len(hidden) + 1):  # NEX closes one gap per run
        for _event in run_investigation(mcp, pace=0):
            pass
    rules = mcp._detections[base:]
    good = [r for r in rules if any(matches(r["spl"], e) for e in events if e["technique"] == r["technique"])]
    stray = [r for r in rules if any(matches(r["spl"], e) for e in events if e["technique"] != r["technique"])]
    return {"hidden": hidden, "claimed": {r["technique"] for r in rules}, "caught": {r["technique"] for r in good},
            "stray": {r["technique"] for r in stray}, "seconds": time.perf_counter() - start}


if __name__ == "__main__":
    assert settings.auto_deploy, "set AUTO_DEPLOY=true: the benchmark grades deployed rules"
    techniques = sorted({e["technique"] for e in MockMCP()._scenario["events"]})
    print(f"brain={settings.ai_provider}")
    assert not run_case(set())["claimed"], "NEX claimed a gap when every technique was covered"
    print("nothing hidden: no gap claimed")
    cases = [run_case({t}) for t in techniques]
    for c in cases:
        t = next(iter(c["hidden"]))
        print(f"hide {t:<10} claimed closed={t in c['claimed']!s:<5} rule catches it={t in c['caught']!s:<5} "
              f"also fires on another attack={bool(c['stray'])}")
    everything = run_case(set(techniques))
    for name, group in (("one at a time", cases), ("all at once", [everything])):
        total = sum(len(c["hidden"]) for c in group)
        print(f"{name}: claimed {sum(len(c['claimed']) for c in group)}/{total}, "
              f"rule catches the attack {sum(len(c['caught']) for c in group)}/{total}, "
              f"stray {sum(len(c['stray']) for c in group)}/{total}, {sum(c['seconds'] for c in group):.3f}s")
