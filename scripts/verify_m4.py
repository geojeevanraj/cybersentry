"""M4 definition-of-done checks. Exit code 0 means ready to tag v0.4.0-M4."""
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ml" / "src"))
from cybersentry import db  # noqa: E402

FILES = [
    "libs/sentry_domain/stories.py",
    "ml/src/cybersentry/intel.py",
    "ml/src/cybersentry/replay_suite.py",
    "services/api/src/cybersentry_api/main.py",
    "services/frontend/package.json",
    "services/frontend/src/App.tsx",
    "services/frontend/dist/index.html",
    "db/migrations/004_m4_stories.sql",
    "data/intel_fixtures.json",
    "tests/test_m4_stories.py",
]
results = []


def ok(name, cond, detail=""):
    results.append(cond)
    print(f"[{'OK ' if cond else 'XX '}] {name} {detail}")


for f in FILES:
    ok(f"file {f}", (ROOT / f).exists())

r = subprocess.run(
    [sys.executable, "-m", "pytest", "-q", "tests/test_m4_stories.py"],
    cwd=ROOT,
    env={**os.environ, "PYTHONPATH": ".;ml/src"},
)
ok("M4 unit & API tests", r.returncode == 0)

cov_path = ROOT / "reports" / "coverage_m4.json"
ok("coverage report", cov_path.exists())
if cov_path.exists():
    cov = json.loads(cov_path.read_text(encoding="utf-8"))
    ok("coverage T1110 >= 0.85", cov.get("coverage_T1110", 0) >= 0.85, f"{cov.get('coverage_T1110', 0):.2f}")
    ok("coverage T1021 >= 0.85", cov.get("coverage_T1021", 0) >= 0.85, f"{cov.get('coverage_T1021', 0):.2f}")
    ok("noise reduction >= 70%", cov.get("noise_reduction_pct", 0) >= 70.0, f"{cov.get('noise_reduction_pct', 0):.1f}%")
    ok("intel enriched stories > 0", cov.get("intel_enriched_stories", 0) > 0, str(cov.get("intel_enriched_stories", 0)))

try:
    n_stories = db.scalar("SELECT count(*) FROM stories")
    n_intel = db.scalar("SELECT count(*) FROM intel_records")
    ok("stories table populated", (n_stories or 0) > 0, str(n_stories))
    ok("intel_records populated", (n_intel or 0) > 0, str(n_intel))
except Exception as e:  # noqa: BLE001
    ok("database state", False, str(e)[:80])

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
