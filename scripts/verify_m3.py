"""M3 definition-of-done checks. Exit code 0 means ready to tag v0.3.0-M3."""
import json
import os
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "ml" / "src"))
from cybersentry.config import ROOT, REPORTS  # noqa: E402
from cybersentry import db  # noqa: E402
from cybersentry.promote_m3 import check_m3  # noqa: E402
from cybersentry.writeback_m3 import champion_m3  # noqa: E402

FILES = [
    "ml/src/cybersentry/online_features.py",
    "ml/src/cybersentry/baselines.py",
    "ml/src/cybersentry/sequence.py",
    "ml/src/cybersentry/fusion.py",
    "ml/src/cybersentry/evaluate_m3.py",
    "ml/src/cybersentry/promote_m3.py",
    "ml/src/cybersentry/writeback_m3.py",
    "configs/m3.yaml",
    "configs/gates_m3.yaml",
    "docs/model_card_m3.md",
    "db/migrations/003_m3_fusion.sql",
    "ml/tests/test_m3_parity.py",
]
results = []


def ok(name, cond, detail=""):
    results.append(cond)
    print(f"[{'OK ' if cond else 'XX '}] {name} {detail}")


for f in FILES:
    ok(f"file {f}", (ROOT / f).exists())

r = subprocess.run(
    [sys.executable, "-m", "pytest", "-q", "ml/tests/test_m3_parity.py"],
    cwd=ROOT,
    env={**os.environ, "PYTHONPATH": "ml/src"},
)
ok("parity tests", r.returncode == 0)

rep = REPORTS / "eval_m3.json"
ok("evaluation report", rep.exists())
if rep.exists():
    for path, val, op, thr, passed in check_m3(json.loads(rep.read_text())):
        ok(f"gate {path}", passed, f"{val:.4f} {op} {thr}")

try:
    label, _ = champion_m3()
    ok("registry champion", True, label)
except Exception as e:  # noqa: BLE001
    ok("registry champion", False, str(e)[:80])

try:
    n_layer = db.scalar("SELECT count(*) FROM m3_layer_scores")
    ok("m3_layer_scores rows", (n_layer or 0) > 0, str(n_layer))
    n_fill = db.scalar("SELECT count(*) FROM auth_events WHERE fused_score IS NOT NULL")
    ok("M1/M3 fused_score filled", (n_fill or 0) > 0, str(n_fill))
except Exception as e:  # noqa: BLE001
    ok("database writeback", False, str(e)[:80])

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
