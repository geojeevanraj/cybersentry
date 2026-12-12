"""M4 unit and API tests: story correlation, kill-chain ordering, intel enrichment, and FastAPI."""
from fastapi.testclient import TestClient

from libs.sentry_domain.stories import AlertCandidate, correlate_alerts, score_story
from ml.src.cybersentry.intel import enrich_entities
from services.api.src.cybersentry_api.main import app


def test_story_correlation_merges_linked_alerts_and_orders_kill_chain():
    alerts = [
        AlertCandidate("CS-E-1", 10, "U0001", "C9001", "C0001", 0.85, rules=("failed_auth_burst",)),
        AlertCandidate("CS-E-2", 12, "U0001", "C0001", "C0099", 0.90, rules=("dst_fanout",)),
    ]
    stories = correlate_alerts(alerts, window_steps=6)
    assert len(stories) == 1
    st = stories[0]
    assert list(st.phase_map.keys()) == ["credential-access", "lateral-movement"]
    assert st.techniques == ("T1110", "T1021")


def test_combo_story_outranks_single_phase_story():
    a1 = AlertCandidate("E1", 10, "U1", "C1", "C2", 0.80, rules=("failed_auth_burst",))
    a2 = AlertCandidate("E2", 11, "U1", "C2", "C3", 0.80, rules=("dst_fanout",))
    single = correlate_alerts([a1])[0]
    combo = correlate_alerts([a1, a2])[0]
    assert combo.severity > single.severity


def test_story_keys_are_deterministic():
    alerts = [
        AlertCandidate("E1", 10, "U1", "C1", "C2", 0.8, rules=("failed_auth_burst",)),
        AlertCandidate("E2", 11, "U1", "C2", "C3", 0.9, rules=("dst_fanout",)),
    ]
    s1 = correlate_alerts(alerts)
    s2 = correlate_alerts(list(reversed(alerts)))
    assert s1[0].story_key == s2[0].story_key


def test_intel_enrichment_matches_external_hosts():
    hits = enrich_entities(["U0001", "C9042", "C0001"])
    assert len(hits) == 1
    assert hits[0]["entity"] == "C9042"
    assert hits[0]["source"] == "external-scanner-feed"


def test_api_stories_and_coverage():
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    r = client.get("/api/v1/stories")
    assert r.status_code == 200
    body = r.json()
    assert body["count"] > 0
    sid = body["stories"][0]["id"]
    d = client.get(f"/api/v1/stories/{sid}")
    assert d.status_code == 200
    assert len(d.json()["timeline"]) >= 1
    c = client.get("/api/v1/coverage")
    assert c.status_code == 200
    assert c.json()["noise_reduction_pct"] >= 70.0
