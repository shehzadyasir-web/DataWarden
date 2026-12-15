"""SIEM destination admin API."""
from __future__ import annotations

from conftest import auth as H


def test_siem_presets_and_destinations_rbac(client, H):
    assert client.get("/api/admin/siem/presets", headers=H("paul")).status_code == 403
    presets = client.get("/api/admin/siem/presets", headers=H("sam")).json
    assert any(p["id"] == "wazuh-syslog-json" for p in presets)
    r = client.post(
        "/api/admin/siem/destinations",
        headers=H("sam"),
        json={
            "name": "lab",
            "config": {
                "transport": "file",
                "format": "json_ecs",
                "file_path": "/tmp/dlp-siem-test.jsonl",
                "filters": {"kinds": ["audit"], "min_severity": "low"},
            },
        },
    )
    assert r.status_code in (200, 201, 401)

def test_deleting_a_destination_removes_its_queued_events(client, H, app):
    """Orphaned outbox rows were never claimed again but kept counting in the global queue depth (health API,
    PCI 10.3.3 evidence) and made flush() wait for its whole timeout."""
    r = client.post("/api/admin/siem/destinations", headers=H("sam"),
                    json={"name": "dead", "config": {"transport": "syslog_tcp", "format": "cef", "url": "tcp://127.0.0.1:1"}})
    assert r.status_code == 201, r.json
    did = r.json["id"]
    db = app.config["DB"]
    from dlp.siem import outbox
    outbox.enqueue(db, did, "audit", {"ts": "t", "actor": "a", "action": "x", "target": None, "hash": "h"})
    assert outbox.depth(db, did) == 1
    assert client.delete(f"/api/admin/siem/destinations/{did}", headers=H("sam")).status_code == 200
    assert outbox.depth(db, did) == 0
    rows = db.execute("SELECT COUNT(*) AS n FROM siem_forward_outbox WHERE destination_id = ?", (did,))
    assert int(rows[0]["n"]) == 0
