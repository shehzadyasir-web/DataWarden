"""Audit log forwarding (PCI DSS 10.3.3) via SIEM forwarder."""
from __future__ import annotations

from dlp.siem.forwarder import SiemForwarder


def test_audit_forward_file_delivers_and_health(db, tmp_path, monkeypatch):
    monkeypatch.setenv("DLP_AUDIT_FORWARD_URL", "")
    out = tmp_path / "audit.jsonl"
    fwd = SiemForwarder(db, tmp_path)
    from dlp.siem import config_store

    config_store.create_destination(
        db, "test-file", {"transport": "file", "format": "json_ecs", "file_path": str(out),
                         "filters": {"kinds": ["audit"], "min_severity": "low"}},
    )
    fwd.reload()
    try:
        fwd.emit_audit({"ts": "2026-01-01T00:00:00Z", "actor": "a", "action": "test", "target": None, "hash": "abc"})
        fwd.flush(5)
        assert out.read_text().strip()
        assert fwd.healthy()
    finally:
        fwd.close()


# ---------------------------------------------------------------------------------------------------------
# PCI DSS 10.3.3 health rule: recent success AND no old backlog (a few in-flight events are normal).
# Rows are inserted straight into the outbox (no worker running) so every case is deterministic.
import datetime as _dt
import time as _time

from dlp.siem import config_store, outbox


def _iso(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).isoformat(timespec="seconds")


def _fwd_with_dest(db, tmp_path, monkeypatch, *, env=None):
    monkeypatch.setenv("DLP_AUDIT_FORWARD_URL", "")
    fwd = SiemForwarder(db, tmp_path, env=env)
    dest = config_store.create_destination(
        db, "health-file", {"transport": "file", "format": "json_ecs", "file_path": str(tmp_path / "h.jsonl"),
                            "filters": {"kinds": ["audit"], "min_severity": "low"}})
    fwd._stop.set()  # no delivery worker: the outbox only changes when the test says so
    fwd.reload()
    return fwd, dest["id"]


def _set_stats(db, fwd, did, **stats):
    config_store.update_stats(db, did, stats)
    fwd.reload()


def _queue(db, did, age_s):
    rid = outbox.enqueue(db, did, "audit", {"action": "t"})
    db.execute("UPDATE siem_forward_outbox SET created_at = ? WHERE id = ?", (int(_time.time() - age_s), rid))
    return rid


def test_health_never_delivered_is_not_healthy(db, tmp_path, monkeypatch):
    fwd, did = _fwd_with_dest(db, tmp_path, monkeypatch)
    assert fwd.healthy() is False
    _queue(db, did, 1)  # events waiting but nothing has ever been delivered
    assert fwd.healthy() is False


def test_health_recent_success_with_fresh_inflight_events_is_healthy(db, tmp_path, monkeypatch):
    fwd, did = _fwd_with_dest(db, tmp_path, monkeypatch)
    _set_stats(db, fwd, did, sent=3, last_success_at=_iso(_time.time() - 5))
    assert fwd.healthy() is True  # empty queue
    _queue(db, did, 1)
    _queue(db, did, 2)
    assert outbox.depth(db, did) == 2
    assert fwd.healthy() is True  # queue depth > 0 but the backlog is fresh


def test_health_old_backlog_is_not_healthy(db, tmp_path, monkeypatch):
    fwd, did = _fwd_with_dest(db, tmp_path, monkeypatch)
    _set_stats(db, fwd, did, sent=3, last_success_at=_iso(_time.time() - 5))
    _queue(db, did, 1)
    _queue(db, did, 120)  # one event has been stuck for two minutes
    assert fwd.healthy() is False


def test_health_stale_last_success_is_not_healthy(db, tmp_path, monkeypatch):
    fwd, did = _fwd_with_dest(db, tmp_path, monkeypatch)
    _set_stats(db, fwd, did, sent=3, last_success_at=_iso(_time.time() - 3600))
    assert fwd.healthy() is False
    # the same stats are healthy when judged at the moment of the delivery (fake-clock compliance reports)
    at = _dt.datetime.fromtimestamp(_time.time() - 3590, _dt.timezone.utc)
    assert fwd.healthy(now=at) is True


def test_health_last_attempt_failed_is_not_healthy(db, tmp_path, monkeypatch):
    fwd, did = _fwd_with_dest(db, tmp_path, monkeypatch)
    ok = _time.time() - 60
    _set_stats(db, fwd, did, last_success_at=_iso(ok), last_error="boom", last_error_at=_iso(ok + 30))
    assert fwd.healthy() is False
    # an error older than the latest success (and since cleared) does not count
    _set_stats(db, fwd, did, last_success_at=_iso(_time.time() - 5), last_error=None, last_error_at=_iso(ok))
    assert fwd.healthy() is True


def test_health_backlog_threshold_is_configurable(db, tmp_path, monkeypatch):
    fwd, did = _fwd_with_dest(db, tmp_path, monkeypatch, env={"DLP_SIEM_HEALTH_MAX_BACKLOG_S": "5"})
    assert fwd.max_backlog_s == 5.0
    _set_stats(db, fwd, did, last_success_at=_iso(_time.time() - 2))
    _queue(db, did, 10)
    assert fwd.healthy() is False  # 10s old > 5s threshold
    fwd.max_backlog_s = 60.0
    assert fwd.healthy() is True
    f2 = SiemForwarder(db, tmp_path, env={"DLP_SIEM_HEALTH_MAX_BACKLOG_S": "not-a-number"})
    assert f2.max_backlog_s == 30.0  # invalid value falls back to the default
    f2._stop.set()


def test_outbox_oldest_pending_age(db, tmp_path, monkeypatch):
    fwd, did = _fwd_with_dest(db, tmp_path, monkeypatch)
    assert outbox.oldest_pending_age(db, did) is None
    r1 = _queue(db, did, 50)
    _queue(db, did, 3)
    age = outbox.oldest_pending_age(db, did)
    assert 49 <= age <= 55
    db.execute("UPDATE siem_forward_outbox SET status = 'sent' WHERE id = ?", (r1,))
    assert outbox.oldest_pending_age(db, did) < 10


def test_health_success_just_after_report_instant_is_healthy_but_far_future_is_not(db, tmp_path, monkeypatch):
    """Regression for the 1-in-N flake: a report samples 'now' just before the delivery stamped last_success_at."""
    fwd, did = _fwd_with_dest(db, tmp_path, monkeypatch)
    t0 = _time.time()
    _set_stats(db, fwd, did, sent=1, last_success_at=_iso(t0))
    assert fwd.healthy(now=_dt.datetime.fromtimestamp(t0 - 1.5, _dt.timezone.utc)) is True   # sub-second/skew
    assert fwd.healthy(now=_dt.datetime.fromtimestamp(t0 - 600, _dt.timezone.utc)) is False  # success "from the future"
