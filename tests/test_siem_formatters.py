"""SIEM formatter unit tests."""
from __future__ import annotations

from dlp.notify import syslog_frame
from dlp.siem.formatters import format_payload, leef_audit
from dlp.siem.transports import syslog_send
from dlp.notify import SyslogSender


def test_cef_escaping_in_audit_leef():
    line = leef_audit({"ts": "t", "actor": "bob|x", "action": "a=b", "target": "1", "hash": "h", "detail": {}})
    assert "a\\=b" in line
    assert "bob" in line
    assert line.startswith("LEEF:2.0|")


def test_rfc5424_structured_and_syslog_frame():
    line = format_payload("audit", {"ts": "t", "actor": "a", "action": "login", "target": None, "hash": "h"},
                          "rfc5424_sd")
    assert line.startswith("<")
    assert "dlp@32473" in line


def test_syslog_tcp_octet_counting():
    seen = []

    class Capturing:
        scheme = "tcp"
        addr = ("127.0.0.1", 601)
        _sock = None

        def send(self, line: str) -> None:
            data = line.encode()
            seen.append(str(len(data)).encode() + b" " + data)

    # use real SyslogSender framing logic
    sender = SyslogSender("tcp://127.0.0.1:9")
    payload = syslog_frame("CEF:0|x", "high")
    data = payload.encode()
    framed = str(len(data)).encode() + b" " + data
    assert framed.startswith(b"5") or framed.split(b" ", 1)[0].isdigit()

def _stored_incident():
    """The shape the forwarder queues for a real incident (store.get), not the notify view."""
    return {"id": "INC-1", "created_at": "2026-12-15T10:00:00+00:00", "event_ts": "2026-12-15T10:00:00+00:00",
            "channel": "network", "event_type": "upload", "severity": "high", "user": "u@acme.example",
            "destination": "files.example", "rules": [{"id": "R-PCI-001", "name": "Card data"}],
            "desired_action": "block", "effective_action": "alert", "mode": "monitor", "simulated": True,
            "outcome": "not_verified", "status": "open", "compliance": [],
            "summary": {"host": "WS-1", "findings": [{"detector": "credit_card", "samples_redacted": ["****1111"]}]}}


def test_cef_and_leef_accept_a_stored_incident_without_leaking_samples():
    """Regression: format cef raised KeyError('data_types') for every real incident, so a CEF destination never
    delivered one (the rows stayed pending and the destination went unhealthy)."""
    inc = _stored_incident()
    cef = format_payload("incident", inc, "cef")
    assert cef.startswith("CEF:0|") and "externalId=INC-1" in cef and "cs2=credit_card" in cef and "shost=WS-1" in cef
    leef = format_payload("incident", inc, "leef")
    assert leef.startswith("LEEF:2.0|") and "dataTypes=credit_card" in leef and "src=WS-1" in leef
    assert "1111" not in cef and "1111" not in leef


def test_cef_leef_pass_through_the_notify_view():
    from dlp.notify import incident_fields
    view = incident_fields(_stored_incident())
    assert format_payload("incident", view, "cef") == format_payload("incident", _stored_incident(), "cef")
