import sqlite3

import pytest

import app


def traffic_event(filename):
    return {
        "id": "traffic-event-1",
        "message": "TRAFFICLENS - Обращение к индикатору компрометации",
        "timestamp": "2026-12-07T05:14:42Z",
        "priority": 3,
        "event_definition_id": "trafficlens-ioc",
        "event_definition_title": "TRAFFICLENS - Обращение к индикатору компрометации",
        "fields": {
            "host": "redos-server.monitoring.test",
            "tl_file": filename,
            "mitre_technique": "T1071",
        },
    }


@pytest.mark.parametrize("filename", [
    "demo-c2-eicar-1.pcap",
    "demo-c2-eicar-2.pcap",
    "demo-c2-eicar-12.pcap",
    "DEMO-C2-EICAR-lab.pcap",
])
def test_demo_pcap_name_matches(filename):
    assert app._demo_pcap_name(traffic_event(filename)) == filename


@pytest.mark.parametrize("filename", [
    "",
    "real-c2-eicar-1.pcap",
    "prefix-demo-c2-eicar-1.pcap",
    "demo-c2-eicar-1.pcap.txt",
    "/tmp/demo-c2-eicar-1.pcap",
    "demo-c2-eicar-../outside.pcap",
])
def test_non_demo_or_unsafe_pcap_name_does_not_match(filename):
    assert app._demo_pcap_name(traffic_event(filename)) == ""


def test_demo_pcap_creates_alert_without_correlation_or_case(tmp_path, monkeypatch):
    posted = []
    logs = []
    monkeypatch.setattr(app, "STATE_DB", str(tmp_path / "state.db"))
    monkeypatch.setattr(app, "_post_iris", lambda payload: posted.append(payload) or (True, "2200"))
    monkeypatch.setattr(app, "_iris_request",
                        lambda *args: pytest.fail("demo PCAP must not query or reopen cases"))
    monkeypatch.setattr(app, "_escalate_correlated",
                        lambda *args: pytest.fail("demo PCAP must not escalate"))
    monkeypatch.setattr(app, "send_gelf", lambda *args, **kwargs: logs.append(kwargs))

    ok, info = app._correlated_send(traffic_event("demo-c2-eicar-1.pcap"), {"alert": "payload"}, [], [])

    assert (ok, info) == (True, "2200")
    assert posted == [{"alert": "payload"}]
    assert not (tmp_path / "state.db").exists()
    assert any(item.get("tb_event") == "iris_demo_pcap_alert" and
               item.get("iris_alert_id") == 2200 and
               item.get("demo_pcap") == "demo-c2-eicar-1.pcap" for item in logs)


def test_real_pcap_keeps_weight_based_autoescalation(tmp_path, monkeypatch):
    escalations = []
    monkeypatch.setattr(app, "STATE_DB", str(tmp_path / "state.db"))
    monkeypatch.setattr(app, "EVIDENCE_PACK", False)
    monkeypatch.setattr(app, "_post_iris", lambda payload: (True, "2201"))
    monkeypatch.setattr(app, "_escalate_correlated",
                        lambda *args: escalations.append(args) or 91)
    monkeypatch.setattr(app, "send_gelf", lambda *args, **kwargs: None)

    ok, info = app._correlated_send(traffic_event("real-c2-eicar-1.pcap"), {}, [], [])

    assert (ok, info) == (True, "2201")
    assert len(escalations) == 1
    assert escalations[0][0] == 2201
    assert escalations[0][3:] == (100, 1)
    con = sqlite3.connect(tmp_path / "state.db")
    row = con.execute(
        "SELECT alert_id, score, hit_count, escalated, case_id FROM iris_corr"
    ).fetchone()
    con.close()
    assert row == (2201, 100, 1, 1, 91)
