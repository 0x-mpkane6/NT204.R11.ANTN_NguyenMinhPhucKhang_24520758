import pytest

from src.alert import AlertRepository


def seed_alerts(make_detection, make_manager, name='alerts.jsonl'):
    manager, repo = make_manager(name)
    manager.process(make_detection(sid=100001, priority=2, src_ip='10.0.0.5', dst_ip='192.168.1.20',
                                   protocol='TCP', application_protocol='HTTP',
                                   timestamp='2026-11-15T00:00:00Z'))
    manager.process(make_detection(sid=100001, timestamp='2026-11-15T00:00:30Z'))
    manager.process(make_detection(sid=100002, priority=3, src_ip='10.0.0.6', dst_ip='192.168.1.21',
                                   protocol='UDP', application_protocol='DNS',
                                   timestamp='2026-11-16T10:00:00Z'))
    manager.process(make_detection(sid=100003, priority=1, src_ip='10.0.0.7', dst_ip='192.168.1.22',
                                   timestamp='2026-11-17T23:00:00Z'))
    manager.flush()
    return manager, repo


def test_save_and_reload_keeps_all_required_fields(make_detection, make_manager, tmp_path):
    _, repo = seed_alerts(make_detection, make_manager)
    loaded = repo.load()
    assert len(loaded) == 3
    row = next(alert for alert in loaded if alert.sid == 100001)
    assert row.alert_id == 'A000001'
    assert row.severity == 'HIGH'
    assert row.message == 'TEST rule message'
    assert row.classtype == 'web-application-attack'
    assert row.src_ip == '10.0.0.5'
    assert row.dst_ip == '192.168.1.20'
    assert row.src_port == 40000
    assert row.dst_port == 80
    assert row.protocol == 'TCP'
    assert row.application_protocol == 'HTTP'
    assert row.flow_id == 'F123'
    assert row.count == 2
    assert row.first_seen == '2026-11-15T00:00:00.000000Z'
    assert row.last_seen == '2026-11-15T00:00:30.000000Z'
    reloaded = AlertRepository(tmp_path / 'alerts.jsonl').load()
    assert [alert.to_dict() for alert in loaded] == [alert.to_dict() for alert in reloaded]


def test_query_by_time_range(make_detection, make_manager):
    _, repo = seed_alerts(make_detection, make_manager)
    assert len(repo.query(from_time='2026-11-15T00:00:00Z', to_time='2026-11-15T23:59:59Z')) == 1
    assert len(repo.query(from_time='2026-11-16T10:00:00Z', to_time='2026-11-16T10:00:00Z')) == 1
    assert len(repo.query(from_time='2026-11-17T00:00:00Z')) == 1
    assert len(repo.query(to_time='2026-11-14T23:59:59Z')) == 0
    assert len(repo.query()) == 3


def test_query_by_severity_sid_and_ip(make_detection, make_manager):
    _, repo = seed_alerts(make_detection, make_manager)
    assert [alert.sid for alert in repo.query(severity='HIGH')] == [100001]
    assert [alert.sid for alert in repo.query(severity='LOW')] == []
    assert [alert.sid for alert in repo.query(sid=100002)] == [100002]
    assert [alert.sid for alert in repo.query(sid=[100001, 100003])] == [100001, 100003]
    assert [alert.sid for alert in repo.query(src_ip='10.0.0.7')] == [100003]
    assert [alert.sid for alert in repo.query(dst_ip='192.168.1.21')] == [100002]
    assert [alert.sid for alert in repo.query(protocol='udp')] == [100002]
    assert [alert.sid for alert in repo.query(application_protocol='DNS')] == [100002]
    combined = repo.query(from_time='2026-11-15T00:00:00Z', to_time='2026-11-16T23:59:59Z',
                          severity=['HIGH', 'MEDIUM'])
    assert [alert.sid for alert in combined] == [100001, 100002]


def test_empty_repository(make_manager):
    _, repo = make_manager()
    assert repo.load() == []
    assert repo.query() == []


def test_next_alert_id_continues_sequence(make_detection, make_manager):
    manager, repo = seed_alerts(make_detection, make_manager)
    assert repo.next_alert_id() == 4
    manager.process(make_detection(sid=100009))
    row = manager.flush()[0]
    assert row['alert_id'] == 'A000004'


def test_add_rejects_non_dict(make_manager):
    _, repo = make_manager()
    with pytest.raises(TypeError):
        repo.add('not-a-dict')


def test_malformed_line_raises(tmp_path):
    path = tmp_path / 'bad.jsonl'
    path.write_text('{"event_type": "alert"}\n', encoding='utf-8')
    repo = AlertRepository(path)
    with pytest.raises(ValueError):
        repo.load()
