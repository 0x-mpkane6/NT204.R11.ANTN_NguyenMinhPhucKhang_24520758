from src.alert import AlertConfig


def test_min_severity_filters_lower_alerts(make_detection, make_manager):
    config = AlertConfig(min_severity='HIGH')
    manager, repo = make_manager(config=config)
    results = {priority: manager.process(make_detection(priority=priority, sid=1000 + priority))
               for priority in (1, 2, 3, 4)}
    assert results[1].status == 'created'     # CRITICAL
    assert results[2].status == 'created'     # HIGH
    assert results[3].status == 'rejected'    # MEDIUM
    assert results[4].status == 'rejected'    # LOW
    assert results[3].reason == 'filtered:min_severity'
    assert results[4].reason == 'filtered:min_severity'
    manager.flush()
    assert {alert.severity for alert in repo.load()} == {'CRITICAL', 'HIGH'}


def test_suppressed_sid_not_stored_as_normal_alert(make_detection, make_manager):
    config = AlertConfig(suppressed_sids=frozenset({100002}))
    manager, repo = make_manager(config=config)
    suppressed = manager.process(make_detection(sid=100002))
    assert suppressed.status == 'rejected'
    assert suppressed.reason == 'filtered:sid_suppressed'
    assert suppressed.alert is None
    accepted = manager.process(make_detection(sid=100001))
    assert accepted.status == 'created'
    manager.flush()
    assert [alert.sid for alert in repo.load()] == [100001]


def test_suppressed_sid_never_persisted_even_after_flush(make_detection, make_manager):
    config = AlertConfig(suppressed_sids=frozenset({100001}))
    manager, repo = make_manager(config=config)
    for shift in range(3):
        manager.process(make_detection(timestamp=f'2026-11-15T00:0{shift}:00Z'))
    assert manager.flush() == []
    assert repo.load() == []


def test_allowed_sids_allowlist(make_detection, make_manager):
    config = AlertConfig(allowed_sids=frozenset({100001}))
    manager, _ = make_manager(config=config)
    assert manager.process(make_detection(sid=100001)).status == 'created'
    rejected = manager.process(make_detection(sid=100002))
    assert rejected.status == 'rejected'
    assert rejected.reason == 'filtered:sid_not_allowed'


def test_source_destination_and_protocol_filters(make_detection, make_manager):
    config = AlertConfig(src_ip_filter=frozenset({'10.0.0.5'}),
                         dst_ip_filter=frozenset({'192.168.1.20'}),
                         protocol_filter=frozenset({'TCP'}))
    manager, _ = make_manager(config=config)
    assert manager.process(make_detection(sid=1)).status == 'created'
    assert manager.process(make_detection(sid=2, src_ip='10.9.9.9')).status == 'rejected'
    assert manager.process(make_detection(sid=3, dst_ip='8.8.8.8')).status == 'rejected'
    assert manager.process(make_detection(sid=4, protocol='UDP')).status == 'rejected'
    assert manager.process(make_detection(sid=5, protocol='udp')).status == 'rejected'


def test_filters_apply_before_aggregation(make_detection, make_manager):
    config = AlertConfig(min_severity='MEDIUM')
    manager, repo = make_manager(config=config)
    manager.process(make_detection(priority=3, timestamp='2026-11-15T00:00:00Z'))
    rejected = manager.process(make_detection(priority=4, timestamp='2026-11-15T00:00:10Z'))
    assert rejected.status == 'rejected'
    assert rejected.reason == 'filtered:min_severity'
    manager.flush()
    rows = repo.load()
    assert len(rows) == 1
    assert rows[0].severity == 'MEDIUM'
    assert rows[0].count == 1  # rejected event never entered aggregation
