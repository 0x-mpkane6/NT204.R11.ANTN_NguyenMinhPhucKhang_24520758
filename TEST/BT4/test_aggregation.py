import pytest

from src.alert import AlertConfig

TS = '2026-11-15T00:00:00Z'


def test_two_distinct_events_create_two_alerts(make_detection, make_manager):
    manager, repo = make_manager()
    manager.process(make_detection(sid=100001))
    manager.process(make_detection(sid=100002))
    rows = manager.flush()
    assert len(rows) == 2
    assert {row['sid'] for row in rows} == {100001, 100002}
    assert [alert.sid for alert in repo.load()] == [100001, 100002]


def test_repeated_events_within_window_aggregate(make_detection, make_manager):
    manager, repo = make_manager(config=AlertConfig(aggregation_window_seconds=60))
    first = manager.process(make_detection(timestamp=TS))
    second = manager.process(make_detection(timestamp='2026-11-15T00:00:30Z', packet_id=2))
    assert first.status == 'created'
    assert second.status == 'aggregated'
    assert second.alert_id == first.alert_id
    assert second.alert['count'] == 2
    assert second.alert['first_seen'] == '2026-11-15T00:00:00.000000Z'
    assert second.alert['last_seen'] == '2026-11-15T00:00:30.000000Z'
    rows = manager.flush()
    assert len(rows) == 1
    assert rows[0]['count'] == 2
    loaded = repo.load()
    assert len(loaded) == 1
    assert loaded[0].count == 2
    assert loaded[0].first_seen == '2026-11-15T00:00:00.000000Z'
    assert loaded[0].last_seen == '2026-11-15T00:00:30.000000Z'


def test_event_outside_window_opens_new_group(make_detection, make_manager):
    manager, repo = make_manager(config=AlertConfig(aggregation_window_seconds=60))
    first = manager.process(make_detection(timestamp=TS))
    second = manager.process(make_detection(timestamp='2026-11-15T00:01:01Z', packet_id=2))
    assert first.status == 'created'
    assert second.status == 'created'
    assert second.finalized is not None
    assert second.finalized['count'] == 1
    assert second.alert_id != first.alert_id
    assert len(repo.load()) == 1          # first group persisted when superseded
    rows = manager.flush()
    assert len(rows) == 1                 # second group persisted on flush
    loaded = repo.load()
    assert [alert.count for alert in loaded] == [1, 1]
    assert loaded[1].first_seen == loaded[1].last_seen == '2026-11-15T00:01:01.000000Z'


def test_event_at_window_boundary_still_aggregates(make_detection, make_manager):
    manager, _ = make_manager(config=AlertConfig(aggregation_window_seconds=60))
    manager.process(make_detection(timestamp=TS))
    result = manager.process(make_detection(timestamp='2026-11-15T00:01:00Z'))
    assert result.status == 'aggregated'


def test_custom_window_config(make_detection, make_manager):
    manager, _ = make_manager(config=AlertConfig(aggregation_window_seconds=5))
    manager.process(make_detection(timestamp=TS))
    assert manager.process(make_detection(timestamp='2026-11-15T00:00:05Z')).status == 'aggregated'
    assert manager.process(make_detection(timestamp='2026-11-15T00:00:11Z')).status == 'created'


def test_aggregation_disabled_creates_separate_alerts(make_detection, make_manager):
    manager, repo = make_manager(config=AlertConfig(aggregation_enabled=False))
    first = manager.process(make_detection(timestamp=TS))
    second = manager.process(make_detection(timestamp='2026-11-15T00:00:10Z'))
    assert first.status == 'created'
    assert second.status == 'created'
    assert second.finalized is not None
    assert [alert.count for alert in repo.load()] == [1, 1]
    assert manager.flush() == []


def test_aggregation_key_is_sid_src_ip_dst_ip(make_detection, make_manager):
    manager, _ = make_manager()
    events = [
        dict(sid=1, src_ip='10.0.0.1', dst_ip='10.0.0.9'),   # group 1
        dict(sid=1, src_ip='10.0.0.1', dst_ip='10.0.0.8'),   # group 2 (dst differs)
        dict(sid=1, src_ip='10.0.0.2', dst_ip='10.0.0.9'),   # group 3 (src differs)
        dict(sid=2, src_ip='10.0.0.1', dst_ip='10.0.0.9'),   # group 4 (sid differs)
        dict(sid=1, src_ip='10.0.0.1', dst_ip='10.0.0.9'),   # aggregates with group 1
    ]
    for extra in events:
        manager.process(make_detection(**extra))
    rows = manager.flush()
    assert len(rows) == 4
    assert sum(row['count'] for row in rows) == 5
    by_key = {(row['sid'], row['src_ip'], row['dst_ip']): row for row in rows}
    assert by_key[(1, '10.0.0.1', '10.0.0.9')]['count'] == 2


def test_out_of_order_timestamps_keep_extremes(make_detection, make_manager):
    manager, _ = make_manager()
    manager.process(make_detection(timestamp='2026-11-15T00:01:00Z'))
    result = manager.process(make_detection(timestamp='2026-11-15T00:00:30Z'))
    assert result.status == 'aggregated'
    assert result.alert['first_seen'] == '2026-11-15T00:00:30.000000Z'
    assert result.alert['last_seen'] == '2026-11-15T00:01:00.000000Z'


def test_flush_finalizes_pending_groups(make_detection, make_manager):
    manager, repo = make_manager()
    manager.process(make_detection(sid=1))
    assert repo.load() == []
    assert len(manager.pending_alerts()) == 1
    rows = manager.flush()
    assert len(rows) == 1
    assert len(repo.load()) == 1
    assert manager.pending_alerts() == []
    assert manager.flush() == []
    assert manager.stats['alerts_finalized'] == 1
