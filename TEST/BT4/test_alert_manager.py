import pytest

from src.alert import AlertConfig

TS0 = '2026-11-15T00:00:00Z'


def test_valid_detection_creates_alert_object(make_detection, make_manager):
    manager, repo = make_manager()
    result = manager.process(make_detection())
    assert result.status == 'created'
    alert = result.alert
    assert alert['event_type'] == 'alert'
    assert alert['alert_id'] == 'A000001'
    assert alert['sid'] == 100001
    assert alert['severity'] == 'HIGH'
    assert alert['message'] == 'TEST rule message'
    assert alert['classtype'] == 'web-application-attack'
    assert alert['src_ip'] == '10.0.0.5'
    assert alert['dst_ip'] == '192.168.1.20'
    assert alert['src_port'] == 40000
    assert alert['dst_port'] == 80
    assert alert['protocol'] == 'TCP'
    assert alert['application_protocol'] == 'HTTP'
    assert alert['flow_id'] == 'F123'
    assert alert['count'] == 1
    assert alert['timestamp'] == alert['first_seen'] == alert['last_seen'] == '2026-11-15T00:00:00.000000Z'
    manager.flush()
    assert len(repo.load()) == 1


def test_alert_ids_unique_and_sequential(make_detection, make_manager):
    manager, _ = make_manager()
    first = manager.process(make_detection(sid=1))
    second = manager.process(make_detection(sid=2))
    assert first.alert['alert_id'] == 'A000001'
    assert second.alert['alert_id'] == 'A000002'
    assert first.alert['alert_id'] != second.alert['alert_id']


def test_alert_id_sequence_not_consumed_by_aggregation(make_detection, make_manager):
    manager, repo = make_manager()
    first = manager.process(make_detection(timestamp=TS0))
    manager.process(make_detection(timestamp='2026-11-15T00:00:10Z'))
    manager.process(make_detection(sid=100002, timestamp=TS0))
    assert first.alert['alert_id'] == 'A000001'
    manager.flush()
    assert {alert.alert_id for alert in repo.load()} == {'A000001', 'A000002'}


@pytest.mark.parametrize('priority,expected', [(1, 'CRITICAL'), (2, 'HIGH'), (3, 'MEDIUM'), (4, 'LOW')])
def test_priority_to_severity_mapping(priority, expected, make_detection, make_manager):
    manager, _ = make_manager()
    result = manager.process(make_detection(priority=priority))
    assert result.alert['severity'] == expected


def test_severity_mapping_comes_from_config(make_detection, make_manager):
    config = AlertConfig(severity_map={1: 'HIGH', 2: 'MEDIUM', 3: 'LOW', 4: 'LOW'})
    manager, _ = make_manager(config=config)
    assert manager.process(make_detection(priority=1, sid=1)).alert['severity'] == 'HIGH'
    assert manager.process(make_detection(priority=2, sid=2)).alert['severity'] == 'MEDIUM'
    assert manager.process(make_detection(priority=3, sid=3)).alert['severity'] == 'LOW'


def test_unmapped_priority_uses_default_severity(make_detection, make_manager):
    manager, _ = make_manager()
    assert manager.process(make_detection(priority=99)).alert['severity'] == 'LOW'
    no_priority = make_detection(sid=100002)
    del no_priority['priority']
    assert manager.process(no_priority).alert['severity'] == 'LOW'
    manager2, _ = make_manager(config=AlertConfig(default_severity='MEDIUM'))
    assert manager2.process(make_detection(priority=99)).alert['severity'] == 'MEDIUM'


REQUIRED_FIELDS = ('sid', 'timestamp', 'src_ip', 'dst_ip', 'protocol', 'msg')


@pytest.mark.parametrize('missing', REQUIRED_FIELDS)
def test_missing_required_field_rejected(missing, make_detection, make_manager):
    manager, repo = make_manager()
    detection = make_detection()
    del detection[missing]
    result = manager.process(detection)
    assert result.status == 'rejected'
    assert result.reason.startswith('missing_required_field')
    assert missing in result.reason
    assert result.alert is None
    assert manager.flush() == []
    assert repo.load() == []


def test_empty_values_count_as_missing(make_detection, make_manager):
    manager, _ = make_manager()
    result = manager.process(make_detection(msg=''))
    assert result.status == 'rejected'
    assert 'msg' in result.reason


def test_non_dict_input_rejected(make_manager):
    manager, _ = make_manager()
    for value in (None, 'x', 5, ['a']):
        result = manager.process(value)
        assert result.status == 'rejected'
        assert result.reason == 'invalid_input:not_a_dict'


@pytest.mark.parametrize('field,value', [
    ('timestamp', 'not-a-time'),
    ('src_ip', '999.0.0.1'),
    ('dst_ip', '10.0.0.0/24'),
    ('sid', 0),
    ('sid', -1),
    ('sid', '100001'),
    ('src_port', '80'),
    ('src_port', 70000),
    ('dst_port', -1),
    ('protocol', 6),
    ('flow_id', 123),
])
def test_invalid_field_values_rejected(field, value, make_detection, make_manager):
    manager, _ = make_manager()
    result = manager.process(make_detection(**{field: value}))
    assert result.status == 'rejected'
    assert result.reason.startswith('invalid_field')


def test_normalization_of_optional_fields(make_detection, make_manager):
    manager, _ = make_manager()
    detection = make_detection(protocol='tcp', application_protocol=None, flow_id=None,
                               src_port=None, dst_port=None)
    detection.pop('classtype')
    alert = manager.process(detection).alert
    assert alert['protocol'] == 'TCP'
    assert alert['application_protocol'] == 'UNKNOWN'
    assert alert['flow_id'] is None
    assert alert['src_port'] is None
    assert alert['dst_port'] is None
    assert alert['classtype'] is None


def test_timestamp_normalized_to_utc(make_detection, make_manager):
    manager, _ = make_manager()
    offset = manager.process(make_detection(timestamp='2026-11-15T07:00:00+07:00')).alert
    assert offset['timestamp'] == '2026-11-15T00:00:00.000000Z'
    naive = manager.process(make_detection(sid=100002, timestamp='2026-11-15T00:00:00')).alert
    assert naive['timestamp'] == '2026-11-15T00:00:00.000000Z'


def test_config_rejects_invalid_values(make_manager):
    _, repo = make_manager()
    from src.alert import AlertManager
    for kwargs in ({'severity_map': {1: 'EXTREME'}}, {'min_severity': 'EXTREME'},
                   {'aggregation_window_seconds': 0}, {'aggregation_window_seconds': -5},
                   {'alert_id_width': 0}):
        with pytest.raises(ValueError):
            AlertManager(repo, AlertConfig(**kwargs))
