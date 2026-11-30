import json

import pytest

from src.report import ReportGenerator, save_report


def build_repo(make_detection, make_manager):
    """Seed a repository with a known dataset for report assertions."""
    manager, repo = make_manager()
    events = [
        dict(sid=100001, priority=2, src_ip='10.0.0.5', dst_ip='192.168.1.20', protocol='TCP',
             application_protocol='HTTP', timestamp='2026-11-15T00:05:00Z'),
        dict(sid=100001, priority=2, src_ip='10.0.0.5', dst_ip='192.168.1.20', protocol='TCP',
             application_protocol='HTTP', timestamp='2026-11-15T00:05:30Z'),
        dict(sid=100001, priority=2, src_ip='10.0.0.5', dst_ip='192.168.1.20', protocol='TCP',
             application_protocol='HTTP', timestamp='2026-11-15T00:06:00Z'),
        dict(sid=100002, priority=1, src_ip='10.0.0.6', dst_ip='192.168.1.20', protocol='TCP',
             application_protocol='HTTP', timestamp='2026-11-15T01:30:00Z'),
        dict(sid=100003, priority=4, src_ip='10.0.0.5', dst_ip='192.168.1.21', protocol='UDP',
             application_protocol='DNS', timestamp='2026-11-16T00:10:00Z'),
    ]
    for extra in events:
        manager.process(make_detection(**extra))
    manager.flush()
    return manager, repo


def test_totals_and_severity_distribution(make_detection, make_manager):
    _, repo = build_repo(make_detection, make_manager)
    data = ReportGenerator(repo, top_n=10).generate()
    overview = data['overview']
    assert overview['total_alerts'] == 3
    assert overview['total_count'] == 5
    assert overview['severity'] == {'CRITICAL': 1, 'HIGH': 3, 'MEDIUM': 0, 'LOW': 1}


def test_top_sid_ranking_and_limit(make_detection, make_manager):
    _, repo = build_repo(make_detection, make_manager)
    data = ReportGenerator(repo, top_n=2).generate()
    assert [item['sid'] for item in data['sid_stats']] == [100001, 100002]
    assert data['sid_stats'][0]['count'] == 3
    assert data['sid_stats'][0]['alerts'] == 1
    assert data['sid_stats'][0]['message'] == 'TEST rule message'
    assert data['sid_stats'][0]['classtype'] == 'web-application-attack'
    assert len(data['sid_stats']) == 2  # top_n limit


def test_top_source_and_destination_ip(make_detection, make_manager):
    _, repo = build_repo(make_detection, make_manager)
    data = ReportGenerator(repo, top_n=10).generate()
    assert [item['ip'] for item in data['top_sources']] == ['10.0.0.5', '10.0.0.6']
    assert data['top_sources'][0]['count'] == 4
    assert data['top_sources'][0]['alerts'] == 2
    assert [item['ip'] for item in data['top_destinations']] == ['192.168.1.20', '192.168.1.21']
    assert data['top_destinations'][0]['count'] == 4


def test_protocol_stats(make_detection, make_manager):
    _, repo = build_repo(make_detection, make_manager)
    data = ReportGenerator(repo, top_n=10).generate()
    assert data['protocols']['transport'] == {'TCP': 4, 'UDP': 1}
    assert data['protocols']['application'] == {'HTTP': 4, 'DNS': 1}


def test_time_series_per_minute(make_detection, make_manager):
    _, repo = build_repo(make_detection, make_manager)
    data = ReportGenerator(repo, top_n=10).generate(bucket='minute')
    buckets = {item['start']: item for item in data['time_series']}
    assert buckets['2026-11-15T00:05:00.000000Z']['alerts'] == 1
    assert buckets['2026-11-15T00:05:00.000000Z']['count'] == 3
    assert buckets['2026-11-15T01:30:00.000000Z']['count'] == 1
    assert buckets['2026-11-16T00:10:00.000000Z']['count'] == 1
    assert sum(item['count'] for item in data['time_series']) == 5


def test_time_series_per_hour(make_detection, make_manager):
    _, repo = build_repo(make_detection, make_manager)
    data = ReportGenerator(repo, top_n=10).generate(bucket='hour')
    starts = {item['start'] for item in data['time_series']}
    assert starts == {'2026-11-15T00:00:00.000000Z', '2026-11-15T01:00:00.000000Z',
                      '2026-11-16T00:00:00.000000Z'}
    assert sum(item['count'] for item in data['time_series']) == 5


def test_text_and_json_outputs_consistent_with_repository(make_detection, make_manager):
    _, repo = build_repo(make_detection, make_manager)
    generator = ReportGenerator(repo, top_n=10)
    data = generator.generate(from_time='2026-11-15T00:00:00Z', to_time='2026-11-15T23:59:59Z')
    text = generator.render_text(data)
    assert 'IDS SECURITY REPORT' in text
    assert 'Period: 2026-11-15T00:00:00.000000Z -> 2026-11-15T23:59:59.000000Z' in text
    assert 'Total alerts: 2' in text
    assert 'Total events: 4' in text
    assert 'CRITICAL: 1' in text
    assert 'HIGH: 3' in text
    assert 'sid 100001 (3 events, 1 alerts)' in text
    assert '10.0.0.5 (3)' in text
    assert 'TCP 4' in text
    parsed = json.loads(generator.to_json(data))
    assert parsed == data
    assert parsed['overview']['total_alerts'] == 2
    assert parsed['overview']['total_count'] == 4
    assert sum(parsed['overview']['severity'].values()) == 4
    # every number in the report is derivable from the repository rows
    rows = repo.query(from_time='2026-11-15T00:00:00Z', to_time='2026-11-15T23:59:59Z')
    assert len(rows) == parsed['overview']['total_alerts']
    assert sum(row.count for row in rows) == parsed['overview']['total_count']


def test_empty_period_returns_valid_report(make_detection, make_manager):
    _, repo = build_repo(make_detection, make_manager)
    generator = ReportGenerator(repo, top_n=10)
    data = generator.generate(from_time='2025-01-01T00:00:00Z', to_time='2025-01-02T00:00:00Z')
    assert data['overview']['total_alerts'] == 0
    assert data['overview']['total_count'] == 0
    assert data['sid_stats'] == []
    assert data['top_sources'] == []
    assert data['time_series'] == []
    text = generator.render_text(data)
    assert 'Total alerts: 0' in text
    assert 'No alerts in the selected period.' in text
    assert json.loads(generator.to_json(data)) == data


def test_report_rejects_invalid_inputs(make_detection, make_manager):
    _, repo = build_repo(make_detection, make_manager)
    with pytest.raises(ValueError):
        ReportGenerator(repo, top_n=0)
    generator = ReportGenerator(repo)
    with pytest.raises(ValueError):
        generator.generate(from_time='2026-11-16T00:00:00Z', to_time='2026-11-15T00:00:00Z')
    with pytest.raises(ValueError):
        generator.generate(bucket='day')


def test_save_report_writes_text_and_json(make_detection, make_manager, tmp_path):
    _, repo = build_repo(make_detection, make_manager)
    generator = ReportGenerator(repo)
    data = generator.generate()
    text_path, json_path = save_report(data, generator.render_text(data),
                                       tmp_path / 'report.txt', tmp_path / 'report.json')
    assert text_path.read_text(encoding='utf-8').startswith('IDS SECURITY REPORT')
    saved = json.loads(json_path.read_text(encoding='utf-8'))
    assert saved['overview']['total_alerts'] == 3
    assert saved['overview']['total_count'] == 5
