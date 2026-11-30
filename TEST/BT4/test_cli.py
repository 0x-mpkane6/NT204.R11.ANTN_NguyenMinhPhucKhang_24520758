import json
import subprocess
import sys
from pathlib import Path

from scapy.all import Ether, IP, Raw, TCP, wrpcap

ROOT = Path(__file__).resolve().parents[2]

ALERT_FIELDS = ('alert_id', 'sid', 'severity', 'message', 'timestamp', 'first_seen',
                'last_seen', 'count', 'src_ip', 'dst_ip', 'src_port', 'dst_port',
                'protocol', 'application_protocol', 'flow_id')


def run_cli(tmp_path, *extra_args):
    pcap = tmp_path / 'input.pcap'
    packets = [
        Ether()/IP(src='10.0.0.1', dst='10.0.0.2')/TCP(sport=12345, dport=80, flags='PA')/Raw(b'GET / HTTP/1.1\r\n\r\n'),
        Ether()/IP(src='10.0.0.1', dst='10.0.0.2')/TCP(sport=12345, dport=80, flags='PA')/Raw(b'GET /x HTTP/1.1\r\n\r\n'),
    ]
    packets[0].time = 1700000000.0
    packets[1].time = 1700000030.0
    wrpcap(str(pcap), packets)
    rules = tmp_path / 'local.rules'
    rules.write_text('alert tcp any any -> any 80 (msg:"cli demo"; content:"GET"; '
                     'offset:0; depth:4; sid:100001; rev:1; priority:2;)\n')
    paths = {name: tmp_path / (name + '.jsonl') for name in ('events', 'flows', 'detections', 'alerts')}
    command = [sys.executable, '-B', str(ROOT/'main.py'), '--pcap', str(pcap), '--rules', str(rules),
               '--output', str(paths['events']), '--flow-output', str(paths['flows']),
               '--detection-output', str(paths['detections']), '--alert-output', str(paths['alerts']),
               *extra_args]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=60)
    return result, paths


def test_cli_pcap_produces_alerts_and_report(tmp_path):
    report_text = tmp_path / 'report.txt'
    result, paths = run_cli(tmp_path, '--report', '--report-output', str(report_text))
    assert result.returncode == 0, result.stderr
    alerts = [json.loads(line) for line in paths['alerts'].read_text().splitlines()]
    assert len(alerts) == 1
    alert = alerts[0]
    for field in ALERT_FIELDS:
        assert field in alert
    assert alert['sid'] == 100001
    assert alert['severity'] == 'HIGH'
    assert alert['count'] == 2
    assert alert['src_ip'] == '10.0.0.1'
    assert alert['dst_ip'] == '10.0.0.2'
    assert '[ALERT]' in result.stdout
    assert 'Alert statistics' in result.stdout
    report_json = tmp_path / 'report.json'
    assert report_json.exists()
    data = json.loads(report_json.read_text(encoding='utf-8'))
    assert data['overview']['total_alerts'] == 1
    assert data['overview']['total_count'] == 2
    assert data['overview']['severity']['HIGH'] == 2
    assert report_text.read_text(encoding='utf-8').startswith('IDS SECURITY REPORT')
    assert 'Total alerts: 1' in report_text.read_text(encoding='utf-8')


def test_cli_no_aggregation_creates_two_alert_rows(tmp_path):
    result, paths = run_cli(tmp_path, '--no-aggregation')
    assert result.returncode == 0, result.stderr
    alerts = [json.loads(line) for line in paths['alerts'].read_text().splitlines()]
    assert len(alerts) == 2
    assert [alert['count'] for alert in alerts] == [1, 1]


def test_cli_suppress_sid_writes_no_alerts(tmp_path):
    result, paths = run_cli(tmp_path, '--suppress-sid', '100001')
    assert result.returncode == 0, result.stderr
    assert not paths['alerts'].exists() or paths['alerts'].read_text() == ''
    detections = [json.loads(line) for line in paths['detections'].read_text().splitlines()]
    assert len(detections) == 2  # detection still emitted; only alerts suppressed


def test_live_callback_writes_alerts(tmp_path, monkeypatch):
    import main
    rules = tmp_path / 'sample.rules'
    rules.write_text('alert tcp any any -> any 80 (msg:"live"; sid:1; rev:1; priority:2;)')
    def capture(interface, handler, on_idle=None):
        handler(IP(bytes(IP()/TCP(dport=80))))
    monkeypatch.setattr(main, 'capture_live', capture)
    monkeypatch.setattr(sys, 'argv', ['main.py', '--interface', 'fake', '--rules', str(rules),
                                      '--output', str(tmp_path/'events.jsonl')])
    main.main()
    alert_path = tmp_path / 'alerts_events.jsonl'
    lines = [json.loads(line) for line in alert_path.read_text().splitlines()]
    assert len(lines) == 1
    assert lines[0]['sid'] == 1
    assert lines[0]['severity'] == 'HIGH'
    assert lines[0]['count'] == 1
    assert 'flow_id' in lines[0]
