import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from src.alert.models import format_timestamp, parse_timestamp

SEVERITY_DISPLAY_ORDER = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')


class ReportGenerator:
    """Aggregates repository alerts into IDS reports (text + JSON)."""

    def __init__(self, repository, top_n=10):
        if type(top_n) is not int or top_n < 1:
            raise ValueError('top_n must be a positive integer')
        self.repository = repository
        self.top_n = top_n

    def generate(self, from_time=None, to_time=None, bucket='hour'):
        """Build the report data dict for the given inclusive time range."""
        if bucket not in ('hour', 'minute'):
            raise ValueError("bucket must be 'hour' or 'minute'")
        from_dt = None if from_time is None else parse_timestamp(from_time)
        to_dt = None if to_time is None else parse_timestamp(to_time)
        if from_dt is not None and to_dt is not None and from_dt > to_dt:
            raise ValueError('from_time must not be after to_time')
        alerts = self.repository.query(from_time=from_dt, to_time=to_dt)
        severity = Counter()
        sid_events = Counter()
        sid_alerts = Counter()
        sid_meta = {}
        classtype_events = Counter()
        classtype_alerts = Counter()
        src_events = Counter()
        src_alerts = Counter()
        dst_events = Counter()
        dst_alerts = Counter()
        transport = Counter()
        application = Counter()
        bucket_events = Counter()
        bucket_alerts = Counter()
        for alert in alerts:
            severity[alert.severity] += alert.count
            sid_events[alert.sid] += alert.count
            sid_alerts[alert.sid] += 1
            sid_meta.setdefault(alert.sid, {'message': alert.message, 'classtype': alert.classtype})
            classtype = alert.classtype or 'UNCLASSIFIED'
            classtype_events[classtype] += alert.count
            classtype_alerts[classtype] += 1
            src_events[alert.src_ip] += alert.count
            src_alerts[alert.src_ip] += 1
            dst_events[alert.dst_ip] += alert.count
            dst_alerts[alert.dst_ip] += 1
            transport[alert.protocol] += alert.count
            application[alert.application_protocol] += alert.count
            start = _bucket_start(parse_timestamp(alert.timestamp), bucket)
            bucket_events[start] += alert.count
            bucket_alerts[start] += 1
        return {
            'report_type': 'ids_security_report',
            'generated_at': format_timestamp(datetime.now(timezone.utc)),
            'period': {
                'from': format_timestamp(from_dt) if from_dt is not None else None,
                'to': format_timestamp(to_dt) if to_dt is not None else None,
            },
            'top_n': self.top_n,
            'overview': {
                'total_alerts': len(alerts),
                'total_count': sum(alert.count for alert in alerts),
                'severity': {name: severity.get(name, 0) for name in SEVERITY_DISPLAY_ORDER},
            },
            'sid_stats': sorted(
                ({'sid': sid, 'alerts': sid_alerts[sid], 'count': sid_events[sid],
                  'message': sid_meta[sid]['message'], 'classtype': sid_meta[sid]['classtype']}
                 for sid in sid_events),
                key=lambda item: (-item['count'], -item['alerts'], item['sid']))[:self.top_n],
            'classtype_stats': sorted(
                ({'classtype': name, 'alerts': classtype_alerts[name], 'count': classtype_events[name]}
                 for name in classtype_events),
                key=lambda item: (-item['count'], item['classtype'])),
            'top_sources': sorted(
                ({'ip': ip, 'alerts': src_alerts[ip], 'count': src_events[ip]} for ip in src_events),
                key=lambda item: (-item['count'], -item['alerts'], item['ip']))[:self.top_n],
            'top_destinations': sorted(
                ({'ip': ip, 'alerts': dst_alerts[ip], 'count': dst_events[ip]} for ip in dst_events),
                key=lambda item: (-item['count'], -item['alerts'], item['ip']))[:self.top_n],
            'protocols': {
                'transport': dict(sorted(transport.items(), key=lambda item: (-item[1], item[0]))),
                'application': dict(sorted(application.items(), key=lambda item: (-item[1], item[0]))),
            },
            'time_series': [
                {'start': format_timestamp(start), 'alerts': bucket_alerts[start],
                 'count': bucket_events[start]}
                for start in sorted(bucket_events)
            ],
        }

    def render_text(self, data):
        overview = data['overview']
        period = data['period']
        lines = ['IDS SECURITY REPORT']
        lines.append(f"Period: {period['from'] or '*'} -> {period['to'] or '*'}")
        lines.append(f"Generated: {data['generated_at']}")
        lines.append(f"Total alerts: {overview['total_alerts']} | Total events: {overview['total_count']}")
        lines.append('Severity: ' + ' | '.join(
            f"{name}: {overview['severity'].get(name, 0)}" for name in SEVERITY_DISPLAY_ORDER))
        if overview['total_alerts'] == 0:
            lines.append('No alerts in the selected period.')
            return '\n'.join(lines) + '\n'
        lines.append('Top SIDs:')
        for item in data['sid_stats']:
            lines.append(f"  sid {item['sid']} ({item['count']} events, {item['alerts']} alerts) "
                         f"{item['message']}")
        lines.append('Classtypes:')
        for item in data['classtype_stats']:
            lines.append(f"  {item['classtype']} ({item['count']} events, {item['alerts']} alerts)")
        lines.append('Top sources:')
        for item in data['top_sources']:
            lines.append(f"  {item['ip']} ({item['count']})")
        lines.append('Top destinations:')
        for item in data['top_destinations']:
            lines.append(f"  {item['ip']} ({item['count']})")
        lines.append('Transport protocols: ' +
                     ', '.join(f"{name} {count}" for name, count in data['protocols']['transport'].items()))
        lines.append('Application protocols: ' +
                     ', '.join(f"{name} {count}" for name, count in data['protocols']['application'].items()))
        lines.append('Timeline:')
        for item in data['time_series']:
            lines.append(f"  {item['start']} {item['alerts']} alerts ({item['count']} events)")
        return '\n'.join(lines) + '\n'

    def to_json(self, data):
        return json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + '\n'


def _bucket_start(dt, bucket):
    if bucket == 'minute':
        return dt.replace(second=0, microsecond=0)
    return dt.replace(minute=0, second=0, microsecond=0)


def save_report(data, text, text_path, json_path):
    """Write the human-readable and machine-readable reports to files."""
    text_path, json_path = Path(text_path), Path(json_path)
    text_path.parent.mkdir(parents=True, exist_ok=True)
    text_path.write_text(text, encoding='utf-8', newline='\n')
    json_path.write_text(json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + '\n',
                         encoding='utf-8', newline='\n')
    return text_path, json_path
