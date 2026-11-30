from dataclasses import dataclass
from datetime import datetime, timezone


def parse_timestamp(value):
    """Accept an ISO string or datetime, return an aware UTC datetime."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError('Empty timestamp')
        if text.endswith('Z'):
            text = text[:-1] + '+00:00'
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError('Invalid ISO timestamp') from exc
    else:
        raise ValueError('Timestamp must be a string or datetime')
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_timestamp(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


@dataclass
class Alert:
    """Unified alert object: one row per aggregation group."""
    alert_id: str
    sid: int
    severity: str
    message: str
    classtype: str | None
    timestamp: str
    first_seen: str
    last_seen: str
    count: int
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    application_protocol: str
    flow_id: str | None

    def to_dict(self):
        return {
            'event_type': 'alert',
            'alert_id': self.alert_id,
            'sid': self.sid,
            'severity': self.severity,
            'message': self.message,
            'classtype': self.classtype,
            'timestamp': self.timestamp,
            'first_seen': self.first_seen,
            'last_seen': self.last_seen,
            'count': self.count,
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'protocol': self.protocol,
            'application_protocol': self.application_protocol,
            'flow_id': self.flow_id,
        }

    @classmethod
    def from_dict(cls, data):
        required = ('alert_id', 'sid', 'severity', 'message', 'timestamp',
                    'first_seen', 'last_seen', 'count', 'src_ip', 'dst_ip',
                    'protocol', 'application_protocol')
        if not isinstance(data, dict):
            raise ValueError('Alert row must be a dict')
        missing = [key for key in required if key not in data]
        if missing:
            raise ValueError('Alert row missing fields: ' + ', '.join(missing))
        return cls(
            alert_id=data['alert_id'],
            sid=data['sid'],
            severity=data['severity'],
            message=data['message'],
            classtype=data.get('classtype'),
            timestamp=data['timestamp'],
            first_seen=data['first_seen'],
            last_seen=data['last_seen'],
            count=data['count'],
            src_ip=data['src_ip'],
            dst_ip=data['dst_ip'],
            src_port=data.get('src_port'),
            dst_port=data.get('dst_port'),
            protocol=data['protocol'],
            application_protocol=data['application_protocol'],
            flow_id=data.get('flow_id'),
        )
