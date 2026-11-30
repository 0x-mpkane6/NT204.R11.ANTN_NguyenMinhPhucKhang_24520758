import ipaddress
from dataclasses import dataclass

from .config import SEVERITY_RANK, AlertConfig
from .models import Alert, format_timestamp, parse_timestamp


@dataclass
class AlertResult:
    status: str
    alert_id: str | None = None
    alert: dict | None = None
    reason: str | None = None
    finalized: dict | None = None


class AlertManager:
    """Turns Detection Events into unified Alerts with severity mapping,
    filtering and windowed aggregation."""

    def __init__(self, repository, config=None, id_counter=None):
        if config is None:
            config = AlertConfig()
        if not isinstance(config, AlertConfig):
            raise TypeError('config must be an AlertConfig')
        self.repository = repository
        self.config = config
        if id_counter is None:
            id_counter = repository.next_alert_id()
        if type(id_counter) is not int or id_counter < 1:
            raise ValueError('id_counter must be a positive integer')
        self._next_id = id_counter
        self._pending = {}
        self._last_seen = {}
        self._stats = dict(events_received=0, rejected_validation=0, rejected_filter=0,
                           groups_created=0, events_aggregated=0, alerts_finalized=0)

    @property
    def stats(self):
        return dict(self._stats)

    def pending_alerts(self):
        return list(self._pending.values())

    def process(self, detection):
        """Validate, normalize, filter and aggregate one Detection Event."""
        self._stats['events_received'] += 1
        if not isinstance(detection, dict):
            self._stats['rejected_validation'] += 1
            return AlertResult('rejected', reason='invalid_input:not_a_dict')
        try:
            alert = self._build_alert(detection)
        except ValueError as exc:
            self._stats['rejected_validation'] += 1
            return AlertResult('rejected', reason=str(exc))
        reject = self._filter_reason(alert)
        if reject is not None:
            self._stats['rejected_filter'] += 1
            return AlertResult('rejected', reason=reject)
        if not self.config.aggregation_enabled:
            alert.alert_id = self._allocate_id()
            self.repository.add(alert)
            self._stats['groups_created'] += 1
            self._stats['alerts_finalized'] += 1
            return AlertResult('created', alert_id=alert.alert_id,
                               alert=alert.to_dict(), finalized=alert.to_dict())
        key = (alert.sid, alert.src_ip, alert.dst_ip)
        event_time = parse_timestamp(alert.timestamp)
        pending = self._pending.get(key)
        if pending is not None:
            last = self._last_seen[key]
            if (event_time - last).total_seconds() > self.config.aggregation_window_seconds:
                finalized = self._finalize(key)
                alert.alert_id = self._allocate_id()
                self._pending[key] = alert
                self._last_seen[key] = event_time
                self._stats['groups_created'] += 1
                return AlertResult('created', alert_id=alert.alert_id,
                                   alert=alert.to_dict(), finalized=finalized)
            pending.count += 1
            if event_time < parse_timestamp(pending.first_seen):
                pending.first_seen = alert.timestamp
                pending.timestamp = alert.timestamp
            if event_time > parse_timestamp(pending.last_seen):
                pending.last_seen = alert.timestamp
            self._last_seen[key] = max(last, event_time)
            self._stats['events_aggregated'] += 1
            return AlertResult('aggregated', alert_id=pending.alert_id, alert=pending.to_dict())
        alert.alert_id = self._allocate_id()
        self._pending[key] = alert
        self._last_seen[key] = event_time
        self._stats['groups_created'] += 1
        return AlertResult('created', alert_id=alert.alert_id, alert=alert.to_dict())

    def flush(self):
        """Persist all pending groups; returns the finalized alert rows."""
        finalized = []
        for key in sorted(self._pending):
            finalized.append(self._finalize(key))
        return finalized

    def _finalize(self, key):
        alert = self._pending.pop(key)
        self._last_seen.pop(key, None)
        self.repository.add(alert)
        self._stats['alerts_finalized'] += 1
        return alert.to_dict()

    def _allocate_id(self):
        alert_id = f'{self.config.alert_id_prefix}{self._next_id:0{self.config.alert_id_width}d}'
        self._next_id += 1
        return alert_id

    def _build_alert(self, detection):
        missing = [name for name in ('sid', 'timestamp', 'src_ip', 'dst_ip', 'protocol', 'msg')
                   if detection.get(name) in (None, '')]
        if missing:
            raise ValueError('missing_required_field:' + ','.join(missing))
        sid = detection['sid']
        if type(sid) is not int or sid < 1:
            raise ValueError('invalid_field:sid')
        try:
            src_ip = str(ipaddress.ip_address(detection['src_ip']))
            dst_ip = str(ipaddress.ip_address(detection['dst_ip']))
        except ValueError:
            raise ValueError('invalid_field:ip_address')
        if not isinstance(detection['protocol'], str) or not detection['protocol'].strip():
            raise ValueError('invalid_field:protocol')
        protocol = detection['protocol'].strip().upper()
        if not isinstance(detection['msg'], str) or not detection['msg'].strip():
            raise ValueError('invalid_field:msg')
        try:
            timestamp = format_timestamp(parse_timestamp(detection['timestamp']))
        except ValueError as exc:
            raise ValueError('invalid_field:timestamp') from exc
        severity = self.config.severity_map.get(detection.get('priority'),
                                                self.config.default_severity)
        ports = {}
        for name in ('src_port', 'dst_port'):
            value = detection.get(name)
            if value is None:
                ports[name] = None
            elif type(value) is int and 0 <= value <= 65535:
                ports[name] = value
            else:
                raise ValueError('invalid_field:' + name)
        application_protocol = detection.get('application_protocol')
        if not isinstance(application_protocol, str) or not application_protocol.strip():
            application_protocol = 'UNKNOWN'
        flow_id = detection.get('flow_id')
        if flow_id is not None and not isinstance(flow_id, str):
            raise ValueError('invalid_field:flow_id')
        classtype = detection.get('classtype')
        if classtype is not None and not isinstance(classtype, str):
            raise ValueError('invalid_field:classtype')
        return Alert(alert_id='', sid=sid, severity=severity,
                     message=detection['msg'].strip(), classtype=classtype,
                     timestamp=timestamp, first_seen=timestamp, last_seen=timestamp,
                     count=1, src_ip=src_ip, dst_ip=dst_ip,
                     src_port=ports['src_port'], dst_port=ports['dst_port'],
                     protocol=protocol, application_protocol=application_protocol,
                     flow_id=flow_id)

    def _filter_reason(self, alert):
        config = self.config
        if config.min_severity is not None and SEVERITY_RANK[alert.severity] < SEVERITY_RANK[config.min_severity]:
            return 'filtered:min_severity'
        if alert.sid in config.suppressed_sids:
            return 'filtered:sid_suppressed'
        if config.allowed_sids is not None and alert.sid not in config.allowed_sids:
            return 'filtered:sid_not_allowed'
        if config.src_ip_filter is not None and alert.src_ip not in config.src_ip_filter:
            return 'filtered:src_ip'
        if config.dst_ip_filter is not None and alert.dst_ip not in config.dst_ip_filter:
            return 'filtered:dst_ip'
        if config.protocol_filter is not None and alert.protocol not in config.protocol_filter:
            return 'filtered:protocol'
        return None
