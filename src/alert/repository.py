import json
from pathlib import Path

from .models import Alert, parse_timestamp


class AlertRepository:
    """Persistent JSON Lines alert store; each line is one finalized alert row."""

    def __init__(self, path):
        self.path = Path(path)
        self._writer = None

    def _ensure_writer(self):
        if self._writer is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._writer = self.path.open('a', encoding='utf-8', newline='\n')

    def add(self, alert):
        if isinstance(alert, Alert):
            alert = alert.to_dict()
        if not isinstance(alert, dict):
            raise TypeError('Repository accepts Alert objects or dicts')
        line = json.dumps(alert, ensure_ascii=False, allow_nan=False)
        self._ensure_writer()
        self._writer.write(line + '\n')
        self._writer.flush()

    def load(self):
        if not self.path.exists():
            return []
        alerts = []
        for line_number, line in enumerate(
                self.path.read_text(encoding='utf-8').splitlines(), start=1):
            if not line.strip():
                continue
            try:
                alerts.append(Alert.from_dict(json.loads(line)))
            except (ValueError, TypeError, json.JSONDecodeError) as exc:
                raise ValueError(f'Malformed alert at line {line_number}: {exc}') from exc
        return alerts

    def query(self, from_time=None, to_time=None, *, severity=None, sid=None,
              src_ip=None, dst_ip=None, protocol=None, application_protocol=None):
        """Return alerts matching the inclusive time range and optional criteria."""
        from_dt = None if from_time is None else parse_timestamp(from_time)
        to_dt = None if to_time is None else parse_timestamp(to_time)
        severities = _as_set(severity)
        sids = _as_set(sid)
        result = []
        for alert in self.load():
            start = parse_timestamp(alert.timestamp)
            if from_dt is not None and start < from_dt:
                continue
            if to_dt is not None and start > to_dt:
                continue
            if severities is not None and alert.severity not in severities:
                continue
            if sids is not None and alert.sid not in sids:
                continue
            if src_ip is not None and alert.src_ip != src_ip:
                continue
            if dst_ip is not None and alert.dst_ip != dst_ip:
                continue
            if protocol is not None and alert.protocol != protocol.upper():
                continue
            if application_protocol is not None and alert.application_protocol != application_protocol:
                continue
            result.append(alert)
        return result

    def next_alert_id(self):
        maximum = 0
        for alert in self.load():
            digits = alert.alert_id.lstrip('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz')
            if digits.isdigit():
                maximum = max(maximum, int(digits))
        return maximum + 1

    def close(self):
        if self._writer is not None:
            self._writer.close()
            self._writer = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


def _as_set(value):
    if value is None:
        return None
    if isinstance(value, (str, int)):
        return {value}
    return set(value)
