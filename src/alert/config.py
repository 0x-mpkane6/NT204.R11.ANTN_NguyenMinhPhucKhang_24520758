import math
from dataclasses import dataclass, field

SEVERITY_ORDER = ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}
DEFAULT_SEVERITY_MAP = {1: 'CRITICAL', 2: 'HIGH', 3: 'MEDIUM', 4: 'LOW'}


@dataclass(frozen=True)
class AlertConfig:
    """Single source of alert configuration: severity mapping, filters, aggregation."""
    severity_map: dict = field(default_factory=lambda: dict(DEFAULT_SEVERITY_MAP))
    default_severity: str = 'LOW'
    min_severity: str | None = None
    suppressed_sids: frozenset = frozenset()
    allowed_sids: frozenset | None = None
    src_ip_filter: frozenset | None = None
    dst_ip_filter: frozenset | None = None
    protocol_filter: frozenset | None = None
    aggregation_enabled: bool = True
    aggregation_window_seconds: float = 60.0
    alert_id_prefix: str = 'A'
    alert_id_width: int = 6

    def __post_init__(self):
        if not isinstance(self.severity_map, dict) or not self.severity_map:
            raise ValueError('severity_map must be a non-empty mapping')
        for priority, severity in self.severity_map.items():
            if type(priority) is not int or priority < 1:
                raise ValueError('severity_map keys must be positive integers')
            if severity not in SEVERITY_ORDER:
                raise ValueError('Unknown severity: ' + str(severity))
        if self.default_severity not in SEVERITY_ORDER:
            raise ValueError('Unknown default_severity: ' + self.default_severity)
        if self.min_severity is not None and self.min_severity not in SEVERITY_ORDER:
            raise ValueError('Unknown min_severity: ' + self.min_severity)
        if type(self.aggregation_enabled) is not bool:
            raise ValueError('aggregation_enabled must be a bool')
        if not math.isfinite(self.aggregation_window_seconds) or self.aggregation_window_seconds <= 0:
            raise ValueError('aggregation_window_seconds must be a positive finite number')
        if not isinstance(self.alert_id_prefix, str) or not self.alert_id_prefix:
            raise ValueError('alert_id_prefix must be a non-empty string')
        if type(self.alert_id_width) is not int or self.alert_id_width < 1:
            raise ValueError('alert_id_width must be a positive integer')
