import sys

from .models import Alert


def format_alert(alert):
    """One-line concise representation of an alert for console/file export."""
    if isinstance(alert, Alert):
        alert = alert.to_dict()
    src_port = alert['src_port'] if alert['src_port'] is not None else '-'
    dst_port = alert['dst_port'] if alert['dst_port'] is not None else '-'
    endpoint = f"{alert['src_ip']}:{src_port} -> {alert['dst_ip']}:{dst_port}"
    return (f"{alert['alert_id']} sid={alert['sid']} [{alert['severity']}] {alert['timestamp']} "
            f"count={alert['count']} {endpoint} {alert['protocol']}/{alert['application_protocol']} "
            f"flow={alert.get('flow_id') or '-'} {alert['message']}")


def export_alerts(alerts, stream=None):
    stream = stream if stream is not None else sys.stdout
    for alert in alerts:
        stream.write(format_alert(alert) + '\n')
