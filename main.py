import argparse
import json
import math
import sys

from scapy.error import Scapy_Exception
from datetime import datetime, timezone
from functools import partial
from itertools import count
from pathlib import Path

from src.logging.jsonl_writer import JsonlWriter
from src.capture.capture import capture_live, read_pcap
from src.parser.packet_parser import parse_packet
from src.decoder import decode_event
from src.preprocessor import preprocess_event
from src.flow import FlowTracker
from src.engine import RuleFile, load_rules, RuleRepository, RuleMatcher, EvaluationEngine
from src.alert import AlertConfig, AlertManager, AlertRepository, SEVERITY_ORDER, format_alert, parse_timestamp
from src.report import ReportGenerator, save_report
import time


def handle_packet(packet, writer, packet_ids, tracker=None, engine=None, detection_writer=None,
                  alert_manager=None):
    try:
        parsed = parse_packet(packet)
        if parsed is None:
            return
        parsed["timestamp"] = datetime.fromtimestamp(
            float(packet.time), tz=timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z")
        parsed = decode_event(parsed)
        parsed = preprocess_event(parsed)
        if parsed["processing_action"] == "drop":
            return
        json.dumps(parsed, ensure_ascii=False, allow_nan=False)
    except Exception as exc:
        print(f"Skipping malformed packet: {type(exc).__name__}: {exc}", file=sys.stderr)
        return
    if tracker is not None:
        parsed = tracker.track(parsed)
    parsed["packet_id"] = next(packet_ids)
    if engine is not None:
        evaluation = engine.evaluate(parsed)
        parsed['evaluation'] = {'status': evaluation.status,
                                'candidate_count': evaluation.candidate_count,
                                'evaluated_count': evaluation.evaluated_count,
                                'detection_count': len(evaluation.detections),
                                'diagnostics': evaluation.diagnostics}
        for detection in evaluation.detections:
            detection_writer.write(detection)
            print(f"[DETECTION] sid={detection['sid']} packet={parsed['packet_id']} {detection['msg']}", flush=True)
            if alert_manager is not None:
                result = alert_manager.process(detection)
                if result.finalized:
                    print('[ALERT] ' + format_alert(result.finalized), flush=True)
    writer.write(parsed)
    print(f"\n{'=' * 64}\nPacket #{parsed['packet_id']} | {parsed['timestamp']}")
    print(json.dumps(parsed, ensure_ascii=False, indent=2), flush=True)


def main():
    parser = argparse.ArgumentParser()
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--interface", type=str)
    source.add_argument("--pcap", type=str)
    parser.add_argument(
        "--output", type=Path,
        help="Output file (default: output/events_HH-MM-SS-microseconds_DD-MM-YYYY.jsonl)",
    )
    parser.add_argument('--flow-output', type=Path)
    parser.add_argument('--tcp-timeout', type=float, default=120)
    parser.add_argument('--udp-timeout', type=float, default=30)
    parser.add_argument('--max-flows', type=int, default=10000)
    parser.add_argument('--rules', type=Path, action='append', help='Rule file; repeat for multiple files')
    parser.add_argument('--disable-rule-file', type=Path, action='append', default=[])
    parser.add_argument('--disable-sid', type=int, action='append', default=[])
    parser.add_argument('--enable-sid', type=int, action='append', help='SID allowlist; repeat to allow more')
    parser.add_argument('--detection-output', type=Path)
    parser.add_argument('--allow-inferred-established', action='store_true')
    parser.add_argument('--alert-output', type=Path)
    parser.add_argument('--min-severity', type=str, help='Discard alerts below this severity (LOW/MEDIUM/HIGH/CRITICAL)')
    parser.add_argument('--aggregation-window', type=float, default=60.0, help='Aggregation window in seconds')
    parser.add_argument('--no-aggregation', action='store_true', help='Disable alert aggregation')
    parser.add_argument('--suppress-sid', type=int, action='append', default=[], help='Suppress alerts for a SID; repeat for more')
    parser.add_argument('--report', action='store_true', help='Generate an IDS report after the run')
    parser.add_argument('--report-output', type=Path, help='Report text file; JSON written next to it')
    parser.add_argument('--report-from', type=str, help='Report period start (ISO timestamp)')
    parser.add_argument('--report-to', type=str, help='Report period end (ISO timestamp)')
    parser.add_argument('--top-n', type=int, default=10, help='Report Top-N limit; default 10')
    args = parser.parse_args()
    if args.min_severity is not None and args.min_severity not in SEVERITY_ORDER:
        parser.error('--min-severity must be one of: ' + ', '.join(SEVERITY_ORDER))
    if not math.isfinite(args.aggregation_window) or args.aggregation_window <= 0:
        parser.error('--aggregation-window must be a positive finite number of seconds')
    if args.top_n < 1:
        parser.error('--top-n must be a positive integer')
    if args.output is None:
        started_at = datetime.now().astimezone().strftime("%H-%M-%S-%f_%d-%m-%Y")
        args.output = Path(__file__).resolve().parent / "output" / f"events_{started_at}.jsonl"

    flow_path = args.flow_output or args.output.with_name('flows_' + args.output.stem.removeprefix('events_') + '.jsonl')
    detection_path = args.detection_output or args.output.with_name('detections_' + args.output.stem.removeprefix('events_') + '.jsonl')
    alert_path = args.alert_output or detection_path.with_name('alerts_' + detection_path.stem.removeprefix('detections_') + '.jsonl')
    rule_paths = args.rules if args.rules is not None else [Path(__file__).resolve().parent / 'rules' / 'local.rules']
    output_paths = [args.output.resolve(), flow_path.resolve(), detection_path.resolve(), alert_path.resolve()]
    report_text_path = report_json_path = None
    if args.report:
        report_text_path = args.report_output or alert_path.with_name(
            'report_' + alert_path.stem.removeprefix('alerts_') + '.txt')
        report_json_path = report_text_path.with_name(report_text_path.stem + '.json')
        if report_text_path.resolve() == report_json_path.resolve():
            parser.error('Report text and JSON paths must differ')
        output_paths += [report_text_path.resolve(), report_json_path.resolve()]
        report_from = report_to = None
        try:
            if args.report_from is not None:
                report_from = parse_timestamp(args.report_from)
            if args.report_to is not None:
                report_to = parse_timestamp(args.report_to)
        except ValueError as exc:
            parser.error(f'Invalid report time: {exc}')
    if len(set(output_paths)) != len(output_paths):
        parser.error('Event, flow, detection, alert and report output paths must all differ')
    inputs = {p.resolve() for p in rule_paths}
    if args.pcap:
        inputs.add(Path(args.pcap).resolve())
    if inputs.intersection(output_paths):
        parser.error('Output path must not overwrite an input file')
    try:
        tracker = FlowTracker(args.tcp_timeout, args.udp_timeout, args.max_flows)
        disabled_files = {p.resolve() for p in args.disable_rule_file}
        report = load_rules([RuleFile(p, p.resolve() not in disabled_files) for p in rule_paths],
                            disabled_sids=args.disable_sid, enabled_sids=args.enable_sid)
        print('Rule loading: ' + json.dumps(report.counts), flush=True)
        for diagnostic in report.diagnostics:
            print('Rule diagnostic: ' + json.dumps(diagnostic), file=sys.stderr)
        if not report.rules:
            print('WARNING: No active rules; no detections will be generated.', file=sys.stderr)
        engine = EvaluationEngine(RuleRepository(report.rules),
                                  RuleMatcher(allow_inferred_established=args.allow_inferred_established))
        alert_repo = AlertRepository(alert_path)
        alert_manager = AlertManager(alert_repo, AlertConfig(
            min_severity=args.min_severity,
            suppressed_sids=frozenset(args.suppress_sid),
            aggregation_enabled=not args.no_aggregation,
            aggregation_window_seconds=args.aggregation_window,
        ))
        with JsonlWriter(args.output) as writer, JsonlWriter(flow_path) as flow_writer, JsonlWriter(detection_path) as detection_writer:
            tracker.emit = flow_writer.write
            print(f"Source: {args.interface or args.pcap}")
            print(f"JSONL output: {writer.path.resolve()}", flush=True)
            print(f"Flow output: {flow_writer.path.resolve()}", flush=True)
            print(f"Detection output: {detection_writer.path.resolve()}", flush=True)
            print(f"Alert output: {alert_path.resolve()}", flush=True)
            handler = partial(handle_packet, writer=writer, packet_ids=count(1), tracker=tracker,
                              engine=engine, detection_writer=detection_writer,
                              alert_manager=alert_manager)
            reason = 'end_of_input'
            try:
                if args.interface:
                    capture_live(args.interface, handler, on_idle=lambda: tracker.expire(time.time()))
                else:
                    read_pcap(args.pcap, handler)
            except KeyboardInterrupt:
                reason = 'interrupted'
                raise
            except Exception:
                reason = 'capture_error'
                raise
            finally:
                tracker.flush(reason)
                for alert in alert_manager.flush():
                    print('[ALERT] ' + format_alert(alert), flush=True)
                print('Alert statistics: ' + json.dumps(alert_manager.stats), flush=True)
                print('Engine statistics: ' + json.dumps(engine.stats), flush=True)
                if args.report:
                    generator = ReportGenerator(alert_repo, top_n=args.top_n)
                    data = generator.generate(from_time=report_from, to_time=report_to)
                    text = generator.render_text(data)
                    print('\n' + text, flush=True)
                    save_report(data, text, report_text_path, report_json_path)
                    print(f"Report text output: {report_text_path.resolve()}", flush=True)
                    print(f"Report JSON output: {report_json_path.resolve()}", flush=True)
                alert_repo.close()

    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, EOFError, Scapy_Exception) as exc:
        parser.exit(1, f"Capture/logging error: {exc}\n")


if __name__ == "__main__":
    main()
