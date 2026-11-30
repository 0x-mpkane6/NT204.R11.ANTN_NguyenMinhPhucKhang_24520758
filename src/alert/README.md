# Alert Module — cảnh báo từ Detection Event

Nhận Detection Event của Core Engine (bài 3), chuẩn hóa thành Alert Object thống nhất, lọc theo cấu hình, gom nhóm trong aggregation window và lưu bền vững vào JSONL. Không thực hiện lại rule matching; xử lý độc lập với Core Engine.

```python
from src.alert import AlertConfig, AlertManager, AlertRepository

repo = AlertRepository('output/alerts.jsonl')
manager = AlertManager(repo, AlertConfig(min_severity='HIGH', aggregation_window_seconds=60))
result = manager.process(detection_event)   # AlertResult: created / aggregated / rejected
manager.flush()                             # ghi các nhóm đang mở vào repository
repo.close()
```

| File | Vai trò |
|---|---|
| config.py | `AlertConfig` — nguồn duy nhất của severity mapping, filter và aggregation |
| models.py | `Alert` dataclass + `parse_timestamp`/`format_timestamp` chuẩn hóa UTC |
| manager.py | `AlertManager` — validate, normalize, map severity, filter, aggregate |
| repository.py | `AlertRepository` — lưu JSONL append-only, load và query |
| exporter.py | `format_alert`/`export_alerts` — xuất ngắn gọn ra console/file |

## Alert Object

Mỗi dòng alert JSONL có `event_type: alert` và các trường: `alert_id`, `sid`, `severity`, `message`, `classtype`, `timestamp` (= first_seen, UTC), `first_seen`, `last_seen`, `count`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `application_protocol`, `flow_id`. Dữ liệu đủ để Report Module thống kê mà không cần đọc lại packet.

- Trường bắt buộc của input: `sid`, `timestamp`, `src_ip`, `dst_ip`, `protocol`, `msg`; thiếu/sai → `AlertResult('rejected', reason=...)`, không crash. `priority` thiếu hoặc ngoài map dùng `default_severity`.
- `alert_id` dạng `A000001`, cấp tuần tự chỉ khi tạo nhóm mới; `AlertRepository.next_alert_id()` nối chuỗi sau dữ liệu đã lưu.
- Severity mặc định theo priority Snort: 1→CRITICAL, 2→HIGH, 3→MEDIUM, 4→LOW; thay đổi bằng `AlertConfig.severity_map`.

## Filtering và aggregation

- Filter thực hiện trước khi gom: `min_severity`, `suppressed_sids`, `allowed_sids`, `src_ip_filter`, `dst_ip_filter`, `protocol_filter`. Event bị lọc không bao giờ ghi repository.
- Khóa gom nhóm: `(sid, src_ip, dst_ip)`. Cửa sổ trượt theo `last_seen`: event cách sự kiện cuối cùng quá `aggregation_window_seconds` mở nhóm mới; ngang cửa sổ vẫn gom vào nhóm cũ. `first_seen`/`last_seen` lấy cận nhỏ nhất/lớn nhất, `count` đếm số event.
- Nhóm được finalize (ghi repository) khi bị thay thế bởi nhóm mới cùng khóa hoặc khi `flush()`; `aggregation_enabled=False` ghi ngay mỗi event thành một alert riêng.

## Repository và query

`AlertRepository.query(from_time, to_time, *, severity, sid, src_ip, dst_ip, protocol, application_protocol)` lọc theo khoảng thời gian bao gồm cận (so theo `timestamp`) kết hợp các tiêu chí; mọi tham số tùy chọn. File dòng hỏng báo lỗi kèm số dòng thay vì im lặng bỏ qua.

Xem [README module Report](../report/README.md) và bảng testcase [TEST/BT4](../../TEST/BT4/README.md). OpenAI Codex hỗ trợ triển khai và kiểm thử module này.
