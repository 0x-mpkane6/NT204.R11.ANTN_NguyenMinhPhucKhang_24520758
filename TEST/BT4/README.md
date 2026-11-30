# Bài 4 — Báo cáo Alert & Report cho hệ thống IDS

Đối chiếu mục 2–5 của `Bai-tap-04_Alert_Report_IDS.pdf`. Lần chạy ngày 30/11/2026: **67 test instances PASS**, không FAIL/SKIP. Hồi quy cả BT1–BT4: **253 PASS**. Số instance có tính các biến thể parametrize, không phải số testcase trong đề.

Bằng chứng: [báo cáo BT4](result/pytest.txt), [JUnit XML](result/pytest.xml), [hồi quy toàn bộ](result/regression.txt). Bảng dưới ánh xạ 14 testcase trong đề vào cơ chế và assert thực tế; PASS chỉ áp dụng phạm vi kiểm thử được mô tả.

| # | Testcase theo đề | Kiểm chứng / kết quả mong đợi | Hệ thống đáp ứng bằng gì | Script và hàm test | Kết quả |
|---|---|---|---|---|---|
| 1 | Detection Event hợp lệ → Alert Object | Alert đủ trường bắt buộc, alert_id duy nhất | `AlertManager._build_alert` chuẩn hóa timestamp/IP/protocol/port, `_allocate_id` cấp ID tuần tự A000001 | [test_alert_manager.py](test_alert_manager.py): `test_valid_detection_creates_alert_object`, `test_alert_ids_unique_and_sequential`, `test_alert_id_sequence_not_consumed_by_aggregation` | PASS |
| 2 | Priority → severity | Ánh xạ đúng mức theo cấu hình | `AlertConfig.severity_map` tập trung một chỗ; priority lạ/thiếu dùng `default_severity` | [test_alert_manager.py](test_alert_manager.py): `test_priority_to_severity_mapping`, `test_severity_mapping_comes_from_config`, `test_unmapped_priority_uses_default_severity` | PASS |
| 3 | Event thiếu trường | Không crash; reject với lý do rõ ràng | `process` trả `AlertResult('rejected', reason=...)`; field sai kiểu/giá trị cũng bị reject | [test_alert_manager.py](test_alert_manager.py): `test_missing_required_field_rejected`, `test_empty_values_count_as_missing`, `test_non_dict_input_rejected`, `test_invalid_field_values_rejected` | PASS |
| 4 | Filter theo severity | Alert dưới ngưỡng bị loại đúng | `min_severity` so rank qua `SEVERITY_RANK`, reject với `filtered:min_severity` trước khi vào aggregation | [test_filtering.py](test_filtering.py): `test_min_severity_filters_lower_alerts`, `test_filters_apply_before_aggregation` | PASS |
| 5 | Filter theo SID | SID suppressed không lưu như alert thường | `suppressed_sids`/`allowed_sids` trong config; reject và không bao giờ ghi repository | [test_filtering.py](test_filtering.py): `test_suppressed_sid_not_stored_as_normal_alert`, `test_suppressed_sid_never_persisted_even_after_flush`, `test_allowed_sids_allowlist` | PASS |
| 6 | Hai event khác nhau | Tạo hai alert/nhóm độc lập | Khóa gom `(sid, src_ip, dst_ip)`; khác khóa → nhóm riêng | [test_aggregation.py](test_aggregation.py): `test_two_distinct_events_create_two_alerts`, `test_aggregation_key_is_sid_src_ip_dst_ip` | PASS |
| 7 | Event lặp trong cửa sổ | Aggregate; count/first_seen/last_seen chính xác | Window trượt theo `last_seen`; cập nhật count và cận thời gian, kể cả timestamp lộn xộn | [test_aggregation.py](test_aggregation.py): `test_repeated_events_within_window_aggregate`, `test_event_at_window_boundary_still_aggregates`, `test_out_of_order_timestamps_keep_extremes` | PASS |
| 8 | Event ngoài cửa sổ | Tạo alert/nhóm mới, nhóm cũ được lưu | Nhóm cũ finalize vào repository, nhóm mới mở với alert_id mới | [test_aggregation.py](test_aggregation.py): `test_event_outside_window_opens_new_group`, `test_custom_window_config`, `test_aggregation_disabled_creates_separate_alerts` | PASS |
| 9 | Repository | Lưu và đọc lại không mất trường bắt buộc | JSONL một dòng một alert; `Alert.from_dict` kiểm tra trường bắt buộc; đọc lại qua instance mới giữ nguyên nội dung | [test_alert_repository.py](test_alert_repository.py): `test_save_and_reload_keeps_all_required_fields`, `test_next_alert_id_continues_sequence`, `test_malformed_line_raises` | PASS |
| 10 | Query | Đúng theo thời gian và ≥1 tiêu chí khác | `AlertRepository.query` lọc from/to bao gồm cận, kết hợp severity/sid/src/dst IP/protocol | [test_alert_repository.py](test_alert_repository.py): `test_query_by_time_range`, `test_query_by_severity_sid_and_ip`, `test_empty_repository` | PASS |
| 11 | Severity statistics | Tổng và phân bố severity đúng dữ liệu mẫu | `ReportGenerator` đếm total_alerts, tổng count sau aggregation, phân bố 4 mức | [test_report.py](test_report.py): `test_totals_and_severity_distribution` | PASS |
| 12 | Top SID/IP | Xếp hạng Top-N SID và source/destination IP đúng | Sắp xếp theo tổng count rồi số alert; giới hạn `top_n`; kèm classtype/message của SID | [test_report.py](test_report.py): `test_top_sid_ranking_and_limit`, `test_top_source_and_destination_ip` | PASS |
| 13 | Protocol/time statistics | Thống kê protocol và alerts theo thời gian đúng | Đếm transport/application protocol; time series per minute hoặc per hour | [test_report.py](test_report.py): `test_protocol_stats`, `test_time_series_per_minute`, `test_time_series_per_hour` | PASS |
| 14 | Report output | Human-readable + JSON, số liệu nhất quán | `render_text` và `to_json` sinh từ cùng một data dict; đối chiếu lại số liệu repository; khoảng rỗng cho báo cáo rỗng hợp lệ | [test_report.py](test_report.py): `test_text_and_json_outputs_consistent_with_repository`, `test_empty_period_returns_valid_report`, `test_save_report_writes_text_and_json` | PASS |

Ngoài 14 testcase, [test_cli.py](test_cli.py) chứng minh tích hợp end-to-end: chạy `main.py` bằng subprocess với PCAP thật do test tạo, kiểm tra alert JSONL, report text/JSON và `[ALERT]` trên console; `--no-aggregation` tách mỗi event thành một alert; `--suppress-sid` chặn alert nhưng detection vẫn được ghi; live callback giả lập ghi alert đúng file mặc định.

## Chạy và cập nhật bằng chứng

Từ thư mục gốc repo:

```bash
.venv/bin/python -B -m pytest -v TEST/BT4 \
  --junitxml=TEST/BT4/result/pytest.xml > TEST/BT4/result/pytest.txt 2>&1
.venv/bin/python -B -m pytest -q TEST/BT1 TEST/BT2 TEST/BT3 TEST/BT4 \
  --junitxml=TEST/BT4/result/regression.xml > TEST/BT4/result/regression.txt 2>&1
```

TXT để đọc, XML cho công cụ báo cáo; README này được đối chiếu thủ công, không tự cập nhật sau khi sửa source. Lưu ý khi chạy chung nhiều thư mục test, các file test phải có basename khác nhau (đã đổi tên thành `test_alert_repository.py` để không trùng với bài 3).

## Phạm vi còn lại

- Aggregation là cửa sổ trượt theo sự kiện: nhóm được finalize khi event cùng khóa vượt window hoặc khi `flush()`; nhóm không có event mới vẫn chờ đến flush thay vì hết hạn theo thời gian thực. Điều này không ảnh hưởng dữ liệu cuối cùng.
- Repository là JSONL append-only: alert chỉ xuất hiện trong file khi nhóm đóng. Report sinh sau khi flush nên luôn nhất quán với dữ liệu đã lưu.
- Time series chỉ gồm các bucket có dữ liệu; severity mapping mặc định theo priority Snort 1→CRITICAL … 4→LOW, đổi được qua `AlertConfig`.
- Query so khớp IP theo chuỗi chuẩn hóa, chưa hỗ trợ CIDR trong tiêu chí query.
- CLI live chưa được chứng minh trên capture mạng thực tế; PCAP test dùng file tự tạo trong thư mục tạm.

Các điểm trên là giới hạn được công bố, không che giấu bằng tổng số test PASS. Báo cáo này chứng minh 14 testcase trong phạm vi hiện tại, không chứng minh tương thích SIEM hay mọi hidden input.
