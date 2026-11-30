# NT204 - Hệ thống tìm kiếm, phát hiện và ngăn ngừa xâm nhập

- **Sinh viên:** Nguyễn Minh Phúc Khang
- **MSSV:** 24520758
- **Lớp:** NT204.R11.ANTN

Repository xây dựng từng phần một hệ thống IDS bằng Python theo 4 bài tập của môn NT204: bắt gói tin, phân tích giao thức, giải mã và chuẩn hóa dữ liệu, theo dõi flow hai chiều, phát hiện dấu hiệu tấn công theo rule Snort, rồi chuyển kết quả thành cảnh báo (Alert) và báo cáo thống kê (Report). Hệ thống hỗ trợ một tập con cú pháp Snort; chưa có Feature Extractor hoặc cơ chế ngăn chặn traffic.

## Luồng các thành phần

```text
rules/local.rules ──► Rule Loader ──► Parser/Validator ──► Repository/Indexer ──┐
                                                                               │
Capture / PCAP ──► Parser ──► Decoder ──► Preprocessor ──► Flow Tracker ───────┤
                                                                               ▼
                                                    Core Engine (Matcher + Evaluator)
                                                                               │
                                              Detection Event ──► Alert Manager
                                              (JSONL + terminal)   (validate, severity,
                                                                   filter, aggregation)
                                                                               │
                                                       Alert Repository (JSONL)
                                                                               │
                                                       Report Generator (text + JSON)
```

## Tổng hợp các bài

| Bài | Làm gì | Thành phần chính |
|---|---|---|
| Bài 1 | Bắt gói tin và phân tích giao thức | Capture live/PCAP; parser IPv4/TCP/UDP/HTTP/DNS/SMTP; ghi event JSONL |
| Bài 2 | Giải mã, chuẩn hóa, theo dõi flow | Decoder; Preprocessor (validate/normalize); Flow Tracker hai chiều với TCP state và timeout |
| Bài 3 | Phát hiện theo rule | Core Engine: rule loader/parser/validator, repository/indexer, matcher, evaluator → Detection Event |
| Bài 4 | Cảnh báo và báo cáo | Alert Manager (map severity, filter, aggregation); Alert Repository JSONL; Report Generator text/JSON |

## Thư mục kiểm thử

Test nằm trong `TEST/`, mỗi bài một thư mục gồm script `test_*.py`, `README.md` đối chiếu testcase và `result/` chứa bằng chứng pytest TXT/XML:

| Bài | Thư mục | Đối tượng kiểm thử |
|---|---|---|
| Bài 1 | [TEST/BT1](TEST/BT1) | Capture, parser, pipeline PCAP |
| Bài 2 | [TEST/BT2](TEST/BT2) | Decoder, preprocessor, flow tracker |
| Bài 3 | [TEST/BT3](TEST/BT3) | Core engine, rule loader/parser, matching, evaluation |
| Bài 4 | [TEST/BT4](TEST/BT4) | Alert manager, filter, aggregation, repository, report, CLI |

## Hướng dẫn sử dụng

### Cài đặt

```bash
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt   # Windows; Linux/macOS dùng .venv/bin/python
```

### Chạy

```bash
# Xem toàn bộ cờ
.venv\Scripts\python main.py --help

# Đọc file PCAP mẫu
.venv\Scripts\python main.py --pcap pcap/test-traffic.pcap

# Live capture (cần quyền bắt packet)
.venv\Scripts\python main.py --interface <tên-interface>

# Kèm alert và báo cáo
.venv\Scripts\python main.py --pcap pcap/test-traffic.pcap --report
```

| Nhóm cờ | Cờ chính |
|---|---|
| Input | `--interface` hoặc `--pcap` (chọn đúng một); `--rules` (mặc định `rules/local.rules`) |
| Output | `--output` (event), `--flow-output`, `--detection-output`, `--alert-output` — JSONL trong `output/`, mặc định tên theo thời gian |
| Alert | `--min-severity`, `--suppress-sid`, `--aggregation-window` (mặc định 60s), `--no-aggregation` |
| Report | `--report`, `--report-output` (text, kèm bản `.json`), `--report-from`/`--report-to`, `--top-n` |

### Chạy test

```bash
.venv\Scripts\python -B -m pytest -v TEST/BT1 TEST/BT2 TEST/BT3 TEST/BT4
```

Tài liệu chi tiết từng module: [Decoder](src/decoder/README.md), [Preprocessor](src/preprocessor/README.md), [Flow Tracker](src/flow/README.md), [Core Engine](src/engine/README.md), [Alert](src/alert/README.md), [Report](src/report/README.md).

## Khai báo sử dụng AI

**Công cụ:** GPT Sol 5.6, Deepseek-V4-Pro.

| Task | AI hỗ trợ |
|---|---|
| Bài 1 | Capture, parser HTTP/DNS/SMTP, application detector, JSONL writer, timestamp |
| Bài 2 | Decoder, Preprocessor, Flow Tracker |
| Bài 3 | Core Engine: rule loader/parser/validator/indexer, matching, evaluation, detection |
| Bài 4 | Alert Module (config, manager, repository, exporter), Report Module (generator, text/JSON), tích hợp CLI |
| Kiểm thử & tài liệu | Script test, bảng đối chiếu testcase, README |

> Người thực hành đã rà soát, hiểu và giải thích được mã nguồn; kết quả đã được người thực hành kiểm tra lại trước khi commit.
