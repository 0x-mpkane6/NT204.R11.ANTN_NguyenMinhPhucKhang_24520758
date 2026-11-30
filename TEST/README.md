# Kiểm thử theo bài tập

| Bài | Script | Báo cáo đối chiếu testcase trong đề |
|---|---|---|
| Bài 1 — Capture & Parser | [BT1](BT1)/test_*.py | [Bảng kết quả bài 1](BT1/README.md) |
| Bài 2 — Decoder, Preprocessor, Flow Tracker | [BT2](BT2)/test_*.py | [Bảng kết quả bài 2](BT2/README.md) |
| Bài 3 — Core Engine & Snort Rule Matching | [BT3](BT3)/test_*.py | [Bảng kết quả bài 3](BT3/README.md) |
| Bài 4 — Alert & Report | [BT4](BT4)/test_*.py | [Bảng kết quả bài 4](BT4/README.md) |

Mỗi thư mục có result/pytest.txt và result/pytest.xml làm bằng chứng chạy. README.md là báo cáo Markdown gồm yêu cầu, cách kiểm chứng, cơ chế hệ thống, hàm test và kết quả. legacy-results/ giữ nguyên các báo cáo cũ trước khi sắp xếp, không dùng làm kết quả mới nhất.

Chạy tất cả từ thư mục gốc repo:

```bash
.venv/bin/python -B -m pytest -v TEST/BT1 TEST/BT2 TEST/BT3 TEST/BT4
```

Khi chạy chung nhiều thư mục, các file test phải có basename khác nhau để pytest không nhầm module (bài 4 dùng `test_alert_repository.py` vì bài 3 đã có `test_repository.py`).

Các test raw/MIME phục vụ đầu vào decoder được xếp vào bài 2. Test PCAP bài 1 có thêm kiểm tra liên kết flow vì đang chạy trên pipeline tích hợp hiện tại. Test CLI bài 3 và bài 4 chạy `main.py` bằng subprocess với PCAP do test tự tạo.
