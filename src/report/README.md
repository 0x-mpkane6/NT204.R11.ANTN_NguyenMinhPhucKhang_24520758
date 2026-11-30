# Report Module — thống kê cảnh báo

Đọc dữ liệu từ Alert Repository, tổng hợp thống kê cho một khoảng thời gian và xuất báo cáo human-readable (text) cùng machine-readable (JSON). Module chỉ đọc, không sửa repository.

```python
from src.report import ReportGenerator, save_report

generator = ReportGenerator(repo, top_n=10)
data = generator.generate(from_time='2026-11-15T00:00:00Z', to_time='2026-11-16T23:59:59Z', bucket='hour')
text = generator.render_text(data)
save_report(data, text, 'output/report.txt', 'output/report.json')
```

## Nội dung thống kê

- **Overview**: tổng số alert (dòng repository), tổng event sau aggregation (`sum(count)`), phân bố severity CRITICAL/HIGH/MEDIUM/LOW.
- **SID/classtype**: mỗi SID kèm tổng event, số alert, message và classtype; Top-N SID xếp theo tổng event rồi số alert. Classtype rỗng gom vào `UNCLASSIFIED`.
- **Top-N source/destination IP**: xếp theo tổng event rồi số alert.
- **Protocol**: đếm theo transport protocol và application protocol.
- **Time series**: alerts và tổng event theo bucket `hour` (mặc định) hoặc `minute`, tính từ `timestamp` (UTC) của alert; chỉ gồm bucket có dữ liệu.

`from_time`/`to_time` là cận bao gồm; bỏ trống nghĩa là không giới hạn. Khoảng không có dữ liệu trả báo cáo rỗng hợp lệ (số 0, danh sách rỗng), không crash. `from_time > to_time` hoặc `bucket` lạ báo lỗi cấu hình.

## Định dạng output

- Text bắt đầu bằng dòng `IDS SECURITY REPORT`, ghi rõ `Period`, `Generated`, số liệu tổng quan và từng nhóm thống kê.
- JSON là `json.dumps` của cùng một data dict mà text được render, nên hai bản nhất quán với nhau và với dữ liệu repository.
- `save_report` ghi hai file và trả về đường dẫn; tên JSON trong CLI lấy từ tên file text (`.txt` → `.json`).

Xem [README module Alert](../alert/README.md) và bảng testcase [TEST/BT4](../../TEST/BT4/README.md). OpenAI Codex hỗ trợ triển khai và kiểm thử module này.
