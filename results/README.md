# Kết quả thực nghiệm SQLite

[50 lượt đo](raw_experiment_runs.csv) · [Số liệu tổng hợp](summary_metrics.json) · [Biểu đồ](figures/) · [Bảng 4.5](../docs/tables/bang-4.5.csv)

Thực nghiệm chạy trên Python 3.14.10 và SQLite 3.50.4 (:memory:), tối đa 8 tiến trình. Sau khi hiệu chỉnh trên seed 100, năm cấu hình được đánh giá trên 72.500 phiên thuộc 10 seed độc lập.

| Cấu hình | DS1 hợp lệ | DS2 chặn | DS3 Accuracy | DS3 F1 | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|
| M0 | 43,16% | 20,00% | 39,85% | 24,96% | 0,062 | 0,132 |
| M1 | 39,18% | 72,00% | 48,68% | 47,79% | 0,059 | 0,105 |
| M2 | 82,98% | 72,00% | 69,42% | 58,55% | 0,083 | 0,127 |
| M3 | 82,98% | 92,00% | 79,10% | 75,16% | 0,098 | 0,171 |
| M4 | 96,09% | 100,00% | 88,92% | 87,84% | 0,110 | 0,183 |

## Cách đối chiếu RQ3

- [DS1](ds1_latency_ms.csv) gồm 450 dòng mỗi seed. Mỗi ô kết quả là số mili giây xử lý lệnh xác thực TOTP sau các lần nhập nhầm, bao gồm toàn bộ giao dịch SQLite trong RAM. Phép đo loại trừ thời gian tạo mã phía người dùng, kết nối HTTP và ghi xuống đĩa.
- Tính p95 cho từng seed rồi lấy trung bình. Với M4, kết quả là **0,183 ms**, đạt mục tiêu dưới 1 ms trong điều kiện trên. Nếu gộp trực tiếp 4.500 phiên thì p95 là 0,176 ms. Thời gian có thể thay đổi theo tải máy.
- [DS3](ds3_correct.csv) gồm 6.000 dòng. Mỗi dòng ghép các quyết định trên cùng seed và cùng thứ tự phiên. Giá trị 1 là đúng, 0 là sai. Đếm b khi M4 đúng và đối chứng sai, c khi đối chứng đúng và M4 sai. Mức tăng Accuracy bằng `100 × (b − c) / 6.000` điểm phần trăm. Làm tròn sau phép chia.
- [Kết quả SQL Server trước đây](sqlserver/summary_metrics.json) được giữ để đối chiếu với [mã nguồn của lần chạy cũ](https://github.com/thanhviet308/ATBMHTTT/tree/0d04d68). Lần đó dùng ODBC trong Docker. Khác biệt về môi trường thực thi và cách lưu trữ ảnh hưởng đến độ trễ. Hai phép đo chưa đủ để kết luận hệ quản trị nào nhanh hơn trên mọi ứng dụng.
