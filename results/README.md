# Kết quả thực nghiệm

## SQL Server 2022

[50 lượt đo](sqlserver/raw_experiment_runs.csv) · [Kết quả tổng hợp](sqlserver/summary_metrics.json) · [12 biểu đồ](sqlserver/figures)

Chạy 72.500 phiên đánh giá trên SQL Server 2022 Developer (CU22) với Python 3.10.12, NumPy 2.2.6 và pyodbc 5.3.0 trong mạng Docker của dự án. Tổng thời gian gồm hiệu chỉnh và đánh giá là 1.058,34 giây. Máy chạy tối đa 8 tiến trình đánh giá song song.

| Cấu hình | DS1 hợp lệ | DS2 chặn | DS3 Accuracy | DS3 F1 | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|
| M0 | 43,16% | 20,00% | 39,85% | 24,96% | 6,963 | 13,245 |
| M1 | 39,18% | 72,00% | 48,68% | 47,79% | 8,003 | 12,501 |
| M2 | 82,98% | 72,00% | 69,42% | 58,55% | 9,993 | 17,247 |
| M3 | 82,98% | 92,00% | 79,10% | 75,16% | 15,654 | 30,392 |
| M4 | 96,09% | 100,00% | 88,92% | 87,84% | 16,997 | 27,799 |

Ở M4, độ trễ p95 vượt mục tiêu dưới 1 ms của câu hỏi nghiên cứu RQ3. Đây là thời gian đo ở tầng dịch vụ trên máy thực nghiệm. Ở bản web, các thao tác ghi còn phải chờ khóa giao dịch chung để duy trì thứ tự nhật ký.

## Cách đọc kết quả

Mỗi lần chạy ma trận tạo 50 dòng CSV (5 cấu hình × 10 seed) và một tệp JSON chứa số liệu tổng hợp. DS1 đo khả năng đăng nhập hợp lệ, DS2 đo khả năng chặn các tình huống mô phỏng, DS3 kết hợp cả hai.

- Các tệp [CSV](raw_experiment_runs.csv), [JSON](summary_metrics.json) và [hình gốc](figures/) ở cấp thư mục này lưu lần chạy SQLite trước khi chuyển hệ quản trị dữ liệu. Hình 3.3 trong báo cáo mới dùng [sơ đồ SQL Server](../docs/diagrams/3.3-kien-truc.png).
- Phiên bản hiện tại ghi kết quả vào `sqlserver/`. Từng kết nối sử dụng bảng tạm SQL Server trong `tempdb`. Phép đo độ trễ bắt đầu trước lời gọi xác thực mã hợp lệ của DS1 và kết thúc khi giao dịch trả về. Các giá trị p50 và p95 trong JSON là trung bình của các phân vị tương ứng trên 10 seed. Dung lượng được tính từ số trang dữ liệu và chỉ mục đã dùng của năm bảng tạm ở cuối DS3.

Không dùng độ trễ của bản SQLite để suy ra độ trễ của SQL Server. Chạy lại các lệnh trong [hướng dẫn](../README.md) để đo trên máy khác.
