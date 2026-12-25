# Kết quả thực nghiệm

Mỗi lần chạy ma trận tạo 50 dòng CSV (5 cấu hình × 10 seed) và một tệp JSON chứa số liệu tổng hợp. DS1 đo khả năng đăng nhập hợp lệ, DS2 đo khả năng chặn các tình huống mô phỏng, DS3 kết hợp cả hai.

- Các tệp [CSV](raw_experiment_runs.csv), [JSON](summary_metrics.json) và [hình gốc](figures/) ở cấp thư mục này lưu lần chạy SQLite trước khi chuyển hệ quản trị dữ liệu. Hình 3.3 trong báo cáo mới dùng [sơ đồ SQL Server](../docs/diagrams/3.3-kien-truc.png).
- Phiên bản hiện tại ghi kết quả vào `sqlserver/`. Từng kết nối sử dụng bảng tạm SQL Server trong `tempdb`. Phép đo độ trễ bắt đầu trước lời gọi xác thực mã hợp lệ của DS1 và kết thúc khi giao dịch trả về. Các giá trị p50 và p95 trong JSON là trung bình của các phân vị tương ứng trên 10 seed. Dung lượng được tính từ số trang dữ liệu và chỉ mục đã dùng của năm bảng tạm ở cuối DS3.

Không dùng độ trễ của bản SQLite để suy ra độ trễ của SQL Server. Chạy lại các lệnh trong [hướng dẫn](../README.md) để đo trên máy khác.
