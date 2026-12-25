# Phiếu Tái Lập Có Chọn Lọc Bài Báo Nền Q1 (`DT010`)

## 1. Thông tin định danh bài báo gốc
- **Tên bài báo:** *The anatomy of an access control reader: a cybersecurity perspective*
- **Tác giả:** Peter Jones, Lowri Williams, Eirini Anthi (Cardiff University)
- **Tạp chí công bố:** *Journal of Cybersecurity* (Oxford University Press, xếp hạng Q1), Tập 12, Số 1, Năm 2026
- **Mã số DOI xác thực:** `https://doi.org/10.1093/cybsec/tyag008`

## 2. Trích xuất Bài toán, Giả định, Pipeline, Dữ liệu và Metric của bài báo gốc
- **Bài toán nghiên cứu:** Các hệ thống kiểm soát truy cập (access control readers) có vòng đời triển khai kéo dài 7 đến 10 năm nhưng thường chứa các giao diện truyền thông, lưu trữ thông tin xác thực (credentials) và cấu hình dễ bị khai thác (cloning, sniffing, replay, brute-force, tampering). Bài báo xây dựng mô hình chức năng tổng quát đầu tiên giải phẫu các thành phần của bộ kiểm soát truy cập hiện đại và chuyển hóa thành khung đánh giá rủi ro.
- **Giả định mô hình đe dọa (Assumptions):** Kẻ tấn công có thể tiếp cận giao diện trao đổi thông tin xác thực, quan sát hoặc bắt gói tin truyền giữa thiết bị người dùng và bộ đọc hoặc máy chủ kiểm soát, thử lặp lại thông tin xác thực hoặc can thiệp hậu kiểm.
- **Pipeline phân tích của bài báo:**
  1. Phân rã kiến trúc hệ thống kiểm soát truy cập thành các khối chức năng và giao diện trao đổi.
  2. Định danh các vector tấn công trên từng giao diện (credential capture, cloning, replay, unauthorized override, logging gap).
  3. Thiết lập ma trận đánh giá mức độ rủi ro theo khả năng khai thác và tác động.
- **Dữ liệu sử dụng:** Phân tích đặc tả kỹ thuật của các dòng thiết bị và giao thức kiểm soát truy cập thực tế (không bắt buộc tập dữ liệu học máy tĩnh - `No mandatory dataset`).
- **Metric đánh giá trong bài báo:** Mức độ phơi nhiễm bề mặt tấn công, khả năng chống sao chép và phát lại thông tin xác thực, khả năng phát hiện can thiệp (tamper detection) và tính sẵn sàng vận hành.

## 3. Năm (05) hạn chế / điểm mở được chọn lọc để tái lập và mở rộng trong `DT010`
1. **Chuyển từ mô hình định tính sang nguyên mẫu định lượng (`RFC 6238`):** Chuyển hóa mô hình kiểm soát truy cập sang khung xác thực mã động theo thời gian **TOTP (`RFC 6238`)** chạy thực tế trên `Python Flask` và `SQL Server 2022`, kiểm chuẩn 9/9 vector Phụ lục B.
2. **Giải quyết xung đột `Clock Skew` và `Replay Attack`:** Bổ sung cửa sổ thích nghi **Adaptive Clock-Skew (`+-1` bước kèm bù độ trôi `+-2` bước)** đi kèm bảng khóa nguyên tử **`used_totp_tokens` (One-Time Replay Cache)**.
3. **Gia cố luồng khôi phục dự phòng (`Backup Codes`):** Áp dụng băm **PBKDF2-HMAC-SHA256** (20.000 vòng kèm muối 128-bit riêng biệt) và thu hồi tức thời ngay lần sử dụng đầu tiên.
4. **Cân bằng chống vét cạn và khả dụng (`Progressive Rate Limiting`):** Thay khóa cứng bằng cơ chế khóa lũy tiến (`15s`, `60s`, `300s`) kết hợp giới hạn theo địa chỉ IP (`ip_rate_limits`) để vừa chặn `Brute-force` và `IP Spray`, vừa tránh khóa oan người dùng gõ nhầm.
5. **Đảm bảo tính toàn vẹn nhật ký hậu kiểm (`Tamper-Evident Audit Log`):** Tự động che mờ thông tin nhạy cảm (`secret`, `OTP`, `backup code`) và nối chuỗi băm bất biến **`SHA-256`**, được kiểm chứng trên 10 hạt giống độc lập (14.500 phiên/mô hình, 72.500 phiên tổng cộng).
