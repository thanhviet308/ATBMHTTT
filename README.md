# DT010 · Xác thực TOTP và khôi phục tài khoản

TOTP Lab là ứng dụng Flask dùng **Microsoft SQL Server 2022** để thực hành đăng ký, xác thực bằng mã 6 chữ số và khôi phục bằng mã dự phòng dùng một lần. Dự án so sánh năm cấu hình M0–M4 trên dữ liệu mô phỏng, bao gồm lệch giờ thiết bị, phát lại mã và khóa tài khoản khi nhập sai.

[Kết quả SQL Server](results/README.md) · [Hình và sơ đồ](docs/README.md) · [19 bảng của báo cáo](docs/tables/README.md) · [Lược đồ SQL Server](sql/schema.sql) · [Phiếu tái lập](docs/Phieu_Tai_Lap_tyag008.md)

![Luồng xác thực và khôi phục tài khoản](docs/diagrams/3.3-kien-truc.png)

## Chạy trên Windows bằng PowerShell

Cài Python 3.14 (64 bit), Git, Docker Desktop với Linux containers và Microsoft ODBC Driver 18 for SQL Server (64 bit). Mở Docker Desktop trước khi chạy. Các lệnh dưới đây dùng SQL Server Developer cho môi trường thực hành cục bộ.

```powershell
git clone https://github.com/thanhviet308/ATBMHTTT.git
Set-Location ATBMHTTT
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts\setup_sqlserver.py
.\.venv\Scripts\python.exe app.py
```

Nếu đã tải ZIP, giải nén rồi mở PowerShell trong thư mục chứa `app.py` và bắt đầu từ lệnh tạo môi trường. Để chỉ chạy web, có thể cài `requirements-web.txt`. Lần đầu, Docker tải ảnh SQL Server 2022 nếu chưa có. Tập lệnh khởi tạo tạo cơ sở dữ liệu `DT010`, năm bảng và tài khoản `dt010_app`. Có thể chạy lại lệnh khởi tạo sau khi khởi động lại Docker.

### Kiểm tra trên trình duyệt

1. Mở [TOTP Lab trên máy này](http://127.0.0.1:5000). Tạo tài khoản **thử**, mở phần thông tin đăng ký và lưu riêng 8 mã dự phòng.
2. Chọn **Điền mã** rồi **Xác thực mã**. Thử nhập lại chính mã vừa dùng trước khi hết chu kỳ 30 giây để xem thông báo từ chối.
3. Chọn **Mã dự phòng**, dùng một mã đã lưu và kiểm tra số mã còn lại. Mã vừa dùng sẽ bị từ chối nếu nhập lại.
4. Xem **Nhật ký hoạt động** để đối chiếu kết quả với trạng thái chuỗi băm.

**Chỉ chạy cục bộ với dữ liệu thử.** Trang thực hành hiển thị TOTP qua `/api/debug_otp`. API đăng ký trả về khóa và mã dự phòng để người học quan sát. Không công khai máy chủ web, tệp `.local/sql.env`, bản sao cơ sở dữ liệu hay ảnh có chứa các giá trị này.

### Quản lý SQL Server

- SQL Server lắng nghe tại `127.0.0.1,14330`. Dữ liệu được giữ trong volume Docker. Nhấn Ctrl+C để dừng Flask. Dùng `docker compose --env-file .local/sql.env stop` để dừng SQL Server và giữ dữ liệu.
- `scripts/setup_sqlserver.py` tự sinh mật khẩu trên từng máy. Giữ `.local/sql.env` cùng máy với volume. Ứng dụng chỉ dùng tài khoản riêng, không có quyền sửa hay xóa nhật ký.
- Nếu dùng SQL Server có sẵn, hãy tạo một CSDL riêng, chạy [sql/schema.sql](sql/schema.sql) trong CSDL đó và cấp quyền cho tài khoản ứng dụng theo [tập lệnh khởi tạo](scripts/setup_sqlserver.py). Đặt biến môi trường `DT010_SQL_CONNECTION` thành chuỗi kết nối ODBC của tài khoản này. Khi đó bỏ qua bước Docker và lệnh `setup_sqlserver.py`.
- Khi kết nối thất bại, kiểm tra Docker Desktop, cổng 14330 và kết quả lệnh `Get-OdbcDriver -Name "ODBC Driver 18 for SQL Server"`. Chạy lại bước khởi tạo trước khi bật Flask.

## Kiểm thử và tái lập thực nghiệm

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Bộ kiểm thử có 8 ca, gồm 9 mẫu chuẩn RFC 6238, đăng ký, chống phát lại, lệch giờ, mã dự phòng, khóa lũy tiến, phát hiện sửa nhật ký và luồng web. Kiểm thử và thực nghiệm chạy trên các bảng tạm SQL Server theo từng kết nối. Các bảng này tự hủy khi kết nối đóng.

Kho đã có 11 tệp dữ liệu mô phỏng và [manifest SHA-256](data/manifest.json). Chỉ chạy `scripts\prepare_datasets.py` khi muốn tạo lại dữ liệu. Để dùng ngay tập có sẵn, chạy lần lượt hai lệnh sau.

```powershell
.\.venv\Scripts\python.exe scripts\run_experiments.py
.\.venv\Scripts\python.exe scripts\generate_charts.py
```

Bước đầu kiểm tra 11 tệp, hiệu chỉnh trên seed 100 rồi đánh giá 5 cấu hình trên 10 seed độc lập. Mỗi cấu hình có 14.500 phiên, tổng cộng 72.500 phiên. Bước tiếp theo vẽ 12 biểu đồ. Kết quả mới được ghi vào `results/sqlserver/`. Thời gian chạy và độ trễ phụ thuộc phần cứng, tải máy và kết nối tới SQL Server.

### Tái lập môi trường đo trong báo cáo

Để chạy trong mạng Docker của DT010 trên máy x86-64, dùng các lệnh dưới đây thay cho hai lệnh trên. Tùy chọn `--check` kiểm tra kết nối và 11 tệp dữ liệu trong vài giây. Bỏ tùy chọn này để chạy đầy đủ. Bước này cần mạng để tải NumPy và pyodbc cho Python 3.10 trên Linux.

```powershell
.\.venv\Scripts\python.exe scripts\run_in_docker.py --check
.\.venv\Scripts\python.exe scripts\run_in_docker.py
.\.venv\Scripts\python.exe scripts\generate_charts.py
```

## Tổ chức mã nguồn

| Thư mục hoặc tệp | Nội dung |
|---|---|
| [app.py](app.py), [templates](templates), [static](static) | Sáu tuyến HTTP và giao diện web |
| [src/totp_core.py](src/totp_core.py) | HOTP, TOTP và mẫu kiểm chuẩn công khai theo RFC 6238 |
| [src/auth_service.py](src/auth_service.py) | Chính sách M0–M4, xác thực, khôi phục, giới hạn thử sai và nhật ký |
| [src/database.py](src/database.py), [sql](sql), [compose.yaml](compose.yaml) | Kết nối ODBC, năm bảng và cấu hình SQL Server |
| [tests](tests), [scripts](scripts) | Kiểm thử, khởi tạo và chạy thực nghiệm |
| [data](data), [results](results) | Dữ liệu mô phỏng và kết quả đo |
| [docs](docs/README.md) | Danh mục hình, bảng, sơ đồ và tài liệu tham khảo |
