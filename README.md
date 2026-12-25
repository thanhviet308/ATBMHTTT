# Nghiên cứu DT010 · Xây dựng và kiểm thử hệ thống TOTP MFA có quy trình khôi phục

| Thông tin đồ án | Nội dung |
|---|---|
| Học phần | An toàn và Bảo mật Hệ thống Thông tin (2026) |
| Giảng viên hướng dẫn | ThS. Phạm Trọng Huynh |
| Sinh viên thực hiện | Nguyễn Thành Việt |
| MSSV | 1150080163 |
| Lớp | 11_ĐH_CNPM2 |
| Repository GitHub | [github.com/thanhviet308/ATBMHTTT](https://github.com/thanhviet308/ATBMHTTT) |
| Bài báo nền | Jones, Williams và Anthi (2026), [*The anatomy of an access control reader: a cybersecurity perspective*](https://doi.org/10.1093/cybsec/tyag008) |
| Dữ liệu | [1 tập hiệu chỉnh và 10 tập đánh giá mô phỏng](data/manifest.json), 9 mẫu kiểm chuẩn từ Phụ lục B của RFC 6238 |

**Làm thế nào để người dùng vẫn đăng nhập được khi đồng hồ điện thoại lệch giờ hoặc khi mất thiết bị, đồng thời ngăn người khác dùng lại mã đã xác thực?** DT010 xây dựng ứng dụng TOTP Lab bằng Python, Flask và SQLite để kiểm tra hai tình huống này. Trên 10 tập đánh giá, cấu hình đề xuất M4 xác thực thành công **96,09%** phiên hợp lệ ở DS1 và chặn **4.000/4.000** phiên tấn công mô phỏng ở DS2.

[Tra cứu 19 hình](#danh-muc-hinh) · [18 bảng và danh mục viết tắt](docs/tables/README.md) · [Kết quả SQLite](results/README.md) · [Phiếu tái lập bài báo](docs/Phieu_Tai_Lap_tyag008.md) · [Cài đặt và chạy](#cai-dat)

## 1. Đóng góp chính và kết quả thực nghiệm

### Đóng góp 1 — Xây dựng quy trình xác thực và khôi phục tài khoản

Khảo sát của Reese và cộng sự so sánh năm phương thức xác thực hai nhân tố về mức độ dễ sử dụng và thời gian thao tác. DT010 tập trung vào hai phương thức trong khảo sát này, gồm mã TOTP cho đăng nhập thông thường và mã dự phòng khi người dùng mất thiết bị.

![Hình 1.1. Điểm khả dụng và thời gian thao tác của năm phương thức xác thực hai nhân tố](results/figures/fig01_survey_reese2019.png)

*Hình 1.1. So sánh năm phương thức xác thực hai nhân tố. Nguồn dữ liệu từ Bảng 2 và Bảng 3 của [Reese và cộng sự, USENIX SOUPS 2019](docs/references/Reese_et_al_USENIX_SOUPS_2019.pdf), với 72 người tham gia.*

- **Đăng ký.** Mỗi tài khoản nhận một khóa TOTP và 8 mã dự phòng. Hệ thống lưu bản băm PBKDF2-HMAC-SHA256 của từng mã dự phòng với muối riêng.
- **Xác thực.** Máy chủ kiểm tra mã TOTP 6 chữ số theo chu kỳ 30 giây. Cấu hình M4 ước lượng độ trôi đồng hồ và ghi nhận bước thời gian đã dùng để chặn phát lại.
- **Khôi phục.** Hệ thống vô hiệu hóa mã dự phòng ngay sau lần sử dụng thành công đầu tiên.
- **Giới hạn thử sai và kiểm toán.** M4 khóa tài khoản theo các mức 15, 60 và 300 giây, theo dõi số lần sai theo IP và nối các bản ghi nhật ký bằng SHA-256 để phát hiện chỉnh sửa.

![Hình 3.3. Kiến trúc TOTP Lab với Flask và SQLite](docs/diagrams/3.3-kien-truc.png)

*Hình 3.3. Luồng xác thực và khôi phục tài khoản của M4. Xem [lược đồ năm bảng SQLite](sql/schema.sql) và [sáu tuyến HTTP](docs/tables/bang-3.4.csv).*

### Đóng góp 2 — So sánh năm cấu hình trên ba tập kiểm thử

Nghiên cứu dùng seed 100 để hiệu chỉnh, sau đó đánh giá trên 10 seed độc lập. Mỗi cấu hình xử lý 14.500 phiên. Tổng cộng có **72.500 phiên đánh giá** trên năm cấu hình, chưa tính tập hiệu chỉnh.

| Tập | Phiên mỗi seed | Tổng mỗi cấu hình | Nội dung |
|---|---:|---:|---|
| DS1 | 450 | 4.500 | Người dùng hợp lệ gặp sai lệch đồng hồ hoặc gõ nhầm mã |
| DS2 | 400 | 4.000 | Năm nhóm tấn công mô phỏng, mỗi nhóm 800 phiên |
| DS3 | 600 | 6.000 | 3.600 phiên hợp lệ và 2.400 phiên tấn công |

[Phân phối dữ liệu](docs/tables/bang-3.1.csv) · [Ma trận tính năng M0–M4](docs/tables/bang-3.5.csv) · [50 lượt đo gốc](results/raw_experiment_runs.csv)

| Cấu hình | Cơ chế chính | DS1 thành công | DS2 chặn | DS3 Accuracy | DS3 F1 |
|---|---|---:|---:|---:|---:|
| M0 | TOTP đúng bước thời gian hiện tại | 43,16% | 20,00% | 39,85% | 24,96% |
| M1 | Thêm khóa cố định 300 giây sau 3 lần sai | 39,18% | 72,00% | 48,68% | 47,79% |
| M2 | Thêm cửa sổ ±1 bước và chuỗi băm nhật ký | 82,98% | 72,00% | 69,42% | 58,55% |
| M3 | Thêm cơ chế chặn phát lại mã TOTP | 82,98% | 92,00% | 79,10% | 75,16% |
| **M4** | **Bù trôi đồng hồ, khóa lũy tiến và giới hạn theo IP** | **96,09%** | **100,00%** | **88,92%** | **87,84%** |

![Hình 4.1. So sánh năm cấu hình M0 đến M4 trên DS1, DS2 và DS3](results/figures/fig05_baseline_ablation_3ds.png)

*Hình 4.1. Kết quả trung bình qua 10 seed. [Bảng 4.3](docs/tables/bang-4.3.csv) có thêm độ lệch chuẩn và kết quả trên tập hiệu chỉnh.*

### Đóng góp 3 — Đánh giá khả năng chống phát lại và rủi ro khóa nhầm

Khi bổ sung cơ chế chặn phát lại từ M2 sang M3, tỷ lệ chặn trên DS2 tăng từ 72% lên 92%, trong khi tỷ lệ đăng nhập thành công trên DS1 giữ ở 82,98%. Khi chuyển từ M3 sang M4, tỷ lệ khóa nhầm trên DS1 giảm từ **11,96% xuống 1,89%**.

Trên DS3, M4 chặn đủ 2.400 phiên tấn công mô phỏng nhưng cũng từ chối 665 trong 3.600 phiên hợp lệ. Số lượt từ chối nhầm này giải thích vì sao độ chính xác trên DS3 chỉ đạt 88,92% dù M4 chặn toàn bộ phiên tấn công trong thử nghiệm.

[Ma trận nhầm lẫn](results/figures/fig07_confusion_matrix.png) · [Kết quả theo độ lệch giờ và nhóm tấn công](docs/tables/bang-4.4.csv) · [Đóng góp của từng bước](docs/tables/bang-4.8.csv)

### Đóng góp 4 — Kiểm định thống kê và đánh giá điểm rủi ro

- **Bootstrap ghép cặp.** Với 2.000 lần lấy mẫu lại trên DS3, M4 tăng 9,82 điểm phần trăm Accuracy so với M3. Khoảng tin cậy 95% của mức tăng là 8,80–10,93 điểm phần trăm.
- **Kiểm định McNemar.** M4 quyết định đúng trong 857 phiên mà M3 sai. M3 quyết định đúng trong 268 phiên mà M4 sai. Kiểm định cho kết quả p < 0,001.
- **Điểm rủi ro.** Trên 6.000 phiên DS3 gộp, M4 đạt AUROC 0,9986, AUPRC 0,9981 và Brier Score 0,0114. Các chỉ số này đánh giá điểm rủi ro. Accuracy và F1 ở bảng trên đánh giá quyết định chấp nhận hoặc từ chối của hệ thống.

[Kiểm định ghép cặp](docs/tables/bang-4.5.csv) · [Hiệu chỉnh xác suất và lợi ích ròng](docs/tables/bang-4.6.csv) · [Kết quả từng seed](docs/tables/bang-4.7.csv)

### Đóng góp 5 — Kiểm thử chức năng và đo độ trễ trên SQLite

Bộ kiểm thử đã vượt qua [9/9 mẫu RFC 6238](docs/tables/bang-4.1.csv) và [8/8 ca pytest](docs/tables/bang-4.2.csv). M4 phát hiện thao tác sửa nhật ký trong cả 10 lượt kiểm tra trên DS2.

Trên DS1, M4 có **p50 0,110 ms** và **p95 0,183 ms**, tính trung bình các phân vị của 10 seed. Kết quả đạt mục tiêu p95 dưới 1 ms của RQ3 **trong thử nghiệm SQLite trên RAM**. Phép đo bao gồm giao dịch xác thực, kiểm tra phát lại và ghi nhật ký. Ứng dụng web dùng tệp SQLite trên đĩa. Độ trễ HTTP và ghi tệp nằm ngoài phép đo này.

[Hình 4.5 về độ trễ](results/figures/fig09_attack_types_latency.png) · [Số liệu tổng hợp và môi trường chạy](results/summary_metrics.json)

## 2. Cấu trúc thư mục

```text
ATBMHTTT/
├── app.py                           # Ứng dụng Flask và REST API
├── README.md                        # Tổng quan nghiên cứu và hướng dẫn chạy
├── pyproject.toml                   # Thông tin dự án và cấu hình pytest
├── requirements.txt                 # Thư viện cho web, kiểm thử và thực nghiệm
├── requirements-web.txt             # Thư viện để chạy riêng ứng dụng web
├── src/
│   ├── totp_core.py                 # HOTP, TOTP và mẫu kiểm chuẩn RFC 6238
│   ├── auth_service.py              # Chính sách M0–M4 và xử lý xác thực
│   └── database.py                  # Kết nối SQLite và khởi tạo lược đồ
├── sql/schema.sql                   # Lược đồ năm bảng SQLite
├── templates/                       # Giao diện HTML
├── static/                          # CSS, JavaScript và biểu tượng
├── tests/                           # Kiểm thử dịch vụ và API Flask
├── scripts/
│   ├── prepare_datasets.py          # Tạo dữ liệu mô phỏng
│   ├── run_experiments.py           # Đánh giá M0–M4 và kiểm định thống kê
│   └── generate_charts.py           # Vẽ 12 biểu đồ
├── data/                            # 11 tập dữ liệu và manifest SHA-256
├── docs/
│   ├── README.md                    # Danh mục hình theo số trong báo cáo
│   ├── diagrams/                    # Hình 3.3 ở định dạng PNG, SVG và Draw.io
│   ├── screenshots/                 # Ảnh giao diện từ Hình 3.4 đến 3.9
│   ├── tables/                      # 18 bảng đánh số và danh mục viết tắt
│   ├── references/                  # Tài liệu nguồn của Hình 1.1
│   └── Phieu_Tai_Lap_tyag008.md     # Phiếu tái lập bài báo nền
└── results/
    ├── README.md                    # Cách đọc kết quả và phạm vi phép đo
    ├── raw_experiment_runs.csv      # 5 cấu hình × 10 seed
    ├── summary_metrics.json         # Kết quả SQLite và kiểm định thống kê
    ├── ds1_latency_ms.csv           # Độ trễ từng phiên theo cấu hình
    ├── ds3_correct.csv              # Kết quả đúng hoặc sai trên cùng phiên
    ├── figures/                     # Hình 1.1, 3.1–3.2 và 4.1–4.9
    └── sqlserver/                   # Số liệu lưu từ phiên bản SQL Server trước đây
```

<a name="danh-muc-hinh"></a>

### Tra cứu hình theo số trong báo cáo Word

Chọn số hình để mở ảnh gốc trên GitHub. [Danh mục tài liệu minh họa](docs/README.md) có thêm sơ đồ dạng SVG và Draw.io.

| Hình | Nội dung |
|---|---|
| [Hình 1.1](results/figures/fig01_survey_reese2019.png) | So sánh năm phương thức xác thực hai nhân tố |
| [Hình 3.1](results/figures/fig02_eda_clockskew_scale.png) | Độ lệch đồng hồ và quy mô ba tập kiểm thử |
| [Hình 3.2](results/figures/fig03_eda_scenarios_typos.png) | Lỗi nhập mã và nhóm kịch bản |
| [Hình 3.3](docs/diagrams/3.3-kien-truc.png) | Kiến trúc M4 dùng SQLite |
| [Hình 3.4](docs/screenshots/3.4-tao-tai-khoan.png) | Tạo tài khoản thử |
| [Hình 3.5](docs/screenshots/3.5-xac-thuc.png) | Nhập mã TOTP |
| [Hình 3.6](docs/screenshots/3.6-thanh-cong.png) | Xác thực thành công |
| [Hình 3.7](docs/screenshots/3.7-khoi-phuc.png) | Khôi phục bằng mã dự phòng |
| [Hình 3.8](docs/screenshots/3.8-chong-phat-lai.png) | Từ chối mã TOTP đã dùng |
| [Hình 3.9](docs/screenshots/3.9-nhat-ky.png) | Nhật ký và trạng thái kiểm tra chuỗi băm |
| [Hình 4.1](results/figures/fig05_baseline_ablation_3ds.png) | Hiệu năng M0–M4 trên DS1, DS2 và DS3 |
| [Hình 4.2](results/figures/fig06_roc_pr_curves.png) | Đường ROC và Precision–Recall |
| [Hình 4.3](results/figures/fig07_confusion_matrix.png) | Ma trận nhầm lẫn M1 và M4 |
| [Hình 4.4](results/figures/fig08_clock_skew_curve.png) | Tỷ lệ xác thực thành công theo độ lệch giờ |
| [Hình 4.5](results/figures/fig09_attack_types_latency.png) | Tỷ lệ chặn và độ trễ p50, p95 |
| [Hình 4.6](results/figures/fig10_bootstrap_ci.png) | Khoảng tin cậy Bootstrap 95% |
| [Hình 4.7](results/figures/fig11_calibration_reliability.png) | Hiệu chỉnh xác suất |
| [Hình 4.8](results/figures/fig12_decision_curve_dca.png) | Phân tích đường cong quyết định |
| [Hình 4.9](results/figures/fig13_seed10_boxplot_ablation.png) | Độ ổn định qua 10 seed và đóng góp của từng thành phần |

<a name="cai-dat"></a>

## 3. Hướng dẫn cài đặt và chạy chương trình

### 3.1. Cài đặt trên Windows bằng PowerShell

Cài Python 3.14 và Git. Python đã có sẵn thư viện `sqlite3`. Bạn có thể chạy web ngay sau khi cài các thư viện Python.

```powershell
git clone https://github.com/thanhviet308/ATBMHTTT.git
Set-Location ATBMHTTT
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Nếu tải ZIP, giải nén rồi mở PowerShell tại thư mục chứa `app.py` và bắt đầu từ lệnh tạo môi trường. Chỉ chạy web thì có thể dùng `requirements-web.txt` thay cho `requirements.txt`.

### 3.2. Kiểm tra trên trình duyệt

1. Mở [TOTP Lab trên máy này](http://127.0.0.1:5000). Tạo tài khoản **thử**, mở phần thông tin đăng ký và lưu riêng 8 mã dự phòng.
2. Chọn **Điền mã** rồi **Xác thực mã**. Thử nhập lại chính mã vừa dùng trước khi hết chu kỳ 30 giây để xem thông báo từ chối.
3. Chọn **Mã dự phòng**, dùng một mã đã lưu và kiểm tra số mã còn lại. Mã vừa dùng sẽ bị từ chối nếu nhập lại.
4. Xem **Nhật ký hoạt động** để đối chiếu kết quả với trạng thái chuỗi băm.

**Chỉ chạy cục bộ với dữ liệu thử.** Trang thực hành hiển thị TOTP qua `/api/debug_otp`. API đăng ký trả về khóa và mã dự phòng để người học quan sát. Không công khai máy chủ web, khóa TOTP, bản sao cơ sở dữ liệu hay ảnh có chứa các giá trị này.

### 3.3. Lưu dữ liệu web bằng SQLite

Lần đầu truy cập API, ứng dụng tự tạo năm bảng theo [sql/schema.sql](sql/schema.sql) trong `data/demo_auth.sqlite3`. Tài khoản và nhật ký vẫn còn sau khi tắt Flask bằng Ctrl+C. Muốn dùng một tệp khác, đặt biến môi trường `DT010_DB_PATH` trước khi chạy ứng dụng.

```powershell
$env:DT010_DB_PATH = "data/demo_khac.sqlite3"
.\.venv\Scripts\python.exe app.py
```

Mỗi yêu cầu web mở một kết nối riêng. Giao dịch ghi sử dụng `BEGIN IMMEDIATE` để hai yêu cầu đồng thời không thể cùng sử dụng một mã. Git bỏ qua các tệp SQLite và tệp nhật ký giao dịch.

### 3.4. Kiểm thử và tái lập thực nghiệm

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts\run_experiments.py
.\.venv\Scripts\python.exe scripts\generate_charts.py
```

- Kiểm thử web sử dụng một tệp SQLite tạm. Kiểm thử dịch vụ và thực nghiệm dùng SQLite `:memory:` riêng theo từng lượt chạy. Dữ liệu web cá nhân được giữ nguyên.
- Kho đã chứa 11 tập dữ liệu mô phỏng và [manifest SHA-256](data/manifest.json). Chỉ chạy `scripts/prepare_datasets.py` khi muốn tạo lại dữ liệu.
- Tập lệnh thực nghiệm kiểm tra dữ liệu, hiệu chỉnh trên seed 100 rồi đánh giá trên 10 seed độc lập. Kết quả ghi vào [results/](results/README.md). Tập lệnh vẽ biểu đồ có thể chạy riêng từ các kết quả đã lưu.
- [Độ trễ từng phiên DS1](results/ds1_latency_ms.csv) và [kết quả từng phiên DS3](results/ds3_correct.csv) cho phép kiểm tra lại các phân vị và số cặp bất đồng trong Bảng 4.5.
