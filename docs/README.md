# Tài liệu minh họa DT010

Các số hình và số bảng dưới đây khớp với báo cáo Word. [Mở danh mục 18 bảng đánh số và danh mục viết tắt](tables/README.md).

## Giao diện thực hành

| Hình | Nội dung |
|---|---|
| [3.4](screenshots/3.4-tao-tai-khoan.png) | Tạo tài khoản thử |
| [3.5](screenshots/3.5-xac-thuc.png) | Nhập mã TOTP. Ảnh minh họa dùng dấu chấm để che mã |
| [3.6](screenshots/3.6-thanh-cong.png) | Xác thực thành công |
| [3.7](screenshots/3.7-khoi-phuc.png) | Khôi phục bằng mã dự phòng |
| [3.8](screenshots/3.8-chong-phat-lai.png) | Từ chối mã TOTP đã dùng |
| [3.9](screenshots/3.9-nhat-ky.png) | Nhật ký và trạng thái kiểm tra chuỗi băm |

![Giao diện xác thực](screenshots/3.5-xac-thuc.png)

## Kiến trúc và số liệu

| Hình | Nội dung |
|---|---|
| [1.1](../results/sqlserver/figures/fig01_survey_reese2019.png) | So sánh năm phương thức xác thực hai nhân tố |
| [3.1](../results/sqlserver/figures/fig02_eda_clockskew_scale.png) | Độ lệch đồng hồ và quy mô ba tập kiểm thử |
| [3.2](../results/sqlserver/figures/fig03_eda_scenarios_typos.png) | Lỗi nhập mã và nhóm kịch bản |
| [3.3](diagrams/3.3-kien-truc.png) | Kiến trúc M4 dùng SQL Server. Có [bản SVG](diagrams/3.3-kien-truc.svg) và [bản Draw.io](diagrams/3.3-kien-truc.drawio) |
| [4.1](../results/sqlserver/figures/fig05_baseline_ablation_3ds.png) | Hiệu năng M0–M4 trên DS1, DS2 và DS3 |
| [4.2](../results/sqlserver/figures/fig06_roc_pr_curves.png) | Đường ROC và Precision–Recall |
| [4.3](../results/sqlserver/figures/fig07_confusion_matrix.png) | Ma trận nhầm lẫn M1 và M4 |
| [4.4](../results/sqlserver/figures/fig08_clock_skew_curve.png) | Tỷ lệ xác thực thành công theo độ lệch giờ |
| [4.5](../results/sqlserver/figures/fig09_attack_types_latency.png) | Tỷ lệ chặn và độ trễ p50, p95 |
| [4.6](../results/sqlserver/figures/fig10_bootstrap_ci.png) | Khoảng tin cậy Bootstrap 95% |
| [4.7](../results/sqlserver/figures/fig11_calibration_reliability.png) | Hiệu chỉnh xác suất |
| [4.8](../results/sqlserver/figures/fig12_decision_curve_dca.png) | Phân tích đường cong quyết định |
| [4.9](../results/sqlserver/figures/fig13_seed10_boxplot_ablation.png) | Độ ổn định qua 10 seed và đóng góp của từng thành phần |

## Tài liệu liên quan

- [Phiếu tái lập bài báo nền](Phieu_Tai_Lap_tyag008.md)
- [Reese và cộng sự, SOUPS 2019](references/Reese_et_al_USENIX_SOUPS_2019.pdf), nguồn số liệu Hình 1.1
- [Logo trường dùng trên bìa](assets/logo-truong.png)
- [Dữ liệu mô phỏng và mã kiểm tra toàn vẹn](../data/manifest.json)
