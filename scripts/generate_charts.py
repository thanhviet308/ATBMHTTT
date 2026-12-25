"""
Generate 12 publication-grade Vietnamese academic figures (300 DPI) from real 10-seed
experiment outputs in results/sqlserver/summary_metrics.json and data/eval_benchmark_seed*.json.
"""
from __future__ import annotations

import json
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

plt.rcParams["font.sans-serif"] = ["Segoe UI", "Arial", "Tahoma", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False
plt.rcParams["figure.dpi"] = 300

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS_DIR = os.path.join(ROOT, "results", "sqlserver")
FIG_DIR = os.path.join(RESULTS_DIR, "figures")
DATA_DIR = os.path.join(ROOT, "data")
os.makedirs(FIG_DIR, exist_ok=True)

SHORT_LABELS = {
    "M0_Naive_TOTP": "M0: Naive\nTOTP",
    "M1_Baseline_FixedLock": "M1: Baseline\n(Fixed Lock)",
    "M2_SkewWin1_NoReplay": "M2: Skew +-1\n(No Replay)",
    "M3_Replay_FixedLock": "M3: Replay +\nFixed Lock",
    "M4_Proposed_Full": "M4: De xuat\n(Proposed)",
}

SHORT_LABELS_VN = {
    "M0_Naive_TOTP": "M0: Naive\nTOTP",
    "M1_Baseline_FixedLock": "M1: Baseline\n(Khóa cứng)",
    "M2_SkewWin1_NoReplay": "M2: Cửa sổ +-1\n(Tắt Replay)",
    "M3_Replay_FixedLock": "M3: Replay +\nKhóa cứng",
    "M4_Proposed_Full": "M4: Đề xuất\n(Đầy đủ)",
}

LINE_LABELS_VN = {
    "M0_Naive_TOTP": "M0: Naive TOTP",
    "M1_Baseline_FixedLock": "M1: Baseline (Khóa cứng)",
    "M2_SkewWin1_NoReplay": "M2: Cửa sổ +-1 (Tắt Replay)",
    "M3_Replay_FixedLock": "M3: Replay + Khóa cứng",
    "M4_Proposed_Full": "M4: Đề xuất (Proposed Full)",
}

MODEL_ORDER = list(SHORT_LABELS_VN.keys())
COLORS = {
    "M0_Naive_TOTP": "#64748b",
    "M1_Baseline_FixedLock": "#2563eb",
    "M2_SkewWin1_NoReplay": "#d97706",
    "M3_Replay_FixedLock": "#059669",
    "M4_Proposed_Full": "#dc2626",
}


def make_fig01_survey() -> None:
    """
    100% verified empirical data verbatim from:
    Reese et al. (USENIX SOUPS 2019), Table 2 (p. 362) & Table 3 (p. 363), N = 72.
    """
    methods = ["TOTP\n(Auth App)", "Push\nNotif.", "Backup\nCodes", "SMS\nCodes", "U2F\n(YubiKey)"]
    sus_median = [88.8, 81.3, 80.0, 75.0, 75.0]
    sus_mean = [83.1, 81.0, 80.2, 75.0, 73.1]
    time_median = [15.1, 11.8, 17.2, 16.6, 9.1]
    time_mean = [23.9, 16.1, 28.0, 18.5, 13.0]

    x = np.arange(len(methods))
    w = 0.36
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.8, 4.4))

    b1 = ax1.bar(x - w / 2, sus_median, w, label="SUS Trung vị (Median)", color="#1d4ed8")
    b2 = ax1.bar(x + w / 2, sus_mean, w, label="SUS Trung bình (Mean)", color="#059669")
    ax1.set_ylim(0, 108)
    ax1.set_ylabel("Điểm Khả dụng SUS (Thang 0 đến 100)", fontweight="bold", fontsize=9.2)
    ax1.set_title("(a) Điểm Khả dụng SUS (Bảng 3, trang 363)", fontweight="bold", fontsize=10.0)
    ax1.set_xticks(x)
    ax1.set_xticklabels(methods, fontsize=8.8)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(loc="lower right", fontsize=8.2, frameon=True)
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax1.annotate(f"{h:.1f}", (bar.get_x() + bar.get_width() / 2, h + 1.5), ha="center", fontsize=7.8, fontweight="bold")

    t1 = ax2.bar(x - w / 2, time_median, w, label="Thời gian Trung vị (giây)", color="#0284c7")
    t2 = ax2.bar(x + w / 2, time_mean, w, label="Thời gian Trung bình (giây)", color="#d97706")
    ax2.set_ylim(0, 34)
    ax2.set_ylabel("Thời gian xác thực bước 2FA (giây)", fontweight="bold", fontsize=9.2)
    ax2.set_title("(b) Thời gian xác thực (Bảng 2, trang 362)", fontweight="bold", fontsize=10.0)
    ax2.set_xticks(x)
    ax2.set_xticklabels(methods, fontsize=8.8)
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.legend(loc="upper right", fontsize=8.2, frameon=True)
    for bars in (t1, t2):
        for bar in bars:
            h = bar.get_height()
            ax2.annotate(f"{h:.1f}s", (bar.get_x() + bar.get_width() / 2, h + 0.6), ha="center", fontsize=7.8, fontweight="bold")

    fig.suptitle(
        "Đối chiếu thực nghiệm 5 phương thức 2FA (Nguồn: Reese et al., USENIX SOUPS 2019, N = 72)",
        fontweight="bold",
        fontsize=10.5,
        y=0.99,
    )
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig01_survey_reese2019.png"), dpi=300)
    plt.close(fig)


def make_fig02_eda_skew(seeds: list[int]) -> None:
    all_skews = []
    for s in seeds:
        with open(os.path.join(DATA_DIR, f"eval_benchmark_seed{s}.json"), "r", encoding="utf-8") as f:
            d = json.load(f)
        all_skews.extend([ev["skew_sec"] for ev in d["DS1_ClockSkew_Usability"]])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.6, 4.3))
    ax1.hist(all_skews, bins=30, color="#2563eb", edgecolor="white", alpha=0.88)
    ax1.axvline(-30, color="#dc2626", linestyle="--", linewidth=1.4, label="Ranh giới +-30s (1 bước)")
    ax1.axvline(30, color="#dc2626", linestyle="--", linewidth=1.4)
    ax1.set_title(f"(a) Phân phối độ lệch đồng hồ DS1 (10 Seed, N = {len(all_skews):,})", fontweight="bold", fontsize=10.0)
    ax1.set_xlabel("Độ lệch thời gian Client so với Server (giây)")
    ax1.set_ylabel("Số phiên xác thực hợp lệ")
    ax1.legend(fontsize=8.3)
    ax1.grid(axis="y", linestyle="--", alpha=0.3)

    datasets = ["DS1: Clock Skew\nvà Khả dụng", "DS2: Kịch bản\nTấn công", "DS3: Tải hỗn hợp\nThực tế"]
    legit_counts = [4500, 0, 3600]
    atk_counts = [0, 4000, 2400]
    x = np.arange(len(datasets))
    ax2.bar(x, legit_counts, width=0.48, label="Phiên hợp lệ (Legitimate)", color="#10b981")
    ax2.bar(x, atk_counts, width=0.48, bottom=legit_counts, label="Phiên tấn công (Adversarial)", color="#ef4444")
    ax2.set_title("(b) Quy mô tập kiểm thử độc lập (10 Seed = 14.500 phiên)", fontweight="bold", fontsize=10.0)
    ax2.set_xticks(x)
    ax2.set_xticklabels(datasets, fontsize=9)
    ax2.set_ylabel("Tổng số phiên qua 10 Seed")
    ax2.set_ylim(0, 7000)
    ax2.legend(fontsize=8.3)
    ax2.grid(axis="y", linestyle="--", alpha=0.3)

    for i, (lv, av) in enumerate(zip(legit_counts, atk_counts)):
        tot = lv + av
        ax2.text(i, tot + 140, f"N = {tot:,}", ha="center", fontweight="bold", fontsize=8.8)

    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig02_eda_clockskew_scale.png"), dpi=300)
    plt.close(fig)


def make_fig03_eda_scenarios(seeds: list[int]) -> None:
    typo_ds1 = [0, 0, 0, 0]
    typo_ds3 = [0, 0, 0, 0]
    ds2_counts: dict[str, int] = {}
    for s in seeds:
        with open(os.path.join(DATA_DIR, f"eval_benchmark_seed{s}.json"), "r", encoding="utf-8") as f:
            d = json.load(f)
        for ev in d["DS1_ClockSkew_Usability"]:
            typo_ds1[ev["typos_before_valid"]] += 1
        for ev in d["DS3_Mixed_Realistic_Workload"]:
            if not ev["is_attack"]:
                typo_ds3[ev["typos_before_valid"]] += 1
        for ev in d["DS2_Adversarial_Attacks"]:
            at = ev["attack_type"]
            ds2_counts[at] = ds2_counts.get(at, 0) + 1

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.6, 4.3))
    x = np.arange(4)
    w = 0.36
    p1 = [v / sum(typo_ds1) * 100 for v in typo_ds1]
    p3 = [v / sum(typo_ds3) * 100 for v in typo_ds3]
    b1 = ax1.bar(x - w / 2, p1, w, label="DS1 (N = 4.500)", color="#0284c7")
    b2 = ax1.bar(x + w / 2, p3, w, label="DS3 hợp lệ (N = 3.600)", color="#10b981")
    ax1.set_xticks(x)
    ax1.set_xticklabels(["0 lần\n(Đúng ngay)", "1 lần\ngõ nhầm", "2 lần\ngõ nhầm", "3 lần\ngõ nhầm"], fontsize=8.8)
    ax1.set_ylim(0, 90)
    ax1.set_ylabel("Tỷ lệ phiên hợp lệ (%)", fontweight="bold")
    ax1.set_title("(a) Tỷ lệ lỗi nhập liệu (Typos) trước khi nhập đúng", fontweight="bold", fontsize=10.0)
    ax1.legend(fontsize=8.3)
    ax1.grid(axis="y", linestyle="--", alpha=0.3)
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax1.annotate(f"{h:.1f}%", (bar.get_x() + bar.get_width() / 2, h + 1.5), ha="center", fontsize=7.8, fontweight="bold")

    atk_order = [
        ("otp_replay_same_window", "Replay OTP\ntrong 30s"),
        ("totp_bruteforce_burst", "Brute-force\nTOTP"),
        ("backup_reuse_replay", "Dùng lại\nBackup Code"),
        ("backup_bruteforce", "Dò vét\nBackup Code"),
        ("distributed_ip_spray", "IP Spray\nĐa tài khoản"),
    ]
    labels = [lbl for _, lbl in atk_order]
    vals = [ds2_counts.get(k, 0) for k, _ in atk_order]
    xa = np.arange(len(labels))
    bars_a = ax2.bar(xa, vals, width=0.52, color=["#dc2626", "#ea580c", "#d97706", "#7c3aed", "#be123c"])
    ax2.set_xticks(xa)
    ax2.set_xticklabels(labels, fontsize=8.4)
    ax2.set_ylim(0, 1000)
    ax2.set_ylabel("Số kịch bản tấn công (10 Seed)", fontweight="bold")
    ax2.set_title("(b) Phân bổ cân bằng 5 nhóm tấn công trên DS2 (N = 4.000)", fontweight="bold", fontsize=10.0)
    ax2.grid(axis="y", linestyle="--", alpha=0.3)
    for bar in bars_a:
        h = bar.get_height()
        ax2.annotate(f"{int(h)}", (bar.get_x() + bar.get_width() / 2, h + 20), ha="center", fontsize=8.4, fontweight="bold")

    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig03_eda_scenarios_typos.png"), dpi=300)
    plt.close(fig)


def make_fig05_baseline_ablation(summary: dict) -> None:
    models = summary["models"]
    labels = [SHORT_LABELS_VN[m] for m in MODEL_ORDER]
    ds1 = [models[m]["ds1_success_mean"] * 100 for m in MODEL_ORDER]
    ds1_sd = [models[m]["ds1_success_std"] * 100 for m in MODEL_ORDER]
    ds2 = [models[m]["ds2_block_mean"] * 100 for m in MODEL_ORDER]
    ds2_sd = [models[m]["ds2_block_std"] * 100 for m in MODEL_ORDER]
    ds3 = [models[m]["ds3_f1_mean"] * 100 for m in MODEL_ORDER]
    ds3_sd = [models[m]["ds3_f1_std"] * 100 for m in MODEL_ORDER]

    x = np.arange(len(MODEL_ORDER))
    w = 0.25
    fig, ax = plt.subplots(figsize=(10.5, 4.7))
    r1 = ax.bar(x - w, ds1, w, yerr=ds1_sd, capsize=3, label="DS1: Tỷ lệ đăng nhập hợp lệ (%)", color="#0284c7")
    r2 = ax.bar(x, ds2, w, yerr=ds2_sd, capsize=3, label="DS2: Tỷ lệ chặn tấn công (%)", color="#d97706")
    r3 = ax.bar(x + w, ds3, w, yerr=ds3_sd, capsize=3, label="DS3: Chỉ số F1 tổng hợp (%)", color="#dc2626")

    ax.set_ylim(0, 116)
    ax.set_ylabel("Hiệu năng (%)", fontweight="bold")
    ax.set_title("So sánh 5 cấu hình trên 3 tập Benchmark (Trung bình và độ lệch chuẩn 10 Seed)", fontweight="bold", pad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9.0)
    ax.legend(loc="lower right", frameon=True, fontsize=8.8)
    ax.grid(axis="y", linestyle="--", alpha=0.35)

    for bars, sds in ((r1, ds1_sd), (r2, ds2_sd), (r3, ds3_sd)):
        for b, sd in zip(bars, sds):
            val = b.get_height()
            ax.annotate(f"{val:.1f}", (b.get_x() + b.get_width() / 2, val + sd + 1.8), ha="center", fontsize=7.8, fontweight="bold")

    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig05_baseline_ablation_3ds.png"), dpi=300)
    plt.close(fig)


def make_fig06_roc_pr(summary: dict) -> None:
    models = summary["models"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.6, 4.5))
    styles = {
        "M0_Naive_TOTP": ":",
        "M1_Baseline_FixedLock": "--",
        "M2_SkewWin1_NoReplay": "-.",
        "M3_Replay_FixedLock": (0, (5, 2)),
        "M4_Proposed_Full": "-",
    }
    for m_key in MODEL_ORDER:
        m = models[m_key]
        lw = 2.6 if m_key == "M4_Proposed_Full" else 1.8
        ax1.plot(
            m["roc_curve"]["fpr"],
            m["roc_curve"]["tpr"],
            linestyle=styles[m_key],
            color=COLORS[m_key],
            linewidth=lw,
            label=f"{LINE_LABELS_VN[m_key]} (AUROC={m['ds3_auroc_pooled']:.4f})",
        )
        ax2.plot(
            m["pr_curve"]["recall"],
            m["pr_curve"]["precision"],
            linestyle=styles[m_key],
            color=COLORS[m_key],
            linewidth=lw,
            label=f"{LINE_LABELS_VN[m_key]} (AUPRC={m['ds3_auprc_pooled']:.4f})",
        )

    ax1.plot([0, 1], [0, 1], linestyle="--", color="#94a3b8", linewidth=1.1, label="Ngẫu nhiên (0.5000)")
    ax1.set_xlim(-0.02, 1.02)
    ax1.set_ylim(-0.02, 1.04)
    ax1.set_xlabel("Tỷ lệ dương tính giả (FPR)", fontweight="bold")
    ax1.set_ylabel("Tỷ lệ phát hiện tấn công (TPR)", fontweight="bold")
    ax1.set_title("(a) Đường cong ROC trên DS3 (10 Seed, N = 6.000)", fontweight="bold", fontsize=10.0)
    ax1.grid(True, linestyle="--", alpha=0.35)
    ax1.legend(loc="lower right", fontsize=7.6, frameon=True)

    ax2.axhline(0.40, linestyle="--", color="#94a3b8", linewidth=1.1, label="Tỷ lệ tấn công cơ sở (0.4000)")
    ax2.set_xlim(-0.02, 1.02)
    ax2.set_ylim(0.30, 1.04)
    ax2.set_xlabel("Độ phủ phát hiện tấn công (Recall)", fontweight="bold")
    ax2.set_ylabel("Độ chính xác dự báo chặn (Precision)", fontweight="bold")
    ax2.set_title("(b) Đường cong Precision-Recall trên DS3 (N = 6.000)", fontweight="bold", fontsize=10.0)
    ax2.grid(True, linestyle="--", alpha=0.35)
    ax2.legend(loc="lower left", fontsize=7.6, frameon=True)

    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig06_roc_pr_curves.png"), dpi=300)
    plt.close(fig)


def make_fig07_confusion_matrix(summary: dict) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(9.8, 4.3))
    compare = [
        ("M1_Baseline_FixedLock", "Baseline M1 (window=0, Khóa cứng)"),
        ("M4_Proposed_Full", "Mô hình Đề xuất M4 (Proposed Full)"),
    ]
    for ax, (m_key, title) in zip(axes, compare):
        cm = summary["models"][m_key]["confusion_matrix_sum"]
        mat = np.array([[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]])
        ax.imshow(mat, cmap="Blues")
        ax.set_title(title, fontweight="bold", fontsize=10.2, pad=10)
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Cho phép\n(Grant)", "Chặn / Khóa\n(Block)"])
        ax.set_yticklabels(["Hợp lệ\n(Legitimate)", "Tấn công\n(Attack)"])
        ax.set_xlabel("Quyết định của Hệ thống", fontweight="bold")
        ax.set_ylabel("Nhãn thực tế của phiên", fontweight="bold")

        tag_names = [["TN (Đúng)", "FP (Khóa nhầm)"], ["FN (Lọt tấn công)", "TP (Chặn đúng)"]]
        thresh = mat.max() / 2.0
        for i in range(2):
            for j in range(2):
                color = "white" if mat[i, j] > thresh else "#0f172a"
                pct = mat[i, j] / mat.sum() * 100.0
                ax.text(j, i, f"{tag_names[i][j]}\n{mat[i, j]:,} ({pct:.1f}%)", ha="center", va="center", color=color, fontweight="bold", fontsize=9.6)

    fig.suptitle("Ma trận nhầm lẫn tổng hợp 10 Seed trên tập DS3 (N = 6.000 phiên)", fontweight="bold", y=1.01)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig07_confusion_matrix.png"), dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig08_clock_skew_curve(summary: dict) -> None:
    models = summary["models"]
    cats = ["synced_0_8s", "boundary_16_29s", "skew_1step_30_42s", "persistent_drift_43_56s"]
    cat_labels = ["Đồng bộ chuẩn\n(0 đến 8s)", "Cận biên chu kỳ\n(16 đến 29s)", "Lệch 1 bước\n(30 đến 42s)", "Trôi đồng hồ bền\n(43 đến 56s)"]

    fig, ax = plt.subplots(figsize=(9.0, 4.5))
    styles = [
        ("M1_Baseline_FixedLock", "M1: Baseline (window=0, Khóa cứng)", "#2563eb", "o--"),
        ("M3_Replay_FixedLock", "M3: Cửa sổ +-1 + Replay + Khóa cứng", "#059669", "s-."),
        ("M4_Proposed_Full", "M4: Đề xuất (Adaptive Drift + Khóa lũy tiến)", "#dc2626", "D-"),
    ]
    x = np.arange(len(cats))
    for m_key, lbl, col, st in styles:
        vals = [models[m_key]["ds1_category_rates"].get(c, 0.0) * 100 for c in cats]
        ax.plot(x, vals, st, color=col, linewidth=2.3, markersize=7, label=lbl)
        for xi, yi in zip(x, vals):
            offset = -5.5 if (m_key == "M3_Replay_FixedLock" and xi == 2) else 2.5
            ax.annotate(f"{yi:.1f}%", (xi, yi + offset), ha="center", fontsize=8.3, color=col, fontweight="bold")

    ax.set_ylim(-6, 113)
    ax.set_xticks(x)
    ax.set_xticklabels(cat_labels, fontsize=9.3)
    ax.set_ylabel("Tỷ lệ xác thực hợp lệ thành công (%)", fontweight="bold")
    ax.set_title("Độ bền xác thực theo 4 ngưỡng sai lệch đồng hồ thiết bị trên DS1 (10 Seed)", fontweight="bold", pad=10)
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="lower left", frameon=True, fontsize=8.8)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig08_clock_skew_curve.png"), dpi=300)
    plt.close(fig)


def make_fig09_attacks_and_latency(summary: dict) -> None:
    models = summary["models"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.6, 4.4))

    atypes = ["otp_replay_same_window", "totp_bruteforce_burst", "backup_reuse_replay", "backup_bruteforce", "distributed_ip_spray"]
    alabels = ["Replay OTP\ntrong 30s", "Brute-force\nTOTP", "Dùng lại\nBackup Code", "Dò vét\nBackup Code", "IP Spray\nĐa tài khoản"]
    x = np.arange(len(atypes))
    w = 0.25
    for idx, (m_key, col, lbl) in enumerate([
        ("M1_Baseline_FixedLock", "#2563eb", "M1: Baseline"),
        ("M3_Replay_FixedLock", "#059669", "M3: Replay + Fixed"),
        ("M4_Proposed_Full", "#dc2626", "M4: Đề xuất"),
    ]):
        vals = [models[m_key]["ds2_type_block_rates"].get(k, 0.0) * 100 for k in atypes]
        ax1.bar(x + (idx - 1) * w, vals, w, color=col, label=lbl)

    ax1.set_xticks(x)
    ax1.set_xticklabels(alabels, fontsize=8.1)
    ax1.set_ylim(0, 116)
    ax1.set_ylabel("Tỷ lệ chặn thành công (%)", fontweight="bold")
    ax1.set_title("(a) Hiệu quả phòng thủ theo 5 loại tấn công (DS2, 10 Seed)", fontweight="bold", fontsize=9.8)
    ax1.legend(fontsize=8.0, loc="lower left")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)

    p50 = [models[m]["latency_p50_ms"] for m in MODEL_ORDER]
    p95 = [models[m]["latency_p95_ms"] for m in MODEL_ORDER]
    xm = np.arange(len(MODEL_ORDER))
    b50 = ax2.bar(xm - 0.18, p50, 0.35, label="Độ trễ trung vị p50 (ms)", color="#0ea5e9")
    b95 = ax2.bar(xm + 0.18, p95, 0.35, label="Độ trễ phân vị p95 (ms)", color="#6366f1")
    ax2.set_xticks(xm)
    ax2.set_xticklabels([f"M{i}" for i in range(5)], fontsize=9.5)
    ax2.set_ylim(0, max(p95) * 1.28)
    ax2.set_ylabel("Thời gian xử lý mỗi phiên xác thực (ms)", fontweight="bold")
    ax2.set_title("(b) Chi phí thời gian xử lý (Latency Overhead)", fontweight="bold", fontsize=9.8)
    ax2.legend(fontsize=8.3)
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    for bars in (b50, b95):
        for bar in bars:
            h = bar.get_height()
            ax2.annotate(f"{h:.3f}", (bar.get_x() + bar.get_width() / 2, h + max(p95) * 0.02), ha="center", fontsize=7.4, fontweight="bold")

    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig09_attack_types_latency.png"), dpi=300)
    plt.close(fig)


def make_fig10_bootstrap_ci(summary: dict) -> None:
    models = summary["models"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.6, 4.4))
    y_pos = np.arange(len(MODEL_ORDER))
    ylabels = [LINE_LABELS_VN[m] for m in MODEL_ORDER]

    # Left: Accuracy & F1 95% CI
    acc_m = [models[m]["ds3_acc_mean"] * 100 for m in MODEL_ORDER]
    acc_lo = [models[m]["ds3_acc_mean"] * 100 - models[m]["ds3_acc_ci95"][0] * 100 for m in MODEL_ORDER]
    acc_hi = [models[m]["ds3_acc_ci95"][1] * 100 - models[m]["ds3_acc_mean"] * 100 for m in MODEL_ORDER]
    f1_m = [models[m]["ds3_f1_mean"] * 100 for m in MODEL_ORDER]
    f1_lo = [models[m]["ds3_f1_mean"] * 100 - models[m]["ds3_f1_ci95"][0] * 100 for m in MODEL_ORDER]
    f1_hi = [models[m]["ds3_f1_ci95"][1] * 100 - models[m]["ds3_f1_mean"] * 100 for m in MODEL_ORDER]

    ax1.errorbar(acc_m, y_pos + 0.14, xerr=[acc_lo, acc_hi], fmt="o", color="#dc2626", ecolor="#991b1b", elinewidth=2, capsize=4, markersize=6, label="Accuracy (95% CI)")
    ax1.errorbar(f1_m, y_pos - 0.14, xerr=[f1_lo, f1_hi], fmt="s", color="#2563eb", ecolor="#1e40af", elinewidth=2, capsize=4, markersize=6, label="F1-Score (95% CI)")
    for yi, av in zip(y_pos, acc_m):
        ax1.annotate(f"{av:.2f}%", (av, yi + 0.25), ha="center", fontsize=7.6, fontweight="bold", color="#991b1b")
    ax1.set_yticks(y_pos)
    ax1.set_yticklabels(ylabels, fontsize=8.4)
    ax1.set_xlabel("Giá trị chỉ số (%) với Bootstrap 2.000 mẫu", fontweight="bold", fontsize=8.8)
    ax1.set_title("(a) Bootstrap 95% CI cho Accuracy và F1 (DS3)", fontweight="bold", fontsize=9.8)
    ax1.set_xlim(20, 100)
    ax1.set_ylim(-0.6, 4.7)
    ax1.grid(axis="x", linestyle="--", alpha=0.35)
    ax1.legend(loc="lower right", fontsize=8.2)

    # Right: AUROC & AUPRC 95% CI
    roc_m = [models[m]["ds3_auroc_pooled"] for m in MODEL_ORDER]
    roc_lo = [models[m]["ds3_auroc_pooled"] - models[m]["ds3_auroc_ci95"][0] for m in MODEL_ORDER]
    roc_hi = [models[m]["ds3_auroc_ci95"][1] - models[m]["ds3_auroc_pooled"] for m in MODEL_ORDER]
    prc_m = [models[m]["ds3_auprc_pooled"] for m in MODEL_ORDER]
    prc_lo = [models[m]["ds3_auprc_pooled"] - models[m]["ds3_auprc_ci95"][0] for m in MODEL_ORDER]
    prc_hi = [models[m]["ds3_auprc_ci95"][1] - models[m]["ds3_auprc_pooled"] for m in MODEL_ORDER]

    ax2.errorbar(roc_m, y_pos + 0.14, xerr=[roc_lo, roc_hi], fmt="D", color="#059669", ecolor="#065f46", elinewidth=2, capsize=4, markersize=6, label="AUROC (95% CI)")
    ax2.errorbar(prc_m, y_pos - 0.14, xerr=[prc_lo, prc_hi], fmt="^", color="#d97706", ecolor="#92400e", elinewidth=2, capsize=4, markersize=6, label="AUPRC (95% CI)")
    for yi, rv in zip(y_pos, roc_m):
        ax2.annotate(f"{rv:.4f}", (rv, yi + 0.25), ha="center", fontsize=7.6, fontweight="bold", color="#065f46")
    ax2.set_yticks(y_pos)
    ax2.set_yticklabels([f"M{i}" for i in range(5)], fontsize=9.0)
    ax2.set_xlabel("Diện tích dưới đường cong (Thang 0 đến 1)", fontweight="bold", fontsize=8.8)
    ax2.set_title("(b) Bootstrap 95% CI cho AUROC và AUPRC (DS3)", fontweight="bold", fontsize=9.8)
    ax2.set_xlim(0.55, 1.03)
    ax2.set_ylim(-0.6, 4.7)
    ax2.grid(axis="x", linestyle="--", alpha=0.35)
    ax2.legend(loc="lower left", fontsize=8.2)

    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig10_bootstrap_ci.png"), dpi=300)
    plt.close(fig)


def make_fig11_calibration(summary: dict) -> None:
    models = summary["models"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.6, 4.4))

    ax1.plot([0, 1], [0, 1], linestyle="--", color="#64748b", linewidth=1.3, label="Hiệu chỉnh hoàn hảo (y = x)")
    for m_key, mk in [("M1_Baseline_FixedLock", "o--"), ("M3_Replay_FixedLock", "s-."), ("M4_Proposed_Full", "D-")]:
        bins = models[m_key]["calibration_bins"]
        xs = [b["mean_pred"] for b in bins]
        ys = [b["frac_pos"] for b in bins]
        ax1.plot(
            xs,
            ys,
            mk,
            color=COLORS[m_key],
            linewidth=2.1,
            markersize=6.5,
            label=f"{LINE_LABELS_VN[m_key]} (ECE={models[m_key]['ds3_ece_pooled']:.4f})",
        )
    ax1.set_xlim(-0.03, 1.03)
    ax1.set_ylim(-0.03, 1.05)
    ax1.set_xlabel("Xác suất rủi ro dự báo trung bình", fontweight="bold")
    ax1.set_ylabel("Tỷ lệ tấn công thực tế quan sát", fontweight="bold")
    ax1.set_title("(a) Biểu đồ độ tin cậy (Reliability Diagram - 10 Seed)", fontweight="bold", fontsize=9.8)
    ax1.grid(True, linestyle="--", alpha=0.35)
    ax1.legend(loc="lower right", fontsize=7.9, frameon=True)

    xm = np.arange(len(MODEL_ORDER))
    eces = [models[m]["ds3_ece_pooled"] for m in MODEL_ORDER]
    briers = [models[m]["ds3_brier_pooled"] for m in MODEL_ORDER]
    w = 0.35
    b1 = ax2.bar(xm - w / 2, eces, w, label="ECE (Càng thấp càng tốt)", color="#0284c7")
    b2 = ax2.bar(xm + w / 2, briers, w, label="Brier Score (Càng thấp càng tốt)", color="#dc2626")
    ax2.set_xticks(xm)
    ax2.set_xticklabels([f"M{i}" for i in range(5)], fontsize=9.5)
    ax2.set_ylim(0, max(max(eces), max(briers)) * 1.25)
    ax2.set_ylabel("Sai số hiệu chỉnh xác suất", fontweight="bold")
    ax2.set_title("(b) So sánh sai số hiệu chỉnh ECE và Brier Score", fontweight="bold", fontsize=9.8)
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.legend(fontsize=8.3)
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax2.annotate(f"{h:.3f}", (bar.get_x() + bar.get_width() / 2, h + 0.004), ha="center", fontsize=7.6, fontweight="bold")

    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig11_calibration_reliability.png"), dpi=300)
    plt.close(fig)


def make_fig12_dca(summary: dict) -> None:
    models = summary["models"]
    dca_ref = models["M4_Proposed_Full"]["dca"]
    ths = dca_ref["thresholds"]

    fig, ax = plt.subplots(figsize=(9.2, 4.6))
    ax.plot(ths, dca_ref["net_benefit_treat_all"], linestyle=":", color="#475569", linewidth=1.6, label="Chặn toàn bộ (Block-All)")
    ax.plot(ths, dca_ref["net_benefit_treat_none"], linestyle="--", color="#94a3b8", linewidth=1.5, label="Cho phép toàn bộ (Allow-All)")

    for m_key, st in [
        ("M0_Naive_TOTP", ":"),
        ("M1_Baseline_FixedLock", "--"),
        ("M3_Replay_FixedLock", "-."),
        ("M4_Proposed_Full", "-"),
    ]:
        lw = 2.7 if m_key == "M4_Proposed_Full" else 1.8
        ax.plot(ths, models[m_key]["dca"]["net_benefit_model"], linestyle=st, color=COLORS[m_key], linewidth=lw, label=LINE_LABELS_VN[m_key])

    ax.set_xlim(0.05, 0.90)
    ax.set_ylim(-0.08, 0.44)
    ax.set_xlabel("Ngưỡng xác suất quyết định chặn (Threshold Probability pt)", fontweight="bold")
    ax.set_ylabel("Lợi ích ròng (Net Benefit)", fontweight="bold")
    ax.set_title("Phân tích đường cong quyết định (Decision-Curve Analysis - DCA) trên DS3 (10 Seed)", fontweight="bold", pad=10)
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="lower left", fontsize=8.4, frameon=True)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig12_decision_curve_dca.png"), dpi=300)
    plt.close(fig)


def make_fig13_seed10_and_ablation(summary: dict) -> None:
    models = summary["models"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.8, 4.5))

    # Left: 10-seed boxplot of DS3 Accuracy across M0..M4
    data_box = [[v * 100 for v in models[m]["seed_accuracies"]] for m in MODEL_ORDER]
    bp = ax1.boxplot(data_box, patch_artist=True, widths=0.52, medianprops={"color": "#0f172a", "linewidth": 2.0})
    for patch, m_key in zip(bp["boxes"], MODEL_ORDER):
        patch.set_facecolor(COLORS[m_key])
        patch.set_alpha(0.75)
    # Overlay individual seed jitter points
    rng = np.random.default_rng(7)
    for i, vals in enumerate(data_box, start=1):
        xs = i + rng.uniform(-0.12, 0.12, size=len(vals))
        ax1.scatter(xs, vals, color="#0f172a", s=16, zorder=4, alpha=0.75)

    ax1.set_xticks(range(1, 6))
    ax1.set_xticklabels([f"M{i}" for i in range(5)], fontsize=9.5)
    ax1.set_ylim(30, 98)
    ax1.set_ylabel("Accuracy trên tập DS3 (%)", fontweight="bold")
    ax1.set_title("(a) Độ ổn định Accuracy qua 10 Seed độc lập (Boxplot)", fontweight="bold", fontsize=9.8)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)

    # Right: Incremental component ablation deltas (pp)
    deltas = summary["ablation_deltas"]
    step_labels = [
        "M0 sang M1\n(+Khóa cứng)",
        "M1 sang M2\n(+Cửa sổ +-1)",
        "M2 sang M3\n(+Replay Cache)",
        "M3 sang M4\n(+Adaptive & IP)",
    ]
    d_ds1 = [d["delta_ds1_pp"] for d in deltas]
    d_ds2 = [d["delta_ds2_pp"] for d in deltas]
    d_f1 = [d["delta_ds3_f1_pp"] for d in deltas]
    x = np.arange(len(step_labels))
    w = 0.25
    b1 = ax2.bar(x - w, d_ds1, w, label="Delta DS1 Hợp lệ (điểm %)", color="#0284c7")
    b2 = ax2.bar(x, d_ds2, w, label="Delta DS2 Chặn tấn công (điểm %)", color="#d97706")
    b3 = ax2.bar(x + w, d_f1, w, label="Delta DS3 F1-Score (điểm %)", color="#dc2626")
    ax2.axhline(0, color="#0f172a", linewidth=1.0)
    ax2.set_ylim(-10, 59)
    ax2.set_xticks(x)
    ax2.set_xticklabels(step_labels, fontsize=8.3)
    ax2.set_ylabel("Mức thay đổi theo từng thành phần (điểm %)", fontweight="bold")
    ax2.set_title("(b) Đóng góp tăng thêm theo từng bước Ablation", fontweight="bold", fontsize=9.8)
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.legend(fontsize=7.8, loc="upper right")
    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            va = "bottom" if h >= 0 else "top"
            off = 1.0 if h >= 0 else -1.5
            ax2.annotate(f"{h:+.1f}", (bar.get_x() + bar.get_width() / 2, h + off), ha="center", va=va, fontsize=7.0, fontweight="bold")

    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig13_seed10_boxplot_ablation.png"), dpi=300)
    plt.close(fig)


def main() -> None:
    with open(os.path.join(RESULTS_DIR, "summary_metrics.json"), "r", encoding="utf-8") as f:
        summary = json.load(f)
    seeds = summary["environment"]["seeds"]

    make_fig01_survey()
    make_fig02_eda_skew(seeds)
    make_fig03_eda_scenarios(seeds)
    make_fig05_baseline_ablation(summary)
    make_fig06_roc_pr(summary)
    make_fig07_confusion_matrix(summary)
    make_fig08_clock_skew_curve(summary)
    make_fig09_attacks_and_latency(summary)
    make_fig10_bootstrap_ci(summary)
    make_fig11_calibration(summary)
    make_fig12_dca(summary)
    make_fig13_seed10_and_ablation(summary)

    print("Generated 12 figures (300 DPI) in:", FIG_DIR)
    for fn in sorted(os.listdir(FIG_DIR)):
        if fn.startswith("fig0") or fn.startswith("fig1"):
            print(" -", fn)


if __name__ == "__main__":
    main()
