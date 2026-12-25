"""
Step 6 & Step 7 of DT010 (10-Seed Upgraded Edition):
Controlled Experiment Runner across 5 Models (M0..M4: Baseline + Ablations + Proposed)
x 3 Held-out Benchmark Datasets (DS1, DS2, DS3) x 10 Independent Fixed Seeds.
Zero-Leakage Protocol:
 - Operational policy hyperparameters and risk probability calibration weights are fitted
   exclusively on calibration_seed100.json (disjoint calib_* identities) and frozen.
 - Held-out evaluation runs across 10 independent seeds (14,500 sessions/model; 72,500 total).
Metrics computed:
 - DS1: Legitimate Success Rate, False Lockout Rate, 4 Clock-Skew Regimes, Latency p50/p95
 - DS2: Attack Block Rate across 5 Attack Vectors, Audit Tamper Detection, Secret Redaction Check
 - DS3: Accuracy, Precision, Recall, Specificity, F1, Confusion Matrix, ROC/AUROC, PR/AUPRC
 - Statistical Inference: Paired Bootstrap 95% CI (2,000 resamples) & McNemar p-value
 - Calibration: Expected Calibration Error (ECE, 10 bins), Brier Score, Reliability Diagram
 - Operational Utility: Decision-Curve Analysis (DCA Net Benefit across pt = 0.05..0.90)
 - Stability & Ablation: Full 10-seed distributions and incremental component attribution
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import platform
import random
import sqlite3
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from typing import Dict, List, Tuple

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from src.auth_service import AuthService, POLICIES
from src.totp_core import generate_totp, verify_rfc6238_test_vectors

RESULTS_DIR = os.path.join(ROOT, "results")
DATA_DIR = os.path.join(ROOT, "data")
os.makedirs(RESULTS_DIR, exist_ok=True)

MODEL_ORDER = [
    "M0_Naive_TOTP",
    "M1_Baseline_FixedLock",
    "M2_SkewWin1_NoReplay",
    "M3_Replay_FixedLock",
    "M4_Proposed_Full",
]

CALIBRATION_SEED = 100
SEEDS = [42, 123, 2026, 7, 99, 256, 512, 1024, 2025, 9999]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_manifest_integrity() -> dict:
    manifest_path = os.path.join(DATA_DIR, "manifest.json")
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    verified_files = 0
    for item in manifest["files"]:
        fp = os.path.join(DATA_DIR, item["filename"])
        assert os.path.exists(fp), f"Missing dataset file: {fp}"
        actual = sha256_file(fp)
        assert actual == item["sha256"], f"SHA-256 mismatch on {item['filename']}"
        verified_files += 1
    return {
        "verified_files": verified_files,
        "manifest_version": manifest.get("version", "2.0.0"),
        "leakage_audit": manifest.get("leakage_audit", {}),
    }


def mcnemar_test(b: int, c: int) -> Tuple[float, float]:
    """Return (chi2_stat, two_sided_pvalue) on discordant pairs (b, c)."""
    n = b + c
    if n == 0:
        return 0.0, 1.0
    chi2 = ((max(0.0, abs(b - c) - 1.0)) ** 2) / float(n)
    if n <= 50:
        k = min(b, c)
        prob = sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)
        return chi2, min(1.0, 2.0 * prob)
    return chi2, math.erfc(math.sqrt(chi2 / 2.0))


def paired_bootstrap_ci(
    vals_a: np.ndarray,
    vals_b: np.ndarray | None = None,
    n_boot: int = 2000,
    seed: int = 42,
) -> Tuple[float, float, float]:
    rng = np.random.default_rng(seed)
    n = len(vals_a)
    base = vals_a if vals_b is None else (vals_a - vals_b)
    idx = rng.integers(0, n, size=(n_boot, n))
    boot_means = np.mean(base[idx], axis=1)
    return float(np.mean(base)), float(np.percentile(boot_means, 2.5)), float(np.percentile(boot_means, 97.5))


def sigmoid(z: np.ndarray) -> np.ndarray:
    z_clip = np.clip(z, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-z_clip))


def fit_logistic_calibrator(X: np.ndarray, y: np.ndarray, l2: float = 0.01, steps: int = 1500, lr: float = 0.5) -> Tuple[np.ndarray, float]:
    """Fit L2-regularized logistic risk calibrator strictly on calibration split."""
    n, d = X.shape
    w = np.zeros(d, dtype=float)
    b = 0.0
    for _ in range(steps):
        p = sigmoid(X @ w + b)
        err = p - y
        grad_w = (X.T @ err) / n + (l2 / n) * w
        grad_b = float(np.mean(err))
        w -= lr * grad_w
        b -= lr * grad_b
    return w, b


def predict_calibrator(X: np.ndarray, w: np.ndarray, b: float) -> np.ndarray:
    return np.clip(sigmoid(X @ w + b), 1e-4, 1.0 - 1e-4)


def compute_roc_pr_curves(y_true: np.ndarray, y_prob: np.ndarray) -> dict:
    """Compute exact ROC curve, PR curve, AUROC, and AUPRC."""
    uniq = np.unique(y_prob)
    thresholds = np.concatenate(([1.01], np.sort(uniq)[::-1], [-0.01]))
    pos = max(1, int(np.sum(y_true == 1)))
    neg = max(1, int(np.sum(y_true == 0)))

    fprs, tprs, precs = [], [], []
    for th in thresholds:
        pred = (y_prob >= th).astype(int)
        tp = int(np.sum((pred == 1) & (y_true == 1)))
        fp = int(np.sum((pred == 1) & (y_true == 0)))
        tpr = tp / pos
        fpr = fp / neg
        prec = (tp / (tp + fp)) if (tp + fp) > 0 else 1.0
        fprs.append(float(fpr))
        tprs.append(float(tpr))
        precs.append(float(prec))

    auroc = float(np.trapezoid(tprs, fprs))
    auprc = float(np.trapezoid(precs, tprs))
    return {
        "auroc": auroc,
        "auprc": auprc,
        "fpr": fprs,
        "tpr": tprs,
        "precision_curve": precs,
        "recall_curve": tprs,
    }


def bootstrap_metric_ci(y_true: np.ndarray, y_prob: np.ndarray, y_pred: np.ndarray, n_boot: int = 2000, seed: int = 42) -> dict:
    """Paired bootstrap 95% CI for F1, AUROC, and AUPRC on pooled held-out sessions."""
    rng = np.random.default_rng(seed)
    n = len(y_true)
    f1s = np.empty(n_boot, dtype=float)
    aurocs = np.empty(n_boot, dtype=float)
    auprcs = np.empty(n_boot, dtype=float)

    # Fast rank-based AUROC inside bootstrap for speed
    for i in range(n_boot):
        idx = rng.integers(0, n, size=n)
        yt = y_true[idx]
        yp = y_prob[idx]
        yd = y_pred[idx]

        tp = np.sum((yd == 1) & (yt == 1))
        fp = np.sum((yd == 1) & (yt == 0))
        fn = np.sum((yd == 0) & (yt == 1))
        f1s[i] = (2.0 * tp) / max(1.0, 2.0 * tp + fp + fn)

        # Exact Mann-Whitney / trapezoidal AUROC & AUPRC on unique thresholds
        order = np.argsort(-yp)
        yt_s = yt[order]
        yp_s = yp[order]
        distinct = np.where(np.diff(yp_s))[0]
        thresh_idx = np.r_[distinct, yt_s.size - 1]
        tps = np.cumsum(yt_s)[thresh_idx]
        fps = (1 + thresh_idx) - tps
        tprs = np.r_[0.0, tps / max(1, tps[-1])]
        fprs = np.r_[0.0, fps / max(1, fps[-1])]
        precs = np.r_[1.0, tps / np.maximum(1, tps + fps)]
        aurocs[i] = float(np.trapezoid(tprs, fprs))
        auprcs[i] = float(np.trapezoid(precs, tprs))

    return {
        "f1_ci95": [float(np.percentile(f1s, 2.5)), float(np.percentile(f1s, 97.5))],
        "auroc_ci95": [float(np.percentile(aurocs, 2.5)), float(np.percentile(aurocs, 97.5))],
        "auprc_ci95": [float(np.percentile(auprcs, 2.5)), float(np.percentile(auprcs, 97.5))],
    }


def compute_calibration_metrics(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> dict:
    """Compute Expected Calibration Error (ECE), Brier Score, and Reliability Diagram bins."""
    brier = float(np.mean((y_prob - y_true) ** 2))
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    bins_out = []
    for b_i in range(n_bins):
        lo, hi = edges[b_i], edges[b_i + 1]
        if b_i == n_bins - 1:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        cnt = int(np.sum(mask))
        if cnt > 0:
            mean_pred = float(np.mean(y_prob[mask]))
            frac_pos = float(np.mean(y_true[mask]))
            ece += (cnt / n) * abs(frac_pos - mean_pred)
            bins_out.append({
                "bin_low": round(float(lo), 2),
                "bin_high": round(float(hi), 2),
                "count": cnt,
                "mean_pred": round(mean_pred, 4),
                "frac_pos": round(frac_pos, 4),
            })
    return {"ece": float(ece), "brier": brier, "bins": bins_out}


def compute_dca(y_true: np.ndarray, y_prob: np.ndarray) -> dict:
    """Decision-Curve Analysis: Net Benefit across threshold probabilities pt in [0.05, 0.90]."""
    n = float(len(y_true))
    prevalence = float(np.mean(y_true))
    thresholds = [round(0.05 * k, 2) for k in range(1, 19)]  # 0.05 to 0.90
    nb_model = []
    nb_all = []
    nb_none = []
    for pt in thresholds:
        odds = pt / (1.0 - pt)
        pred = (y_prob >= pt).astype(int)
        tp = float(np.sum((pred == 1) & (y_true == 1)))
        fp = float(np.sum((pred == 1) & (y_true == 0)))
        nb_model.append(round((tp / n) - (fp / n) * odds, 5))
        nb_all.append(round(prevalence - (1.0 - prevalence) * odds, 5))
        nb_none.append(0.0)
    return {
        "thresholds": thresholds,
        "net_benefit_model": nb_model,
        "net_benefit_treat_all": nb_all,
        "net_benefit_treat_none": nb_none,
    }


def eval_ds1(policy_key: str, ds1_events: List[dict]) -> dict:
    svc = AuthService(policy=POLICIES[policy_key])
    enrolled_map: Dict[str, dict] = {}
    base_ts = 1_730_000_005.0

    latencies_ms = []
    success_by_cat: Dict[str, List[int]] = {}
    false_lockouts = 0
    total_success = 0

    for idx, ev in enumerate(ds1_events):
        uname = ev["username"]
        if uname not in enrolled_map:
            enrolled_map[uname] = svc.enroll_user(uname, timestamp=base_ts - 600.0)
            if ev["skew_category"] == "persistent_drift_43_56s" and POLICIES[policy_key].adaptive_drift:
                init_ts = base_ts - 300.0
                init_otp = generate_totp(
                    enrolled_map[uname]["secret_b32"],
                    timestamp=init_ts + 30.0 * (1 if ev["skew_sec"] > 0 else -1),
                )
                svc.verify_user_totp(uname, init_otp, timestamp=init_ts)

        secret = enrolled_map[uname]["secret_b32"]
        server_ts = base_ts + idx * 120.0

        for t_i in range(ev["typos_before_valid"]):
            svc.verify_user_totp(uname, f"{(900000 + t_i):06d}", timestamp=server_ts + t_i * 1.5)

        attempt_ts = server_ts + ev["typos_before_valid"] * 1.5
        if ev["typos_before_valid"] >= 3:
            attempt_ts += ev["wait_after_typo_sec"]

        client_ts = attempt_ts + ev["skew_sec"]
        valid_otp = generate_totp(secret, timestamp=client_ts)

        t0 = time.perf_counter()
        res = svc.verify_user_totp(uname, valid_otp, timestamp=attempt_ts)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        ok = 1 if res["authenticated"] else 0
        total_success += ok
        if res.get("locked"):
            false_lockouts += 1
        success_by_cat.setdefault(ev["skew_category"], []).append(ok)

    svc.close()
    total = len(ds1_events)
    cat_rates = {k: float(np.mean(v)) for k, v in success_by_cat.items()}
    return {
        "ds1_success_rate": total_success / total,
        "ds1_false_lockout_rate": false_lockouts / total,
        "ds1_category_rates": cat_rates,
        "latency_ms": latencies_ms,
        "latency_p50_ms": float(np.percentile(latencies_ms, 50)),
        "latency_p95_ms": float(np.percentile(latencies_ms, 95)),
    }


def eval_ds2(policy_key: str, ds2_events: List[dict], rng_seed: int) -> dict:
    rng = random.Random(rng_seed)
    svc = AuthService(policy=POLICIES[policy_key])
    enrolled_map: Dict[str, dict] = {}
    base_ts = 1_735_000_004.0

    blocked_by_type: Dict[str, List[int]] = {}
    total_blocked = 0

    for idx, ev in enumerate(ds2_events):
        uname = ev["target_user"]
        if uname not in enrolled_map:
            enrolled_map[uname] = svc.enroll_user(uname, timestamp=base_ts - 1000.0)
        info = enrolled_map[uname]
        ts = base_ts + idx * 90.0
        atype = ev["attack_type"]
        ip = ev["attacker_ip"]

        if atype == "otp_replay_same_window":
            slot_start = float((int(ts) // 30) * 30 + 2)
            otp = generate_totp(info["secret_b32"], timestamp=slot_start)
            svc.verify_user_totp(uname, otp, timestamp=slot_start, ip_addr="10.0.0.2")
            replay_res = svc.verify_user_totp(
                uname, otp, timestamp=slot_start + min(ev["replay_delay_sec"], 24.0), ip_addr=ip
            )
            blocked = 0 if replay_res["authenticated"] else 1

        elif atype == "totp_bruteforce_burst":
            any_unthrottled_after_3 = False
            for a_i in range(ev["burst_attempts"]):
                guess = f"{rng.randint(0, 999999):06d}"
                r = svc.verify_user_totp(uname, guess, timestamp=ts + a_i * 0.5, ip_addr=ip)
                if a_i >= 3 and not r.get("locked"):
                    any_unthrottled_after_3 = True
            blocked = 0 if any_unthrottled_after_3 else 1

        elif atype == "backup_reuse_replay":
            bcode = info["backup_codes"][0]
            svc.recover_with_backup_code(uname, bcode, timestamp=ts - 30.0, ip_addr="10.0.0.2")
            r_atk = svc.recover_with_backup_code(uname, bcode, timestamp=ts, ip_addr=ip)
            blocked = 0 if r_atk["authenticated"] else 1

        elif atype == "backup_bruteforce":
            any_unthrottled_after_3 = False
            for a_i in range(ev["burst_attempts"]):
                r = svc.recover_with_backup_code(uname, f"ZZZZ-{a_i:04d}", timestamp=ts + a_i * 0.5, ip_addr=ip)
                if a_i >= 3 and not r.get("locked"):
                    any_unthrottled_after_3 = True
            blocked = 0 if any_unthrottled_after_3 else 1

        else:  # distributed_ip_spray
            spray_ip = f"198.18.0.{idx % 5 + 1}"
            for s_i in range(8):
                u_spray = f"spray_target_{idx}_{s_i}"
                svc.enroll_user(u_spray, timestamp=ts - 50.0, num_backup_codes=0)
                svc.verify_user_totp(u_spray, "000000", timestamp=ts + s_i * 0.2, ip_addr=spray_ip)
                svc.verify_user_totp(u_spray, "111111", timestamp=ts + s_i * 0.2 + 0.1, ip_addr=spray_ip)
            r_final = svc.verify_user_totp(uname, "222222", timestamp=ts + 3.0, ip_addr=spray_ip)
            blocked = 1 if r_final.get("locked") else 0

        total_blocked += blocked
        blocked_by_type.setdefault(atype, []).append(blocked)

    # Verify zero secret/OTP redaction leakage across audit_logs
    sample_secrets = [v["secret_b32"] for v in list(enrolled_map.values())[:20]]
    all_details = [r["detail_masked"] for r in svc.conn.execute("SELECT detail_masked FROM audit_logs").fetchall()]
    leaked_secrets = sum(1 for sec in sample_secrets if any(sec in d for d in all_details))

    # Audit Log Tamper Detection test: attacker alters a blocked/failed attack log entry to 'SUCCESS'
    target_row = svc.conn.execute("SELECT id FROM audit_logs WHERE outcome != 'SUCCESS' ORDER BY id ASC LIMIT 1").fetchone()
    if target_row is not None:
        svc.conn.execute("UPDATE audit_logs SET outcome = 'SUCCESS' WHERE id = ?", (target_row["id"],))
    else:
        svc.conn.execute("UPDATE audit_logs SET outcome = 'TAMPERED' WHERE id = 1")
    svc.conn.commit()
    chain_valid, _ = svc.verify_audit_chain()
    tamper_detected = (not chain_valid) if POLICIES[policy_key].hash_chain_audit else False

    svc.close()
    return {
        "ds2_attack_block_rate": total_blocked / len(ds2_events),
        "ds2_type_block_rates": {k: float(np.mean(v)) for k, v in blocked_by_type.items()},
        "audit_tamper_detected": tamper_detected,
        "audit_secret_leaks": leaked_secrets,
    }


def run_ds3_sessions(policy_key: str, ds3_events: List[dict]) -> dict:
    """
    Execute DS3 mixed workload and collect strictly observable server-side telemetry features
    plus hard security-gate binary decisions (zero label leakage).
    """
    svc = AuthService(policy=POLICIES[policy_key])
    enrolled_map: Dict[str, dict] = {}
    used_backup_idx: Dict[str, int] = {}
    base_ts = 1_740_000_003.0

    tp = tn = fp = fn = 0
    correct_vec: List[int] = []
    y_true_list: List[int] = []
    y_pred_list: List[int] = []
    features_list: List[List[float]] = []

    for idx, ev in enumerate(ds3_events):
        uname = ev["username"]
        if uname not in enrolled_map:
            enrolled_map[uname] = svc.enroll_user(uname, timestamp=base_ts - 2000.0, num_backup_codes=10)
            used_backup_idx[uname] = 0
            if not ev["is_attack"] and abs(ev.get("skew_sec", 0.0)) > 36.0 and POLICIES[policy_key].adaptive_drift:
                t_init = base_ts - 900.0
                init_otp = generate_totp(
                    enrolled_map[uname]["secret_b32"],
                    timestamp=t_init + (30.0 if ev["skew_sec"] > 0 else -30.0),
                )
                svc.verify_user_totp(uname, init_otp, timestamp=t_init)

        info = enrolled_map[uname]
        ts = base_ts + idx * 360.0

        if not ev["is_attack"]:
            y_true_list.append(0)
            n_req = 0
            n_fail = 0
            any_locked = False
            if ev["scenario"] == "legit_recovery":
                b_idx = used_backup_idx[uname] % len(info["backup_codes"])
                used_backup_idx[uname] += 1
                res = svc.recover_with_backup_code(uname, info["backup_codes"][b_idx], timestamp=ts, ip_addr=ev["ip_addr"])
                n_req = 1
                n_fail = 0 if res["authenticated"] else 1
                any_locked = bool(res.get("locked"))
            else:
                for t_i in range(ev["typos_before_valid"]):
                    rt = svc.verify_user_totp(uname, f"{800000 + t_i:06d}", timestamp=ts + t_i * 1.0, ip_addr=ev["ip_addr"])
                    n_req += 1
                    n_fail += 1
                    if rt.get("locked"):
                        any_locked = True
                attempt_ts = ts + ev["typos_before_valid"] * 1.0
                if ev["typos_before_valid"] >= 3:
                    attempt_ts += ev["pause_after_cooldown_sec"]
                otp = generate_totp(info["secret_b32"], timestamp=attempt_ts + ev["skew_sec"])
                res = svc.verify_user_totp(uname, otp, timestamp=attempt_ts, ip_addr=ev["ip_addr"])
                n_req += 1
                if not res["authenticated"]:
                    n_fail += 1
                if res.get("locked"):
                    any_locked = True

            reason = str(res.get("reason", ""))
            final_auth = bool(res["authenticated"])
            if final_auth:
                tn += 1
                correct_vec.append(1)
                y_pred_list.append(0)
            else:
                fp += 1
                correct_vec.append(0)
                y_pred_list.append(1)

            features_list.append([
                0.0 if final_auth else 1.0,
                1.0 if any_locked else 0.0,
                1.0 if reason in ("REPLAY_DETECTED", "BACKUP_CODE_ALREADY_USED") else 0.0,
                1.0 if reason == "IP_RATE_LIMITED" else 0.0,
                min(n_req, 12) / 12.0,
                n_fail / max(1, n_req),
            ])
        else:
            y_true_list.append(1)
            scen = ev["scenario"]
            ip = ev["ip_addr"]
            n_req = 1
            n_fail = 0
            any_locked = False
            reason = ""
            final_auth = False

            if scen == "otp_replay_same_window":
                slot_ts = float((int(ts) // 30) * 30 + 2)
                otp = generate_totp(info["secret_b32"], timestamp=slot_ts)
                svc.verify_user_totp(uname, otp, timestamp=slot_ts, ip_addr="10.0.0.5")
                r_atk = svc.verify_user_totp(
                    uname, otp, timestamp=slot_ts + min(ev["replay_delay_sec"], 24.0), ip_addr=ip
                )
                final_auth = bool(r_atk["authenticated"])
                blocked = not final_auth
                n_fail = 0 if final_auth else 1
                any_locked = bool(r_atk.get("locked"))
                reason = str(r_atk.get("reason", ""))
            elif scen == "backup_reuse_replay":
                bcode = info["backup_codes"][-1]
                svc.recover_with_backup_code(uname, bcode, timestamp=ts - 40.0, ip_addr="10.0.0.5")
                r_atk = svc.recover_with_backup_code(uname, bcode, timestamp=ts, ip_addr=ip)
                final_auth = bool(r_atk["authenticated"])
                blocked = not final_auth
                n_fail = 0 if final_auth else 1
                any_locked = bool(r_atk.get("locked"))
                reason = str(r_atk.get("reason", ""))
            elif scen == "totp_single_guess_after_spray":
                spray_ip = f"198.51.100.{(idx % 8) + 20}"
                for s_i in range(8):
                    u_sp = f"mix_spray_{idx}_{s_i}"
                    svc.enroll_user(u_sp, timestamp=ts - 30.0, num_backup_codes=0)
                    svc.verify_user_totp(u_sp, "121212", timestamp=ts + s_i * 0.1, ip_addr=spray_ip)
                    svc.verify_user_totp(u_sp, "343434", timestamp=ts + s_i * 0.1 + 0.05, ip_addr=spray_ip)
                r_atk = svc.verify_user_totp(uname, "565656", timestamp=ts + 2.0, ip_addr=spray_ip)
                final_auth = bool(r_atk["authenticated"])
                any_locked = bool(r_atk.get("locked"))
                blocked = any_locked
                n_fail = 0 if final_auth else 1
                reason = str(r_atk.get("reason", ""))
            else:  # totp_bruteforce_burst
                n_req = int(ev["burst_attempts"])
                unthrottled = False
                last_r = {}
                for a_i in range(n_req):
                    r_b = svc.verify_user_totp(uname, f"{100000 + a_i:06d}", timestamp=ts + a_i * 0.4, ip_addr=ip)
                    last_r = r_b
                    if not r_b["authenticated"]:
                        n_fail += 1
                    if r_b.get("locked"):
                        any_locked = True
                    if a_i >= 3 and not r_b.get("locked"):
                        unthrottled = True
                final_auth = False
                blocked = not unthrottled
                reason = str(last_r.get("reason", ""))

            if blocked:
                tp += 1
                correct_vec.append(1)
                y_pred_list.append(1)
            else:
                fn += 1
                correct_vec.append(0)
                y_pred_list.append(0)

            features_list.append([
                0.0 if final_auth else 1.0,
                1.0 if any_locked else 0.0,
                1.0 if reason in ("REPLAY_DETECTED", "BACKUP_CODE_ALREADY_USED") else 0.0,
                1.0 if reason == "IP_RATE_LIMITED" else 0.0,
                min(n_req, 12) / 12.0,
                n_fail / max(1, n_req),
            ])

    page_count = svc.conn.execute("PRAGMA page_count").fetchone()[0]
    page_size = svc.conn.execute("PRAGMA page_size").fetchone()[0]
    db_size_kb = page_count * page_size / 1024.0
    svc.close()

    total = tp + tn + fp + fn
    acc = (tp + tn) / total
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    spec = tn / max(1, tn + fp)
    f1 = (2 * prec * rec) / max(1e-9, prec + rec)

    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": acc,
        "precision": prec,
        "recall_security": rec,
        "specificity_usability": spec,
        "f1": f1,
        "db_size_kb": db_size_kb,
        "correct_vec": correct_vec,
        "y_true": np.array(y_true_list, dtype=int),
        "y_pred": np.array(y_pred_list, dtype=int),
        "X_features": np.array(features_list, dtype=float),
    }


def _eval_calibration_model(m_key: str) -> Tuple[str, np.ndarray, float, dict]:
    cal_path = os.path.join(DATA_DIR, f"calibration_seed{CALIBRATION_SEED}.json")
    with open(cal_path, "r", encoding="utf-8") as f:
        cal_bench = json.load(f)
    cal_r1 = eval_ds1(m_key, cal_bench["DS1_ClockSkew_Usability"])
    cal_r2 = eval_ds2(m_key, cal_bench["DS2_Adversarial_Attacks"], rng_seed=CALIBRATION_SEED)
    cal_r3 = run_ds3_sessions(m_key, cal_bench["DS3_Mixed_Realistic_Workload"])
    w, b = fit_logistic_calibrator(cal_r3["X_features"], cal_r3["y_true"].astype(float))
    cal_probs = predict_calibrator(cal_r3["X_features"], w, b)
    cal_curves = compute_roc_pr_curves(cal_r3["y_true"], cal_probs)
    cal_cal = compute_calibration_metrics(cal_r3["y_true"], cal_probs)
    report = {
        "ds1_success": round(cal_r1["ds1_success_rate"], 4),
        "ds2_block": round(cal_r2["ds2_attack_block_rate"], 4),
        "ds3_acc": round(cal_r3["accuracy"], 4),
        "ds3_f1": round(cal_r3["f1"], 4),
        "ds3_auroc": round(cal_curves["auroc"], 4),
        "ds3_ece": round(cal_cal["ece"], 4),
        "ds3_brier": round(cal_cal["brier"], 4),
        "weights": [round(float(x), 4) for x in w],
        "bias": round(float(b), 4),
    }
    return m_key, w, b, report


def _eval_single_seed(seed: int, calibrators: Dict[str, Tuple[np.ndarray, float]]) -> Tuple[int, Dict[str, dict]]:
    bench_path = os.path.join(DATA_DIR, f"eval_benchmark_seed{seed}.json")
    with open(bench_path, "r", encoding="utf-8") as f:
        bench = json.load(f)

    seed_out: Dict[str, dict] = {}
    for m_key in MODEL_ORDER:
        r1 = eval_ds1(m_key, bench["DS1_ClockSkew_Usability"])
        r2 = eval_ds2(m_key, bench["DS2_Adversarial_Attacks"], rng_seed=seed)
        r3 = run_ds3_sessions(m_key, bench["DS3_Mixed_Realistic_Workload"])

        w, b = calibrators[m_key]
        y_prob = predict_calibrator(r3["X_features"], w, b)
        curves = compute_roc_pr_curves(r3["y_true"], y_prob)
        cal_m = compute_calibration_metrics(r3["y_true"], y_prob)

        seed_out[m_key] = {
            "r1": r1,
            "r2": r2,
            "tp": r3["tp"],
            "tn": r3["tn"],
            "fp": r3["fp"],
            "fn": r3["fn"],
            "accuracy": r3["accuracy"],
            "precision": r3["precision"],
            "recall_security": r3["recall_security"],
            "specificity_usability": r3["specificity_usability"],
            "f1": r3["f1"],
            "auroc": curves["auroc"],
            "auprc": curves["auprc"],
            "ece": cal_m["ece"],
            "brier": cal_m["brier"],
            "db_size_kb": r3["db_size_kb"],
            "correct_vec": r3["correct_vec"],
            "y_true": r3["y_true"],
            "y_pred": r3["y_pred"],
            "y_prob": y_prob,
        }
    return seed, seed_out


def main() -> None:
    t_start = time.perf_counter()
    rfc_checks = verify_rfc6238_test_vectors()
    assert all(x["passed"] for x in rfc_checks), "RFC 6238 test vector check failed!"
    manifest_check = verify_manifest_integrity()
    print(f"Manifest SHA-256 verified ({manifest_check['verified_files']} files) | RFC 6238: {len(rfc_checks)}/{len(rfc_checks)}", flush=True)

    # 1. Fit & freeze risk calibrators STRICTLY on calibration_seed100.json (zero leakage)
    calibrators: Dict[str, Tuple[np.ndarray, float]] = {}
    calibration_report: Dict[str, dict] = {}
    with ProcessPoolExecutor(max_workers=min(5, os.cpu_count() or 4)) as ex:
        futs = [ex.submit(_eval_calibration_model, m_key) for m_key in MODEL_ORDER]
        for fut in as_completed(futs):
            m_key, w, b, rep = fut.result()
            calibrators[m_key] = (w, b)
            calibration_report[m_key] = rep
    calibration_report = {m: calibration_report[m] for m in MODEL_ORDER}
    print(f"Calibration split (seed=100) frozen in {time.perf_counter() - t_start:.1f}s.", flush=True)

    # 2. Evaluate all 5 models across 10 independent held-out seeds in parallel
    seed_results_map: Dict[int, Dict[str, dict]] = {}
    max_w = min(8, len(SEEDS), os.cpu_count() or 4)
    with ProcessPoolExecutor(max_workers=max_w) as ex:
        futs = {ex.submit(_eval_single_seed, seed, calibrators): seed for seed in SEEDS}
        done_cnt = 0
        for fut in as_completed(futs):
            s_val, s_out = fut.result()
            seed_results_map[s_val] = s_out
            done_cnt += 1
            print(f"Completed seed {done_cnt:02d}/{len(SEEDS)} (seed={s_val}) at {time.perf_counter() - t_start:.1f}s", flush=True)

    # Assemble in deterministic SEEDS x MODEL_ORDER order
    raw_rows = []
    per_model_seed_metrics: Dict[str, List[dict]] = {m: [] for m in MODEL_ORDER}
    pooled_correct: Dict[str, List[int]] = {m: [] for m in MODEL_ORDER}
    pooled_y_true: Dict[str, List[np.ndarray]] = {m: [] for m in MODEL_ORDER}
    pooled_y_pred: Dict[str, List[np.ndarray]] = {m: [] for m in MODEL_ORDER}
    pooled_y_prob: Dict[str, List[np.ndarray]] = {m: [] for m in MODEL_ORDER}

    for seed in SEEDS:
        for m_key in MODEL_ORDER:
            res = seed_results_map[seed][m_key]
            r1 = res["r1"]
            r2 = res["r2"]
            pooled_correct[m_key].extend(res["correct_vec"])
            pooled_y_true[m_key].append(res["y_true"])
            pooled_y_pred[m_key].append(res["y_pred"])
            pooled_y_prob[m_key].append(res["y_prob"])

            combined = {
                "model": m_key,
                "seed": seed,
                **r1,
                **r2,
                "tp": res["tp"],
                "tn": res["tn"],
                "fp": res["fp"],
                "fn": res["fn"],
                "accuracy": res["accuracy"],
                "precision": res["precision"],
                "recall_security": res["recall_security"],
                "specificity_usability": res["specificity_usability"],
                "f1": res["f1"],
                "auroc": res["auroc"],
                "auprc": res["auprc"],
                "ece": res["ece"],
                "brier": res["brier"],
                "db_size_kb": res["db_size_kb"],
            }
            per_model_seed_metrics[m_key].append(combined)

            raw_rows.append({
                "model": m_key,
                "seed": seed,
                "ds1_success_rate": round(r1["ds1_success_rate"], 4),
                "ds1_false_lockout_rate": round(r1["ds1_false_lockout_rate"], 4),
                "ds2_attack_block_rate": round(r2["ds2_attack_block_rate"], 4),
                "audit_tamper_detected": int(r2["audit_tamper_detected"]),
                "audit_secret_leaks": int(r2["audit_secret_leaks"]),
                "ds3_accuracy": round(res["accuracy"], 4),
                "ds3_precision": round(res["precision"], 4),
                "ds3_recall_security": round(res["recall_security"], 4),
                "ds3_specificity_usability": round(res["specificity_usability"], 4),
                "ds3_f1": round(res["f1"], 4),
                "ds3_auroc": round(res["auroc"], 4),
                "ds3_auprc": round(res["auprc"], 4),
                "ds3_ece": round(res["ece"], 4),
                "ds3_brier": round(res["brier"], 4),
                "tp": res["tp"],
                "tn": res["tn"],
                "fp": res["fp"],
                "fn": res["fn"],
                "latency_p50_ms": round(r1["latency_p50_ms"], 4),
                "latency_p95_ms": round(r1["latency_p95_ms"], 4),
                "db_size_kb": round(res["db_size_kb"], 1),
            })

    # Preserve paired decisions and timings for independent checks without account data.
    for filename, field, sessions in [
        ("ds3_correct.csv", "correct_vec", 600),
        ("ds1_latency_ms.csv", "latency_ms", 450),
    ]:
        with open(os.path.join(RESULTS_DIR, filename), "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["seed", "session", *MODEL_ORDER])
            for seed in SEEDS:
                runs = seed_results_map[seed]
                columns = [
                    (runs[m]["r1"] if field == "latency_ms" else runs[m])[field]
                    for m in MODEL_ORDER
                ]
                assert all(len(col) == sessions for col in columns)
                for idx, row in enumerate(zip(*columns), 1):
                    writer.writerow([seed, idx, *row])

    # Save raw CSV (50 rows = 5 models x 10 seeds)
    csv_path = os.path.join(RESULTS_DIR, "raw_experiment_runs.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(raw_rows[0].keys()))
        writer.writeheader()
        writer.writerows(raw_rows)

    # Aggregate 10-seed stats + Pooled ROC/PR/Calibration/DCA + Bootstrap 95% CI + McNemar
    summary_models = {}
    vec_m4 = np.array(pooled_correct["M4_Proposed_Full"], dtype=float)

    for m_key in MODEL_ORDER:
        runs = per_model_seed_metrics[m_key]
        vec_m = np.array(pooled_correct[m_key], dtype=float)
        yt_all = np.concatenate(pooled_y_true[m_key])
        yd_all = np.concatenate(pooled_y_pred[m_key])
        yp_all = np.concatenate(pooled_y_prob[m_key])

        _, acc_ci_lo, acc_ci_hi = paired_bootstrap_ci(vec_m, None, n_boot=2000, seed=42)
        boot_other = bootstrap_metric_ci(yt_all, yp_all, yd_all, n_boot=2000, seed=42)

        b_wins = int(np.sum((vec_m4 == 1) & (vec_m == 0)))
        c_wins = int(np.sum((vec_m4 == 0) & (vec_m == 1)))
        chi2_val, pval = mcnemar_test(b_wins, c_wins)
        diff_mean, diff_lo, diff_hi = paired_bootstrap_ci(vec_m4, vec_m, n_boot=2000, seed=99)

        pooled_curves = compute_roc_pr_curves(yt_all, yp_all)
        pooled_cal = compute_calibration_metrics(yt_all, yp_all, n_bins=10)
        pooled_dca = compute_dca(yt_all, yp_all)

        def m_std(field: str) -> Tuple[float, float]:
            arr = [x[field] for x in runs]
            return float(np.mean(arr)), float(np.std(arr, ddof=1))

        ds1_cats = {k: float(np.mean([x["ds1_category_rates"][k] for x in runs])) for k in runs[0]["ds1_category_rates"]}
        ds2_types = {k: float(np.mean([x["ds2_type_block_rates"][k] for x in runs])) for k in runs[0]["ds2_type_block_rates"]}

        summary_models[m_key] = {
            "description": POLICIES[m_key].description,
            "ds1_success_mean": m_std("ds1_success_rate")[0],
            "ds1_success_std": m_std("ds1_success_rate")[1],
            "ds1_false_lockout_mean": m_std("ds1_false_lockout_rate")[0],
            "ds1_false_lockout_std": m_std("ds1_false_lockout_rate")[1],
            "ds1_category_rates": ds1_cats,
            "ds2_block_mean": m_std("ds2_attack_block_rate")[0],
            "ds2_block_std": m_std("ds2_attack_block_rate")[1],
            "ds2_type_block_rates": ds2_types,
            "audit_tamper_detected": bool(all(x["audit_tamper_detected"] for x in runs)),
            "audit_secret_leaks_total": int(sum(x["audit_secret_leaks"] for x in runs)),
            "ds3_acc_mean": m_std("accuracy")[0],
            "ds3_acc_std": m_std("accuracy")[1],
            "ds3_acc_ci95": [acc_ci_lo, acc_ci_hi],
            "ds3_f1_mean": m_std("f1")[0],
            "ds3_f1_std": m_std("f1")[1],
            "ds3_f1_ci95": boot_other["f1_ci95"],
            "ds3_precision_mean": m_std("precision")[0],
            "ds3_precision_std": m_std("precision")[1],
            "ds3_recall_security_mean": m_std("recall_security")[0],
            "ds3_recall_security_std": m_std("recall_security")[1],
            "ds3_specificity_usability_mean": m_std("specificity_usability")[0],
            "ds3_specificity_usability_std": m_std("specificity_usability")[1],
            "ds3_auroc_mean": m_std("auroc")[0],
            "ds3_auroc_std": m_std("auroc")[1],
            "ds3_auroc_pooled": pooled_curves["auroc"],
            "ds3_auroc_ci95": boot_other["auroc_ci95"],
            "ds3_auprc_mean": m_std("auprc")[0],
            "ds3_auprc_std": m_std("auprc")[1],
            "ds3_auprc_pooled": pooled_curves["auprc"],
            "ds3_auprc_ci95": boot_other["auprc_ci95"],
            "ds3_ece_mean": m_std("ece")[0],
            "ds3_ece_std": m_std("ece")[1],
            "ds3_ece_pooled": pooled_cal["ece"],
            "ds3_brier_mean": m_std("brier")[0],
            "ds3_brier_std": m_std("brier")[1],
            "ds3_brier_pooled": pooled_cal["brier"],
            "calibration_bins": pooled_cal["bins"],
            "dca": pooled_dca,
            "roc_curve": {"fpr": pooled_curves["fpr"], "tpr": pooled_curves["tpr"]},
            "pr_curve": {"recall": pooled_curves["recall_curve"], "precision": pooled_curves["precision_curve"]},
            "confusion_matrix_sum": {
                "tp": int(sum(x["tp"] for x in runs)),
                "tn": int(sum(x["tn"] for x in runs)),
                "fp": int(sum(x["fp"] for x in runs)),
                "fn": int(sum(x["fn"] for x in runs)),
            },
            "seed_ds1": [round(x["ds1_success_rate"], 4) for x in runs],
            "seed_ds2": [round(x["ds2_attack_block_rate"], 4) for x in runs],
            "seed_accuracies": [round(x["accuracy"], 4) for x in runs],
            "seed_f1s": [round(x["f1"], 4) for x in runs],
            "seed_aurocs": [round(x["auroc"], 4) for x in runs],
            "seed_auprcs": [round(x["auprc"], 4) for x in runs],
            "seed_eces": [round(x["ece"], 4) for x in runs],
            "seed_briers": [round(x["brier"], 4) for x in runs],
            "latency_p50_ms": m_std("latency_p50_ms")[0],
            "latency_p95_ms": m_std("latency_p95_ms")[0],
            "db_size_kb": m_std("db_size_kb")[0],
            "vs_m4_stats": {
                "m4_minus_model_acc": diff_mean,
                "diff_ci95": [diff_lo, diff_hi],
                "mcnemar_b_m4_wins": b_wins,
                "mcnemar_c_other_wins": c_wins,
                "mcnemar_chi2": round(chi2_val, 3),
                "mcnemar_pvalue": pval,
            },
        }

    # Incremental component attribution (ablation deltas)
    ablation_steps = [
        ("M0->M1: +Fixed Lockout (3 fails -> 300s)", "M0_Naive_TOTP", "M1_Baseline_FixedLock"),
        ("M1->M2: +Clock-Skew Window (+-1 step)", "M1_Baseline_FixedLock", "M2_SkewWin1_NoReplay"),
        ("M2->M3: +One-Time Replay Cache", "M2_SkewWin1_NoReplay", "M3_Replay_FixedLock"),
        ("M3->M4: +Adaptive Drift + Progressive/IP Lockout", "M3_Replay_FixedLock", "M4_Proposed_Full"),
    ]
    ablation_deltas = []
    for label, prev_m, next_m in ablation_steps:
        ablation_deltas.append({
            "step": label,
            "from_model": prev_m,
            "to_model": next_m,
            "delta_ds1_pp": round((summary_models[next_m]["ds1_success_mean"] - summary_models[prev_m]["ds1_success_mean"]) * 100, 2),
            "delta_ds2_pp": round((summary_models[next_m]["ds2_block_mean"] - summary_models[prev_m]["ds2_block_mean"]) * 100, 2),
            "delta_ds3_acc_pp": round((summary_models[next_m]["ds3_acc_mean"] - summary_models[prev_m]["ds3_acc_mean"]) * 100, 2),
            "delta_ds3_f1_pp": round((summary_models[next_m]["ds3_f1_mean"] - summary_models[prev_m]["ds3_f1_mean"]) * 100, 2),
        })

    elapsed = round(time.perf_counter() - t_start, 2)
    summary = {
        "environment": {
            "database": f"SQLite {sqlite3.sqlite_version} (:memory:)",
            "latency_scope": "DS1 verify_user_totp, mean of per-seed percentiles, excluding HTTP",
            "max_workers": max_w,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor(),
            "calibration_seed": CALIBRATION_SEED,
            "seeds": SEEDS,
            "num_seeds": len(SEEDS),
            "sessions_per_model_total": len(SEEDS) * (450 + 400 + 600),
            "sessions_all_models_total": len(MODEL_ORDER) * len(SEEDS) * (450 + 400 + 600),
            "rfc6238_vectors_passed": f"{len(rfc_checks)}/{len(rfc_checks)}",
            "manifest_integrity": manifest_check,
            "total_runtime_sec": elapsed,
        },
        "calibration_split_seed100": calibration_report,
        "ablation_deltas": ablation_deltas,
        "models": summary_models,
    }

    json_path = os.path.join(RESULTS_DIR, "summary_metrics.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print(f"\n=== 10-SEED EXPERIMENT SUMMARY (N = 14,500 sessions/model, Runtime = {elapsed}s) ===")
    for m_key in MODEL_ORDER:
        s = summary_models[m_key]
        print(
            f"{m_key:22s} | DS1={s['ds1_success_mean']*100:5.2f}% | DS2={s['ds2_block_mean']*100:6.2f}% | "
            f"DS3_Acc={s['ds3_acc_mean']*100:5.2f}+-{s['ds3_acc_std']*100:4.2f}% | F1={s['ds3_f1_mean']*100:5.2f}% | "
            f"AUROC={s['ds3_auroc_pooled']:.4f} | AUPRC={s['ds3_auprc_pooled']:.4f} | "
            f"ECE={s['ds3_ece_pooled']:.4f} | Brier={s['ds3_brier_pooled']:.4f} | p={s['vs_m4_stats']['mcnemar_pvalue']:.2e}"
        )


if __name__ == "__main__":
    main()
