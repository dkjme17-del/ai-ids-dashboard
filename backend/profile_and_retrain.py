"""Phase 2 — Profile captured real flows and retrain the XGBoost model.

Reads the flows exported from Phase 1 (JSON from /api/pcap/export or from
live_sniff captures), builds a mixed dataset (real Normal baseline + CICIDS2017
attacks), and retrains XGBoost with calibrated confidence thresholds.

Usage:
    # From exported JSON (produced by the "Export" button or /api/pcap/export):
    python profile_and_retrain.py --baseline captured_flows_*.json

    # Combine with existing CICIDS2017 attacks for a hybrid model:
    python profile_and_retrain.py --baseline captured_flows_*.json --keep-attacks

    # Dry-run: only compute baseline stats without retraining:
    python profile_and_retrain.py --baseline captured_flows_*.json --stats-only
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    f1_score,
    fbeta_score,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

BASE = Path(__file__).resolve().parent
ART = BASE / "artifacts"

CLASSES = ["Normal", "DoS", "Probe", "R2L", "U2R"]
CLASS_TO_ID = {c: i for i, c in enumerate(CLASSES)}

# ── Confidence thresholds per class (Phase 2 calibration) ────────────────
# Alerts below these thresholds are downgraded to "low confidence" and not
# shown as critical.  Adjust after reviewing false-positive rates on your
# real baseline.
DEFAULT_THRESHOLDS = {
    "Normal": 0.50,
    "DoS": 0.85,
    "Probe": 0.80,
    "R2L": 0.75,
    "U2R": 0.85,
}


def load_baseline(paths: list[Path]) -> tuple[np.ndarray, list[str]]:
    """Load exported flow JSON files, return (X, feature_names)."""
    all_rows: list[dict] = []
    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8"))
        flows = data.get("flows", data) if isinstance(data, dict) else data
        if isinstance(flows, list):
            all_rows.extend(flows)
        else:
            print(f"[!] Format inattendu dans {p.name}, ignoré", file=sys.stderr)

    if not all_rows:
        print("[!] Aucun flux trouvé dans les fichiers fournis.", file=sys.stderr)
        sys.exit(1)

    # Determine feature names from meta.json
    meta = json.loads((ART / "meta.json").read_text(encoding="utf-8"))
    feature_names: list[str] = meta["features"]

    X = np.array(
        [[float(row.get(f, 0.0)) for f in feature_names] for row in all_rows],
        dtype=np.float32,
    )
    X[~np.isfinite(X)] = 0.0

    print(f"[+] Baseline chargée : {X.shape[0]} flux, {X.shape[1]} features.")
    return X, feature_names


def load_analyst_feedback(feature_names: list[str], feedback_path: Path | None = None) -> tuple[np.ndarray, np.ndarray]:
    """Load verified analyst feedback (Active Learning) from JSONL if available."""
    path = feedback_path or (ART / "live-features" / "analyst_feedback.jsonl")
    if not path.is_file():
        return np.empty((0, len(feature_names)), dtype=np.float32), np.empty((0,), dtype=np.int64)

    xs: list[list[float]] = []
    ys: list[int] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            item = json.loads(raw)
        except ValueError:
            continue
        feats = item.get("features")
        verdict = item.get("verdict")
        orig = item.get("original_type", "Normal")
        if not isinstance(feats, dict):
            continue
        if verdict == "false_positive":
            label = 0
        elif verdict == "confirmed_threat" and orig in CLASS_TO_ID and CLASS_TO_ID[orig] > 0:
            label = CLASS_TO_ID[orig]
        else:
            continue
        xs.append([float(feats.get(f, 0.0)) for f in feature_names])
        ys.append(label)

    if not xs:
        return np.empty((0, len(feature_names)), dtype=np.float32), np.empty((0,), dtype=np.int64)
    X_fb = np.array(xs, dtype=np.float32)
    X_fb[~np.isfinite(X_fb)] = 0.0
    y_fb = np.array(ys, dtype=np.int64)
    print(f"[+] Feedback analyste chargé : {len(X_fb)} corrections vérifiées (pondération x8).")
    return X_fb, y_fb


def compute_baseline_stats(X: np.ndarray, feature_names: list[str]) -> dict:
    """Compute per-feature statistics for the real-network baseline."""
    stats = {}
    for i, name in enumerate(feature_names):
        col = X[:, i]
        stats[name] = {
            "mean": round(float(np.mean(col)), 4),
            "std": round(float(np.std(col)), 4),
            "min": round(float(np.min(col)), 4),
            "max": round(float(np.max(col)), 4),
            "median": round(float(np.median(col)), 4),
            "p95": round(float(np.percentile(col, 95)), 4),
            "p99": round(float(np.percentile(col, 99)), 4),
            "zeros_pct": round(float(np.mean(col == 0) * 100), 2),
        }
    return stats


def class_weights(y: np.ndarray, k: int) -> np.ndarray:
    counts = np.bincount(y, minlength=k).astype(np.float64)
    w = np.sqrt(len(y) / (k * np.maximum(counts, 1)))
    w = np.clip(w, 0.3, 40.0)
    return w[y]


def calibrate_thresholds(proba_val: np.ndarray, y_val: np.ndarray) -> dict[str, float]:
    """Calibrate per-class confidence thresholds on validation set using F0.5."""
    thresholds: dict[str, float] = {"Normal": DEFAULT_THRESHOLDS["Normal"]}
    grid = np.linspace(0.50, 0.95, 46)
    for idx, cls in enumerate(CLASSES[1:], start=1):
        y_true = (y_val == idx).astype(int)
        floor = DEFAULT_THRESHOLDS[cls]
        if y_true.sum() == 0:
            thresholds[cls] = floor
            continue
        best_t = floor
        best_score = -1.0
        scores = proba_val[:, idx]
        for t in grid:
            if t < floor:
                continue
            y_hat = (scores >= t).astype(int)
            score = float(fbeta_score(y_true, y_hat, beta=0.5, zero_division=0))
            if score > best_score:
                best_score = score
                best_t = float(t)
        thresholds[cls] = round(best_t, 2)
    return thresholds


def retrain(
    X_baseline: np.ndarray,
    feature_names: list[str],
    keep_attacks: bool = True,
) -> None:
    """Retrain XGBoost with real Normal baseline + CICIDS2017 general Normal & attacks."""

    # Close NpzFile explicitly so Windows releases any file lock on dataset.npz
    with np.load(ART / "dataset.npz") as data:
        X_orig_train = data["X_train"].copy()
        y_orig_train = data["y_train"].copy()
        X_orig_val = data["X_val"].copy()
        y_orig_val = data["y_val"].copy()
        X_orig_test = data["X_test"].copy()
        y_orig_test = data["y_test"].copy()

    # Baseline flows are labeled Normal (class 0)
    y_baseline = np.zeros(len(X_baseline), dtype=np.int64)
    rng = np.random.default_rng(42)

    if keep_attacks:
        # Split real baseline into train/val/test (70/15/15)
        X_b_train, X_b_rest, y_b_train, y_b_rest = train_test_split(
            X_baseline, y_baseline, test_size=0.30, random_state=42,
        )
        X_b_val, X_b_test, y_b_val, y_b_test = train_test_split(
            X_b_rest, y_b_rest, test_size=0.50, random_state=42,
        )

        # Keep CICIDS2017 attacks + a diverse sample of CICIDS2017 Normal so unseen benign protocols stay recognized
        def _blend(X_b, y_b, X_o, y_o, max_orig_normal: int):
            atk_idx = np.flatnonzero(y_o > 0)
            norm_idx = np.flatnonzero(y_o == 0)
            if len(norm_idx) > max_orig_normal:
                norm_idx = rng.choice(norm_idx, size=max_orig_normal, replace=False)
            X_mix = np.vstack([X_b, X_o[norm_idx], X_o[atk_idx]])
            y_mix = np.concatenate([y_b, y_o[norm_idx], y_o[atk_idx]])
            is_real = np.zeros(len(y_mix), dtype=bool)
            is_real[: len(y_b)] = True
            return X_mix, y_mix, is_real

        X_train, y_train, real_mask_train = _blend(X_b_train, y_b_train, X_orig_train, y_orig_train, 50_000)
        X_val, y_val, _ = _blend(X_b_val, y_b_val, X_orig_val, y_orig_val, 10_000)
        X_test, y_test, _ = _blend(X_b_test, y_b_test, X_orig_test, y_orig_test, 10_000)

        print(f"[+] Dataset hybride : {len(X_train)} train, {len(X_val)} val, {len(X_test)} test")
        print(f"    Normal réel (Wi-Fi): {len(y_b_train)} (pondération x4) | "
              f"Attaques CICIDS: {int((y_orig_train > 0).sum())}")
    else:
        X_train, X_rest, y_train, y_rest = train_test_split(
            X_baseline, y_baseline, test_size=0.30, random_state=42,
        )
        X_val, X_test, y_val, y_test = train_test_split(
            X_rest, y_rest, test_size=0.50, random_state=42,
        )
        real_mask_train = np.ones(len(y_train), dtype=bool)
        print(f"[!] Mode baseline-only : {len(X_train)} train (Normal uniquement)")

    k = len(CLASSES)
    params = dict(
        objective="multi:softprob",
        num_class=k,
        n_estimators=300,
        max_depth=7,
        learning_rate=0.10,
        subsample=0.9,
        colsample_bytree=0.85,
        min_child_weight=2,
        reg_lambda=1.0,
        tree_method="hist",
        n_jobs=-1,
        random_state=42,
        eval_metric="mlogloss",
        early_stopping_rounds=30,
    )
    model = XGBClassifier(**params)

    weights = class_weights(y_train, k)
    weights[real_mask_train] *= 4.0

    X_fb, y_fb = load_analyst_feedback(feature_names)
    if len(X_fb) > 0:
        fb_weights = np.full(len(y_fb), float(np.median(weights)) * 8.0, dtype=np.float64)
        X_train = np.vstack([X_train, X_fb])
        y_train = np.concatenate([y_train, y_fb])
        weights = np.concatenate([weights, fb_weights])

    t0 = time.time()
    model.fit(
        X_train, y_train,
        sample_weight=weights,
        eval_set=[(X_val, y_val)],
        verbose=False,
    )
    duration = time.time() - t0
    print(f"[+] Entraînement XGBoost terminé en {duration:.1f}s (best iteration: {model.best_iteration})")

    # Stage 2 unsupervised zero-day detector (IsolationForest) fitted on real Normal baseline
    iso_train = X_baseline
    if len(iso_train) < 2000:
        orig_norm = X_orig_train[y_orig_train == 0][:4000]
        iso_train = np.vstack([iso_train, orig_norm])
    iso_model = IsolationForest(
        n_estimators=150,
        max_samples=min(2048, len(iso_train)),
        contamination=0.005,
        n_jobs=-1,
        random_state=42,
    )
    iso_model.fit(iso_train)
    baseline_iso_scores = iso_model.decision_function(X_baseline)
    anomaly_threshold = round(float(np.percentile(baseline_iso_scores, 0.2)) - 0.03, 4)
    print(f"[+] IsolationForest (anomalies Zero-Day) entraîné | seuil={anomaly_threshold}")

    thresholds = calibrate_thresholds(model.predict_proba(X_val), y_val)
    print(f"[+] Seuils calibrés (F0.5) : {thresholds}")

    # Evaluate
    proba = model.predict_proba(X_test)
    pred = proba.argmax(axis=1)
    real_preds = model.predict_proba(X_baseline)
    real_pred_cls = real_preds.argmax(axis=1)
    real_fp = int((real_pred_cls != 0).sum())
    print(
        f"[+] Vérification sur les {len(X_baseline)} flux Wi-Fi réels : "
        f"{len(X_baseline) - real_fp}/{len(X_baseline)} classés Normal !"
    )

    report = classification_report(
        y_test, pred, labels=list(range(k)), target_names=CLASSES,
        output_dict=True, zero_division=0,
    )

    print("\n[+] Performances sur le jeu de test :")
    for c in CLASSES:
        s = report[c]
        print(f"    {c:8s}  P={s['precision']:.4f}  R={s['recall']:.4f}  F1={s['f1-score']:.4f}  N={int(s['support'])}")

    acc = accuracy_score(y_test, pred)
    bal_acc = balanced_accuracy_score(y_test, pred)
    f1_m = f1_score(y_test, pred, average="macro", zero_division=0)
    print(f"\n    Accuracy={acc:.4f}  Balanced={bal_acc:.4f}  F1-macro={f1_m:.4f}")

    # Save retrained model (copy2 avoids WinError 32 if uvicorn is still running)
    backup_suffix = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    old_model = ART / "model.joblib"
    if old_model.exists():
        backup = ART / f"model_backup_{backup_suffix}.joblib"
        shutil.copy2(old_model, backup)
        print(f"\n[+] Ancien modèle sauvegardé → {backup.name}")

    joblib.dump(model, ART / "model.joblib")
    joblib.dump(iso_model, ART / "anomaly_model.joblib")
    print(f"[+] Nouveaux modèles sauvegardés → model.joblib + anomaly_model.joblib")

    # Save new dataset
    old_ds = ART / "dataset.npz"
    if old_ds.exists():
        backup_ds = ART / f"dataset_backup_{backup_suffix}.npz"
        shutil.copy2(old_ds, backup_ds)

    np.savez_compressed(
        ART / "dataset.npz",
        X_train=X_train, y_train=y_train,
        X_val=X_val, y_val=y_val,
        X_test=X_test, y_test=y_test,
    )
    print(f"[+] Nouveau dataset sauvegardé → dataset.npz")

    retrained_at = datetime.now(timezone.utc).isoformat()
    # Save metrics & model_meta
    metrics = {
        "retrained_at": retrained_at,
        "duration_s": round(duration, 1),
        "baseline_flows": int(len(X_baseline)),
        "hybrid_mode": keep_attacks,
        "rows": {"train": len(X_train), "val": len(X_val), "test": len(X_test)},
        "accuracy": round(acc, 4),
        "balanced_accuracy": round(bal_acc, 4),
        "f1_macro": round(f1_m, 4),
        "per_class": {
            c: {
                "precision": round(report[c]["precision"], 4),
                "recall": round(report[c]["recall"], 4),
                "f1": round(report[c]["f1-score"], 4),
                "support": int(report[c]["support"]),
            }
            for c in CLASSES
        },
        "thresholds": thresholds,
        "anomaly_threshold": anomaly_threshold,
        "analyst_feedback_rows": int(len(X_fb)),
    }
    (ART / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (ART / "model_meta.json").write_text(
        json.dumps(
            {
                "trained_at": retrained_at,
                "features": feature_names,
                "classes": CLASSES,
                "thresholds": thresholds,
                "anomaly_threshold": anomaly_threshold,
                "has_anomaly_model": True,
                "best_iteration": int(getattr(model, "best_iteration", -1)),
                "xgboost_version": __import__("xgboost").__version__,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    print(f"[+] Métriques sauvegardées → metrics.json")
    print(f"\n[✓] Re-training terminé. Redémarrez le backend pour charger le nouveau modèle.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Phase 2 — Profiler le réseau réel et ré-entraîner le modèle XGBoost",
    )
    parser.add_argument(
        "--baseline", nargs="+", required=True,
        help="Fichiers JSON exportés depuis le dashboard (captured_flows_*.json)",
    )
    parser.add_argument(
        "--keep-attacks", action="store_true", default=True,
        help="Conserver les attaques CICIDS2017 et remplacer uniquement le Normal (recommandé)",
    )
    parser.add_argument(
        "--no-attacks", action="store_true",
        help="N'utiliser que le baseline (mode anomaly — non recommandé)",
    )
    parser.add_argument(
        "--stats-only", action="store_true",
        help="Calculer les statistiques du baseline sans ré-entraîner",
    )
    args = parser.parse_args()

    paths = [Path(p) for p in args.baseline]
    missing = [p for p in paths if not p.is_file()]
    if missing:
        print(f"[!] Fichiers introuvables : {', '.join(str(m) for m in missing)}", file=sys.stderr)
        sys.exit(1)

    X_baseline, feature_names = load_baseline(paths)

    # Always compute and save baseline stats
    stats = compute_baseline_stats(X_baseline, feature_names)
    stats_path = ART / "baseline_stats.json"
    stats_path.write_text(json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] Statistiques du baseline sauvegardées → {stats_path.name}")

    # Show top features by variance (most different from zero)
    print("\n[+] Top 10 features par écart-type (signature du réseau réel) :")
    ranked = sorted(stats.items(), key=lambda kv: kv[1]["std"], reverse=True)
    for name, s in ranked[:10]:
        print(f"    {name:40s}  mean={s['mean']:12.2f}  std={s['std']:12.2f}  p99={s['p99']:12.2f}")

    if args.stats_only:
        print("\n[*] Mode --stats-only : pas de ré-entraînement.")
        return

    keep_attacks = not args.no_attacks
    retrain(X_baseline, feature_names, keep_attacks=keep_attacks)


if __name__ == "__main__":
    main()

