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
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    f1_score,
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


def retrain(
    X_baseline: np.ndarray,
    feature_names: list[str],
    keep_attacks: bool = True,
) -> None:
    """Retrain XGBoost with real Normal baseline + optional CICIDS2017 attacks."""

    # Load original CICIDS2017 dataset for attack classes
    data = np.load(ART / "dataset.npz")
    X_orig_train = data["X_train"]
    y_orig_train = data["y_train"]
    X_orig_val = data["X_val"]
    y_orig_val = data["y_val"]
    X_orig_test = data["X_test"]
    y_orig_test = data["y_test"]

    # Baseline flows are labeled Normal (class 0)
    y_baseline = np.zeros(len(X_baseline), dtype=np.int64)

    if keep_attacks:
        # Replace original Normal with real baseline, keep CICIDS2017 attacks
        attack_mask_train = y_orig_train > 0
        attack_mask_val = y_orig_val > 0
        attack_mask_test = y_orig_test > 0

        # Split baseline into train/val/test (70/15/15)
        X_b_train, X_b_rest, y_b_train, y_b_rest = train_test_split(
            X_baseline, y_baseline, test_size=0.30, random_state=42,
        )
        X_b_val, X_b_test, y_b_val, y_b_test = train_test_split(
            X_b_rest, y_b_rest, test_size=0.50, random_state=42,
        )

        X_train = np.vstack([X_b_train, X_orig_train[attack_mask_train]])
        y_train = np.concatenate([y_b_train, y_orig_train[attack_mask_train]])
        X_val = np.vstack([X_b_val, X_orig_val[attack_mask_val]])
        y_val = np.concatenate([y_b_val, y_orig_val[attack_mask_val]])
        X_test = np.vstack([X_b_test, X_orig_test[attack_mask_test]])
        y_test = np.concatenate([y_b_test, y_orig_test[attack_mask_test]])

        print(f"[+] Dataset hybride : {len(X_train)} train, {len(X_val)} val, {len(X_test)} test")
        print(f"    Normal réel: {int(y_b_train.sum() == 0) * len(y_b_train)} | "
              f"Attaques CICIDS: {int(attack_mask_train.sum())}")
    else:
        # Train only on baseline (anomaly detection mode — not recommended)
        X_train, X_rest, y_train, y_rest = train_test_split(
            X_baseline, y_baseline, test_size=0.30, random_state=42,
        )
        X_val, X_test, y_val, y_test = train_test_split(
            X_rest, y_rest, test_size=0.50, random_state=42,
        )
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

    t0 = time.time()
    model.fit(
        X_train, y_train,
        sample_weight=class_weights(y_train, k),
        eval_set=[(X_val, y_val)],
        verbose=False,
    )
    duration = time.time() - t0
    print(f"[+] Entraînement terminé en {duration:.1f}s (best iteration: {model.best_iteration})")

    # Evaluate
    proba = model.predict_proba(X_test)
    pred = proba.argmax(axis=1)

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

    # Save retrained model
    backup_suffix = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    old_model = ART / "model.joblib"
    if old_model.exists():
        backup = ART / f"model_backup_{backup_suffix}.joblib"
        old_model.rename(backup)
        print(f"\n[+] Ancien modèle sauvegardé → {backup.name}")

    joblib.dump(model, ART / "model.joblib")
    print(f"[+] Nouveau modèle sauvegardé → model.joblib")

    # Save new dataset
    old_ds = ART / "dataset.npz"
    if old_ds.exists():
        backup_ds = ART / f"dataset_backup_{backup_suffix}.npz"
        old_ds.rename(backup_ds)

    np.savez_compressed(
        ART / "dataset.npz",
        X_train=X_train, y_train=y_train,
        X_val=X_val, y_val=y_val,
        X_test=X_test, y_test=y_test,
    )
    print(f"[+] Nouveau dataset sauvegardé → dataset.npz")

    # Save metrics
    metrics = {
        "retrained_at": datetime.now(timezone.utc).isoformat(),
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
        "thresholds": DEFAULT_THRESHOLDS,
    }
    (ART / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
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

