"""Train the XGBoost intrusion classifier on the prepared CICIDS2017 split."""
from __future__ import annotations

import json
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
    confusion_matrix,
    f1_score,
    fbeta_score,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold
from xgboost import XGBClassifier

BASE = Path(__file__).resolve().parent
ART = BASE / "artifacts"

CLASSES = ["Normal", "DoS", "Probe", "R2L", "U2R"]
SAFETY_FLOOR_THRESHOLDS = {
    "Normal": 0.50,
    "DoS": 0.85,
    "Probe": 0.80,
    "R2L": 0.75,
    "U2R": 0.85,
}


def class_weights(y: np.ndarray, k: int) -> np.ndarray:
    counts = np.bincount(y, minlength=k).astype(np.float64)
    w = np.sqrt(len(y) / (k * np.maximum(counts, 1)))
    w = np.clip(w, 0.3, 40.0)
    return w[y]


def calibrate_thresholds(proba_val: np.ndarray, y_val: np.ndarray) -> dict[str, float]:
    """Calibrate per-class confidence thresholds on validation set using F0.5 (precision-biased)."""
    thresholds: dict[str, float] = {"Normal": SAFETY_FLOOR_THRESHOLDS["Normal"]}
    grid = np.linspace(0.50, 0.95, 46)
    for idx, cls in enumerate(CLASSES[1:], start=1):
        y_true = (y_val == idx).astype(int)
        floor = SAFETY_FLOOR_THRESHOLDS[cls]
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


def evaluate_u2r_cv(
    X_all: np.ndarray,
    y_all: np.ndarray,
    k: int,
    seed: int = 42,
) -> dict:
    """Evaluate rare class U2R across all 57 samples via 5-fold Stratified CV on a compact stratified subset."""
    u2r_id = CLASSES.index("U2R")
    rng = np.random.default_rng(seed)
    keep_idx: list[np.ndarray] = []
    # Keep 100% of U2R and up to 8,000 per other class for fast, representative 5-fold evaluation
    for cls_id in range(k):
        cls_indices = np.flatnonzero(y_all == cls_id)
        if cls_id != u2r_id and len(cls_indices) > 8_000:
            cls_indices = rng.choice(cls_indices, size=8_000, replace=False)
        keep_idx.append(cls_indices)
    sub_idx = np.concatenate(keep_idx)
    X_sub, y_sub = X_all[sub_idx], y_all[sub_idx]

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    oof_pred = np.zeros_like(y_sub)
    for tr_idx, te_idx in skf.split(X_sub, y_sub):
        cv_model = XGBClassifier(
            objective="multi:softprob",
            num_class=k,
            n_estimators=180,
            max_depth=6,
            learning_rate=0.10,
            subsample=0.9,
            colsample_bytree=0.85,
            min_child_weight=2,
            reg_lambda=1.0,
            tree_method="hist",
            n_jobs=-1,
            random_state=seed,
            eval_metric="mlogloss",
        )
        cv_model.fit(
            X_sub[tr_idx],
            y_sub[tr_idx],
            sample_weight=class_weights(y_sub[tr_idx], k),
            verbose=False,
        )
        oof_pred[te_idx] = cv_model.predict(X_sub[te_idx])

    p, r, f, sup = precision_recall_fscore_support(
        (y_sub == u2r_id).astype(int),
        (oof_pred == u2r_id).astype(int),
        labels=[1],
        zero_division=0,
    )
    return {
        "folds": 5,
        "precision": round(float(p[0]), 4),
        "recall": round(float(r[0]), 4),
        "f1": round(float(f[0]), 4),
        "support": int(sup[0]),
        "auto_mitigation": False,
        "note": "Évaluation 5-fold sur les 57 flux U2R complets ; remédiation auto désactivée (validation humaine requise).",
    }


def main() -> None:
    meta = json.loads((ART / "meta.json").read_text(encoding="utf-8"))
    data = np.load(ART / "dataset.npz")
    Xtr, ytr = data["X_train"], data["y_train"]
    Xva, yva = data["X_val"], data["y_val"]
    Xte, yte = data["X_test"], data["y_test"]
    features = meta["features"]
    k = len(CLASSES)

    print(f"Train {Xtr.shape} | Val {Xva.shape} | Test {Xte.shape} | {len(features)} features")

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
        Xtr, ytr,
        sample_weight=class_weights(ytr, k),
        eval_set=[(Xva, yva)],
        verbose=False,
    )
    duration = time.time() - t0

    proba_val = model.predict_proba(Xva)
    thresholds = calibrate_thresholds(proba_val, yva)

    # Stage 2 unsupervised zero-day anomaly detector trained strictly on Normal flows
    rng_iso = np.random.default_rng(42)
    norm_tr_idx = np.flatnonzero(ytr == 0)
    if len(norm_tr_idx) > 60_000:
        norm_tr_idx = rng_iso.choice(norm_tr_idx, size=60_000, replace=False)
    iso_model = IsolationForest(
        n_estimators=150,
        max_samples=min(2048, len(norm_tr_idx)),
        contamination=0.005,
        n_jobs=-1,
        random_state=42,
    )
    iso_model.fit(Xtr[norm_tr_idx])
    norm_val_scores = iso_model.decision_function(Xva[yva == 0])
    anomaly_threshold = round(float(np.percentile(norm_val_scores, 0.25)) - 0.02, 4)

    X_all = np.vstack([Xtr, Xva, Xte])
    y_all = np.concatenate([ytr, yva, yte])
    u2r_cv = evaluate_u2r_cv(X_all, y_all, k)

    proba = model.predict_proba(Xte)
    pred = proba.argmax(axis=1)

    report = classification_report(
        yte, pred, labels=list(range(k)), target_names=CLASSES,
        output_dict=True, zero_division=0,
    )

    y_bin = (yte > 0).astype(int)
    attack_score = 1.0 - proba[:, 0]
    p, r, f, _ = precision_recall_fscore_support(y_bin, (pred > 0).astype(int), zero_division=0)
    binary = {
        "precision": round(float(p[1]), 4),
        "recall": round(float(r[1]), 4),
        "f1": round(float(f[1]), 4),
        "roc_auc": round(float(roc_auc_score(y_bin, attack_score)), 4),
        "attack_support": int(y_bin.sum()),
    }

    per_class = {
        c: {
            "precision": round(report[c]["precision"], 4),
            "recall": round(report[c]["recall"], 4),
            "f1": round(report[c]["f1-score"], 4),
            "support": int(report[c]["support"]),
        }
        for c in CLASSES
    }

    cm = confusion_matrix(yte, pred, labels=list(range(k))).tolist()

    booster = model.get_booster()
    gain = booster.get_score(importance_type="gain")
    # booster feature names are f0, f1... when fitted from numpy
    top_gain = sorted(
        (
            {"feature": features[int(name[1:])] if name.startswith("f") and name[1:].isdigit() else name,
             "gain": round(float(v), 2)}
            for name, v in gain.items()
        ),
        key=lambda d: d["gain"], reverse=True,
    )[:15]

    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "duration_s": round(duration, 1),
        "rows": {"train": int(len(ytr)), "val": int(len(yva)), "test": int(len(yte))},
        "features": len(features),
        "params": {kk: vv for kk, vv in params.items()},
        "best_iteration": int(getattr(model, "best_iteration", -1)),
        "accuracy": round(float(accuracy_score(yte, pred)), 4),
        "balanced_accuracy": round(float(balanced_accuracy_score(yte, pred)), 4),
        "f1_macro": round(float(f1_score(yte, pred, average="macro", zero_division=0)), 4),
        "f1_weighted": round(float(f1_score(yte, pred, average="weighted", zero_division=0)), 4),
        "per_class": per_class,
        "u2r_cv_5fold": u2r_cv,
        "thresholds": thresholds,
        "anomaly_threshold": anomaly_threshold,
        "binary_attack": binary,
        "confusion_matrix": cm,
        "top_features_gain": top_gain,
        "classes": CLASSES,
    }

    joblib.dump(model, ART / "model.joblib")
    joblib.dump(iso_model, ART / "anomaly_model.joblib")
    (ART / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (ART / "model_meta.json").write_text(
        json.dumps(
            {
                "trained_at": metrics["trained_at"],
                "features": features,
                "classes": CLASSES,
                "thresholds": thresholds,
                "anomaly_threshold": anomaly_threshold,
                "has_anomaly_model": True,
                "best_iteration": metrics["best_iteration"],
                "xgboost_version": __import__("xgboost").__version__,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    print(f"\nTrained in {duration:.1f}s | best_iteration={metrics['best_iteration']}")
    print(f"accuracy={metrics['accuracy']:.3f} balanced={metrics['balanced_accuracy']:.3f} "
          f"f1_macro={metrics['f1_macro']:.3f} f1_weighted={metrics['f1_weighted']:.3f}")
    print(f"attack detection: precision={binary['precision']:.3f} recall={binary['recall']:.3f} "
          f"f1={binary['f1']:.3f} roc_auc={binary['roc_auc']:.3f}")
    print(f"calibrated thresholds: {thresholds}")
    print(f"U2R 5-fold CV (n={u2r_cv['support']}): P={u2r_cv['precision']:.3f} "
          f"R={u2r_cv['recall']:.3f} F1={u2r_cv['f1']:.3f}")
    print("\nPer class:")
    for c in CLASSES:
        m = per_class[c]
        print(f"  {c:7s} P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} n={m['support']}")
    print("\nTop gain features:")
    for d in top_gain[:10]:
        print(f"  {d['feature']:30s} {d['gain']}")
    print(f"\nSaved {ART / 'model.joblib'}")


if __name__ == "__main__":
    main()
