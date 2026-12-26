"""Prepare CICIDS2017 for the AI-IDS dashboard.

Reads the 8 CSV files from ../MachineLearningCVE, cleans them, maps the 15
original labels to 5 dashboard classes and writes a stratified train/val/test
split in artifacts/dataset.npz.

Usage:  .venv\\Scripts\\python.exe prepare_data.py
"""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

BASE = Path(__file__).resolve().parent
ROOT = BASE.parent
DATA_DIR = ROOT / "MachineLearningCVE"
ART = BASE / "artifacts"
ART.mkdir(exist_ok=True)

CLASSES = ["Normal", "DoS", "Probe", "R2L", "U2R"]
CLASS_TO_ID = {c: i for i, c in enumerate(CLASSES)}

# Budgets keep training fast while preserving rare classes entirely.
BUDGET = {"Normal": 180_000, "DoS": 80_000, "Probe": 30_000, "R2L": None, "U2R": None}
KNOWN = {"Normal": 2_273_097, "DoS": 380_699, "Probe": 158_930, "R2L": 17_960, "U2R": 57}

SEED = 42


def map_label(raw: str) -> str | None:
    s = str(raw).strip().lower()
    if s == "benign":
        return "Normal"
    if "ddos" in s or "dos " in s or s.startswith("dos") or "heartbleed" in s:
        return "DoS"
    if "portscan" in s:
        return "Probe"
    if "web attack" in s:
        return "U2R" if "sql" in s else "R2L"
    if "patator" in s or s == "bot":
        return "R2L"
    if "infiltration" in s:
        return "U2R"
    return None


def snake(name: str) -> str:
    return re.sub(r"_+", "_", re.sub(r"[^0-9a-zA-Z]+", "_", name)).strip("_").lower()


def main() -> None:
    files = sorted(DATA_DIR.glob("*.csv"))
    if len(files) != 8:
        raise SystemExit(f"Expected 8 CSV files in {DATA_DIR}, found {len(files)}")

    rng = np.random.default_rng(SEED)
    probs = {
        c: (1.0 if BUDGET[c] is None else min(1.0, BUDGET[c] / KNOWN[c]))
        for c in CLASSES
    }
    print("Sampling probabilities:", {c: round(p, 4) for c, p in probs.items()})

    Xs: list[pd.DataFrame] = []
    ys: list[np.ndarray] = []
    kept = Counter()
    dropped_nan = 0

    for path in files:
        df = pd.read_csv(path, encoding="latin-1", low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        if "Label" not in df.columns:
            raise SystemExit(f"No Label column in {path.name}")
        labels = df["Label"].astype(str)
        X = df.drop(columns=["Label"]).apply(pd.to_numeric, errors="coerce").astype("float32")
        del df
        X = X.replace([np.inf, -np.inf], np.nan)
        mask = X.notna().all(axis=1)
        dropped_nan += int((~mask).sum())
        X, labels = X[mask], labels[mask]

        cls = labels.map(map_label)
        mask = cls.notna()
        X, labels, cls = X[mask], labels[mask], cls[mask]

        file_kept = 0
        for c in CLASSES:
            idx = np.flatnonzero(cls.to_numpy() == c)
            if idx.size == 0:
                continue
            if probs[c] < 1.0:
                idx = idx[rng.random(idx.size) < probs[c]]
            if idx.size:
                Xs.append(X.iloc[idx])
                ys.append(np.full(idx.size, CLASS_TO_ID[c], dtype=np.int8))
                kept[c] += int(idx.size)
                file_kept += int(idx.size)
        print(f"{path.name:60s} kept={file_kept:7d}")

    X = pd.concat(Xs, ignore_index=True)
    y = np.concatenate(ys)
    del Xs, ys
    print("Rows kept:", len(X), dict(kept), "| rows with NaN/inf dropped:", dropped_nan)

    # CICIDS ships a duplicated "Fwd Header Length.1" column; drop it explicitly.
    drop = [c for c in X.columns if c.endswith(".1")]
    if drop:
        X = X.drop(columns=drop)
    print("Duplicate columns dropped:", drop)

    nunique = X.nunique()
    constants = list(nunique[nunique <= 1].index)
    if constants:
        X = X.drop(columns=constants)
    print("Constant columns dropped:", constants)

    features = [snake(c) for c in X.columns]
    if len(set(features)) != len(features):
        raise SystemExit("Feature name collision after snake_case conversion")
    X.columns = features

    for c in CLASSES:
        if not (y == CLASS_TO_ID[c]).any():
            print(f"WARNING: class {c} is empty in the sample")

    Xtr, Xtmp, ytr, ytmp = train_test_split(
        X.to_numpy(dtype="float32"), y, test_size=0.30, stratify=y, random_state=SEED
    )
    Xva, Xte, yva, yte = train_test_split(
        Xtmp, ytmp, test_size=0.50, stratify=ytmp, random_state=SEED
    )

    np.savez_compressed(
        ART / "dataset.npz",
        X_train=Xtr, y_train=ytr,
        X_val=Xva, y_val=yva,
        X_test=Xte, y_test=yte,
    )

    counts = {c: int((y == i).sum()) for i, c in enumerate(CLASSES)}
    meta = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source": "CICIDS2017 (MachineLearningCVE)",
        "classes": CLASSES,
        "features": features,
        "n_features": len(features),
        "rows": int(len(X)),
        "class_counts": counts,
        "splits": {"train": int(len(ytr)), "val": int(len(yva)), "test": int(len(yte))},
        "sampling_budget": {k: (v or "all") for k, v in BUDGET.items()},
        "dropped_duplicate_columns": drop,
        "dropped_constant_columns": constants,
        "seed": SEED,
    }
    (ART / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    print("Split sizes:", meta["splits"])
    print("Class counts (all):", counts)
    print("Saved:", ART / "dataset.npz")


if __name__ == "__main__":
    main()
