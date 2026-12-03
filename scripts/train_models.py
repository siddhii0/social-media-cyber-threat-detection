"""Train and evaluate the local TF-IDF + Logistic Regression baseline model."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

LABELS_ORDER = ["Safe", "Spam", "Phishing", "Scam/Fraud"]


def build_pipeline() -> Pipeline:
    return Pipeline(
        [
            (
                "features",
                FeatureUnion(
                    [
                        (
                            "word",
                            TfidfVectorizer(
                                ngram_range=(1, 2),
                                max_features=20000,
                                sublinear_tf=True,
                                strip_accents="unicode",
                            ),
                        ),
                        (
                            "char",
                            TfidfVectorizer(
                                analyzer="char_wb",
                                ngram_range=(3, 5),
                                max_features=25000,
                                sublinear_tf=True,
                            ),
                        ),
                    ]
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    C=2.5,
                    max_iter=2000,
                    class_weight="balanced",
                    random_state=42,
                ),
            ),
        ]
    )


def main() -> None:
    data = pd.read_csv(ROOT / "data" / "training_data.csv").dropna()
    data["text"] = data["text"].astype(str).str.strip()
    data["label"] = data["label"].astype(str).str.strip()
    data = data[data["text"] != ""].copy()
    data["_norm"] = data["text"].str.lower().str.replace(r"\s+", " ", regex=True)
    before_dedup = len(data)
    data = data.drop_duplicates(subset=["_norm"]).drop(columns=["_norm"]).reset_index(drop=True)

    X, y = data["text"], data["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, stratify=y, random_state=42
    )

    eval_model = build_pipeline()
    eval_model.fit(X_train, y_train)
    y_pred = eval_model.predict(X_test)

    present_labels = [lbl for lbl in LABELS_ORDER if lbl in set(y)]
    report = classification_report(
        y_test, y_pred, labels=present_labels, output_dict=True, zero_division=0
    )
    cm = confusion_matrix(y_test, y_pred, labels=present_labels)

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_macro_f1 = cross_val_score(build_pipeline(), X, y, cv=cv, scoring="f1_macro")
    cv_acc = cross_val_score(build_pipeline(), X, y, cv=cv, scoring="accuracy")

    # Refit final artifact on full deduplicated dataset for inference.
    final_model = build_pipeline()
    final_model.fit(X, y)

    models_dir = ROOT / "models"
    models_dir.mkdir(exist_ok=True)
    model_path = models_dir / "text_model.joblib"
    metrics_path = models_dir / "metrics.json"
    joblib.dump(final_model, model_path, compress=3)

    metrics_payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "raw_rows": before_dedup,
            "deduplicated_rows": len(data),
            "train_rows": len(X_train),
            "test_rows": len(X_test),
            "class_counts": {lbl: int((y == lbl).sum()) for lbl in present_labels},
        },
        "held_out_test": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "macro_f1": round(float(f1_score(y_test, y_pred, average="macro")), 4),
            "weighted_f1": round(float(f1_score(y_test, y_pred, average="weighted")), 4),
            "per_class": {
                lbl: {
                    "precision": round(float(report[lbl]["precision"]), 4),
                    "recall": round(float(report[lbl]["recall"]), 4),
                    "f1": round(float(report[lbl]["f1-score"]), 4),
                    "support": int(report[lbl]["support"]),
                }
                for lbl in present_labels
            },
            "labels": present_labels,
            "confusion_matrix": cm.tolist(),
        },
        "cross_validation_5fold": {
            "accuracy_mean": round(float(np.mean(cv_acc)), 4),
            "accuracy_std": round(float(np.std(cv_acc)), 4),
            "macro_f1_mean": round(float(np.mean(cv_macro_f1)), 4),
            "macro_f1_std": round(float(np.std(cv_macro_f1)), 4),
        },
    }
    metrics_path.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")

    print(f"Saved model:   {model_path}")
    print(f"Saved metrics: {metrics_path}")
    print(f"Dataset: {len(data)} unique samples ({len(X_train)} train / {len(X_test)} held-out test)")
    print(
        f"Held-out Test -> Accuracy: {metrics_payload['held_out_test']['accuracy']:.1%} | "
        f"Macro-F1: {metrics_payload['held_out_test']['macro_f1']:.1%}"
    )
    print(
        f"5-Fold CV     -> Accuracy: {metrics_payload['cross_validation_5fold']['accuracy_mean']:.1%} "
        f"(+/- {metrics_payload['cross_validation_5fold']['accuracy_std']:.1%}) | "
        f"Macro-F1: {metrics_payload['cross_validation_5fold']['macro_f1_mean']:.1%}"
    )


if __name__ == "__main__":
    main()
