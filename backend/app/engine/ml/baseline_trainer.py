"""Reproducible benign baseline trainer and versioned Isolation Forest artifact manager."""

import json
import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.engine.ml.features import FEATURE_NAMES

MODEL_VERSION = "iforest_v1"


def generate_benign_baseline_matrix(n_samples: int = 800, seed: int = 42) -> np.ndarray:
    """Generate reproducible synthetic *benign-only* SOC behavioural vectors.

    Intentionally excludes attack payloads so the Isolation Forest learns normal
    operational variance without mixing labeled malicious records into training.
    """
    rng = np.random.default_rng(seed)
    rows: list[list[float]] = []
    for _ in range(n_samples):
        failed_auth = float(rng.choice([0, 0, 0, 0, 1, 2], p=[0.65, 0.1, 0.1, 0.05, 0.07, 0.03]))
        success_auth = float(rng.integers(1, 5))
        uniq_src = float(rng.choice([1, 1, 1, 2], p=[0.75, 0.1, 0.05, 0.1]))
        uniq_hosts = float(rng.integers(1, 4))
        uniq_ports = float(rng.choice([1, 1, 2, 3], p=[0.5, 0.2, 0.2, 0.1]))
        raw_bytes = float(rng.integers(512, 2_500_000))
        outbound_log1p = round(math.log1p(raw_bytes), 4)
        # Small non-zero benign variance ensures scikit-learn ExtraTree splitters index
        # sensitive-access and privilege features instead of dropping constant-zero columns.
        sensitive_cnt = float(rng.choice([0, 1], p=[0.98, 0.02]))
        priv_cnt = float(rng.choice([0, 1], p=[0.98, 0.02]))
        # Include normal after-hours admin maintenance windows (low-volume, zero-abuse)
        off_hours = float(rng.choice([0.0, 0.25, 0.5, 1.0], p=[0.78, 0.06, 0.04, 0.12]))
        total_events = float(max(1, int(failed_auth + success_auth + rng.integers(0, 6))))
        fail_ratio = round(min(1.0, failed_auth / total_events), 4)
        ext_ratio = float(rng.choice([0.0, 0.0, 0.2], p=[0.75, 0.15, 0.1]))
        rows.append(
            [
                failed_auth,
                success_auth,
                uniq_src,
                uniq_hosts,
                uniq_ports,
                outbound_log1p,
                sensitive_cnt,
                priv_cnt,
                off_hours,
                total_events,
                fail_ratio,
                ext_ratio,
            ]
        )
    return np.asarray(rows, dtype=np.float64)


def train_and_save_baseline_model(
    artifact_dir: Path,
    *,
    contamination: float = 0.05,
    seed: int = 42,
    n_samples: int = 800,
) -> tuple[Pipeline, dict[str, Any]]:
    """Train StandardScaler + IsolationForest on benign baseline and persist versioned artifacts."""
    artifact_dir.mkdir(parents=True, exist_ok=True)
    x_train = generate_benign_baseline_matrix(n_samples=n_samples, seed=seed)

    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=150,
                    contamination=contamination,
                    random_state=seed,
                ),
            ),
        ]
    )
    pipeline.fit(x_train)

    scores = pipeline.decision_function(x_train)
    means = np.mean(x_train, axis=0)
    stds = np.std(x_train, axis=0)

    metadata: dict[str, Any] = {
        "model_version": MODEL_VERSION,
        "algorithm": "IsolationForest",
        "training_policy": "benign_baseline_only",
        "training_samples": n_samples,
        "training_seed": seed,
        "contamination": contamination,
        "trained_at": datetime.now(UTC).isoformat(),
        "feature_names": list(FEATURE_NAMES),
        "feature_means": {name: round(float(means[i]), 4) for i, name in enumerate(FEATURE_NAMES)},
        "feature_stds": {name: round(float(max(stds[i], 0.25)), 4) for i, name in enumerate(FEATURE_NAMES)},
        "score_min": round(float(np.min(scores)), 6),
        "score_max": round(float(np.max(scores)), 6),
        "score_p05": round(float(np.percentile(scores, 5)), 6),
    }

    model_path = artifact_dir / f"{MODEL_VERSION}.joblib"
    meta_path = artifact_dir / f"{MODEL_VERSION}_meta.json"
    joblib.dump(pipeline, model_path)
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return pipeline, metadata


def load_or_train_model(
    artifact_dir: Path, *, contamination: float = 0.05
) -> tuple[Pipeline, dict[str, Any]]:
    """Load persisted versioned Isolation Forest artifact, or build deterministically if absent."""
    model_path = artifact_dir / f"{MODEL_VERSION}.joblib"
    meta_path = artifact_dir / f"{MODEL_VERSION}_meta.json"
    if model_path.is_file() and meta_path.is_file():
        pipeline = joblib.load(model_path)
        metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        return pipeline, metadata
    return train_and_save_baseline_model(artifact_dir, contamination=contamination)
