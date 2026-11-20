"""Portable canonical-label wrapper for XGBoost."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, ClassifierMixin


class CanonicalLabelXGBClassifier(ClassifierMixin, BaseEstimator):
    """Translate canonical text labels to integer classes for XGBoost."""

    def __init__(self, **parameters: Any) -> None:
        from xgboost import XGBClassifier

        self.parameters = parameters
        self.estimator = XGBClassifier(**parameters)
        self.classes_: list[str] = []

    def get_params(self, deep: bool = True) -> dict[str, Any]:
        return dict(self.parameters)

    def set_params(self, **parameters: Any) -> "CanonicalLabelXGBClassifier":
        self.parameters.update(parameters)
        self.estimator = type(self.estimator)(**self.parameters)
        return self

    def fit(self, features: pd.DataFrame, labels: pd.Series) -> "CanonicalLabelXGBClassifier":
        self.classes_ = sorted(set(labels.tolist()))
        class_to_number = {label: index for index, label in enumerate(self.classes_)}
        encoded = labels.map(class_to_number).to_numpy()
        self.estimator.fit(features, encoded)
        return self

    def predict(self, features: pd.DataFrame) -> np.ndarray:
        encoded = self.estimator.predict(features)
        return np.asarray([self.classes_[int(index)] for index in encoded], dtype=object)

    def predict_proba(self, features: pd.DataFrame) -> np.ndarray:
        return self.estimator.predict_proba(features)
