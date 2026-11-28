"""Estimator wrapper that trains on a subset of the shared feature vector.

Every model still receives the full FEATURE_NAMES vector, so parsing, caching and serving code stay
unchanged; the wrapper drops excluded columns (for example response status/size) before fitting.
"""
import numpy as np
from sklearn.base import BaseEstimator, ClassifierMixin, clone

from .features import FEATURE_NAMES


class FeatureSubset(BaseEstimator, ClassifierMixin):
    def __init__(self, estimator, excluded=()):
        self.estimator = estimator
        self.excluded = tuple(excluded)

    def _columns(self):
        unknown = set(self.excluded) - set(FEATURE_NAMES)
        if unknown:
            raise ValueError(f"Unknown excluded features: {sorted(unknown)}")
        return np.asarray([i for i, name in enumerate(FEATURE_NAMES) if name not in self.excluded])

    def fit(self, values, targets, sample_weight=None):
        self.columns_ = self._columns()
        self.estimator_ = clone(self.estimator)
        self.estimator_.fit(np.asarray(values)[:, self.columns_], targets, sample_weight=sample_weight)
        self.classes_ = self.estimator_.classes_
        return self

    def predict_proba(self, values):
        return self.estimator_.predict_proba(np.asarray(values, dtype=float)[:, self.columns_])

    def predict(self, values):
        return self.classes_[self.predict_proba(values).argmax(axis=1)]

    @property
    def feature_importances_(self):
        full = np.zeros(len(FEATURE_NAMES))
        full[self.columns_] = self.estimator_.feature_importances_
        return full
