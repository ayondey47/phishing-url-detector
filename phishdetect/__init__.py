"""Heuristic phishing-URL risk scoring."""

from .detector import extract_features, score_url, RiskResult

__all__ = ["extract_features", "score_url", "RiskResult"]
__version__ = "1.0.0"
