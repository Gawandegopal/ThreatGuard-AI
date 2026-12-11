"""URL ML predictor. Uses models/url_model.joblib if present; otherwise returns
an explicit 'model unavailable' result (the heuristic scanner still runs).
Model probability is reported separately from - and never conflated with - the risk score."""
from __future__ import annotations
from functools import lru_cache
from ..config import settings
from .feature_extractor import FEATURE_NAMES, extract_features


@lru_cache(maxsize=1)
def _load():
    path = settings.models_dir / "url_model.joblib"
    if not path.is_file():
        return None
    try:
        import joblib
        bundle = joblib.load(path)
        return bundle
    except Exception:
        return None


def predict_url(url: str) -> dict:
    bundle = _load()
    if bundle is None:
        return {"status": "unavailable", "model": None, "probability_phishing": None,
                "prediction": "unknown",
                "reason": "No trained model found at models/url_model.joblib. Run: python -m threatguard.ml.train_model --dataset datasets/sample_urls.csv"}
    feats = extract_features(url)
    if bundle.get("feature_names") != FEATURE_NAMES:
        return {"status": "unavailable", "model": None, "probability_phishing": None, "prediction": "unknown",
                "reason": "Saved model feature order mismatch - retrain the model."}
    try:
        model = bundle["model"]
        proba = float(model.predict_proba([feats])[0][1]) if hasattr(model, "predict_proba") else float(model.predict([feats])[0])
    except Exception as e:
        return {"status": "unavailable", "model": None, "probability_phishing": None, "prediction": "unknown", "reason": f"model error: {e}"}
    return {"status": "ok", "model": bundle.get("name", "unknown"),
            "probability_phishing": round(proba, 4),
            "prediction": "phishing" if proba >= 0.5 else "benign"}
