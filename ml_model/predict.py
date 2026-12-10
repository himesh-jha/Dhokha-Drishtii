"""Optional ML prediction. Returns {'available': False, ...} unless a model was really trained."""
from pathlib import Path

from .features import extract

_MODEL = None
_PATH = Path(__file__).parent / "model.joblib"


def predict(url):
    global _MODEL
    if not _PATH.exists():
        return {"available": False, "reason": "No trained model found (run ml_model/train.py with a dataset)."}
    try:
        if _MODEL is None:
            import joblib
            _MODEL = joblib.load(_PATH)
        proba = float(_MODEL["model"].predict_proba([extract(url)])[0][1])
    except Exception as e:
        return {"available": False, "reason": f"ML module could not run ({type(e).__name__})."}
    return {"available": True, "phishing_probability": round(proba, 3), "note": "A statistical estimate, not a verdict."}
