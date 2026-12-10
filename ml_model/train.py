"""Train the optional URL classifier.

Usage (from the project root):
    pip install -r requirements-ml.txt
    python ml_model/train.py path/to/labelled_urls.csv

CSV needs two columns: url,label   (label: 1 = phishing/malicious, 0 = benign)
See ml_model/README.md for dataset sources and licence notes.
Nothing is trained until YOU run this script; without model.joblib the app reports "ML module not trained".
"""
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ml_model.features import FEATURE_NAMES, extract  # noqa: E402


def main(path):
    import joblib
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import classification_report
    from sklearn.model_selection import train_test_split

    X, y = [], []
    with open(path, newline="", encoding="utf-8", errors="ignore") as f:
        for row in csv.DictReader(f):
            try:
                X.append(extract(row["url"]))
                y.append(int(row["label"]))
            except Exception:
                continue
    if len(X) < 500:
        sys.exit(f"Only {len(X)} usable rows - need a real dataset (thousands of rows).")
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    clf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42, class_weight="balanced")
    clf.fit(Xtr, ytr)
    report = classification_report(yte, clf.predict(Xte), output_dict=True)
    out = Path(__file__).parent
    joblib.dump({"model": clf, "features": FEATURE_NAMES}, out / "model.joblib")
    (out / "metrics.json").write_text(json.dumps({"rows": len(X), "report": report, "dataset": str(path)}, indent=2))
    print(classification_report(yte, clf.predict(Xte)))
    print("Saved ml_model/model.joblib and metrics.json")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
