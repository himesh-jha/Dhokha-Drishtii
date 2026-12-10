# Optional ML module

**Status: NOT trained.** The repository ships only the code (`features.py`, `train.py`, `predict.py`). Until you run `train.py`
the app reports "ML classifier not trained" on every scan and the score is unaffected. The project runs fine without it.

## Train it
1. `pip install -r requirements-ml.txt`
2. Build a CSV with columns `url,label` (1 = phishing/malicious, 0 = benign), thousands of rows.
3. `python ml_model/train.py data.csv` → writes `model.joblib` and `metrics.json` (precision/recall on a held-out 20%).

## Dataset sources (check each licence/terms yourself before use and cite them in your report)
- **Phishing URLs:** PhishTank (free account, community feed, attribution required), OpenPhish community feed (non-commercial terms).
- **Benign URLs:** Tranco top-sites list (research-friendly, free) – prepend `https://` and add paths if you want realistic samples.
- Kaggle "Malicious URLs" style datasets exist too; read the licence on the dataset page.
These are suggestions: we could not verify licences from inside the build environment.

## Honest limits
Predictions are statistical estimates, not truth. A model trained on one source generalises poorly to others; report the metrics from `metrics.json`
and never describe the model as "99% accurate" unless your own held-out test shows it.
