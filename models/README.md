# Models

Trained models (`*.joblib`, git-ignored) and `url_model_metrics.json` are written here by:

```bash
python main.py train --dataset datasets/sample_urls.csv
# equivalent: python -m threatguard.ml.train_model --dataset datasets/sample_urls.csv
```

The bundle stores the model, its name, the exact feature order, and test-split
metrics. If no model exists, the URL scanner reports `ML unavailable` and keeps
working with heuristics — it never fabricates a prediction.
