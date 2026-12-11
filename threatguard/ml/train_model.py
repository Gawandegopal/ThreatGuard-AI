"""Train & honestly evaluate URL classifiers on a labelled CSV (url,label; label 1=phishing, 0=benign).

Usage: python -m threatguard.ml.train_model --dataset datasets/sample_urls.csv
Prints accuracy/precision/recall/F1/ROC-AUC/FPR + confusion matrix from a held-out
test split, and 5-fold CV on the training split. Nothing is fabricated: metrics
come from sklearn on YOUR dataset. Best model (by test F1) is saved with joblib.
"""
from __future__ import annotations
import argparse, csv, json
from pathlib import Path
from ..config import settings
from .feature_extractor import FEATURE_NAMES, extract_features


def load_dataset(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        r = csv.DictReader(f)
        if not r.fieldnames or "url" not in r.fieldnames or "label" not in r.fieldnames:
            raise ValueError("CSV must have header: url,label")
        for row in r:
            if row.get("url"):
                rows.append((row["url"].strip(), int(row["label"])))
    return rows


def train(dataset_path: Path, out_path: Path | None = None, seed: int = 42) -> dict:
    from sklearn.model_selection import train_test_split, StratifiedKFold, cross_validate
    from sklearn.linear_model import LogisticRegression
    from sklearn.tree import DecisionTreeClassifier
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
    from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
    import joblib

    rows = load_dataset(dataset_path)
    if len(rows) < 20:
        raise ValueError(f"Dataset too small ({len(rows)} rows, need >=20). Collect more labelled URLs before trusting metrics.")
    labels = [y for _, y in rows]
    if len(set(labels)) < 2:
        raise ValueError("Dataset needs both classes (0=benign, 1=phishing).")
    X = [extract_features(u) for u, _ in rows]; y = labels
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=seed, stratify=y)
    models = {
        "logistic_regression": LogisticRegression(max_iter=1000),
        "decision_tree": DecisionTreeClassifier(random_state=seed),
        "random_forest": RandomForestClassifier(n_estimators=200, random_state=seed),
        "gradient_boosting": GradientBoostingClassifier(random_state=seed),
    }
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    results, fitted = {}, {}
    for name, m in models.items():
        m.fit(Xtr, ytr); fitted[name] = m
        pred = m.predict(Xte)
        try:
            proba = m.predict_proba(Xte)[:, 1]; auc = float(roc_auc_score(yte, proba))
        except Exception:
            auc = None
        cm = confusion_matrix(yte, pred).tolist()
        tn, fp, fn, tp = (cm + [[0, 0], [0, 0]])[:2][0] + (cm + [[0, 0], [0, 0]])[:2][1] if len(cm) == 2 else (0, 0, 0, 0)
        cvres = cross_validate(m, Xtr, ytr, cv=cv, scoring="f1")["test_score"]
        results[name] = {
            "accuracy": round(float(accuracy_score(yte, pred)), 4),
            "precision": round(float(precision_score(yte, pred, zero_division=0)), 4),
            "recall": round(float(recall_score(yte, pred, zero_division=0)), 4),
            "f1": round(float(f1_score(yte, pred, zero_division=0)), 4),
            "roc_auc": round(auc, 4) if auc is not None else None,
            "false_positive_rate": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
            "confusion_matrix_tn_fp_fn_tp": [tn, fp, fn, tp],
            "cv_f1_mean": round(float(cvres.mean()), 4), "cv_f1_std": round(float(cvres.std()), 4),
        }
    best_name = max(results, key=lambda k: results[k]["f1"])
    out_path = Path(out_path or (settings.models_dir / "url_model.joblib"))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": fitted[best_name], "name": best_name, "feature_names": FEATURE_NAMES,
                 "metrics_on_test_split": results[best_name], "all_models_metrics": results,
                 "trained_on_rows": len(rows), "dataset": str(dataset_path)}, out_path)
    meta = {"dataset_rows": len(rows), "test_rows": len(yte), "best_model": best_name,
            "saved_to": str(out_path), "results": results,
            "note": "Metrics are from the held-out test split of the supplied dataset only. Do not quote them for other data."}
    (out_path.parent / "url_model_metrics.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def main():
    ap = argparse.ArgumentParser(description="Train ThreatGuard URL classifier")
    ap.add_argument("--dataset", required=True, help="CSV with url,label (1=phishing,0=benign)")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    meta = train(Path(a.dataset), Path(a.out) if a.out else None)
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
