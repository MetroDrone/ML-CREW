"""Train an attack-family classifier on ml/sample.parquet; save model + report."""
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, balanced_accuracy_score,
                             classification_report, confusion_matrix)
from sklearn.model_selection import train_test_split

# identifiers / leakage: IPs and timestamps describe this lab's topology, not the attack
DROP = ["Flow ID", "Src Port", "Src IP", "Dst IP", "Timestamp", "Label", "Traffic Type", "Traffic Subtype"]

df = pd.read_parquet("ml/sample.parquet")
print(pd.crosstab(df["Label"], df["Traffic Type"]).to_string(), "\n")

# benign rows carry Audio/Video/Text/Background as Traffic Type -> fold them into one class
y = df["Traffic Type"].where(df["Label"] != "Benign", "Benign")
X = (df.drop(columns=DROP, errors="ignore")
       .apply(pd.to_numeric, errors="coerce")
       .replace([np.inf, -np.inf], np.nan)
       .fillna(0))
X = X.loc[:, X.nunique() > 1]                      # constant columns carry no signal

keep = ~X.assign(_y=y).duplicated()                # DoS floods repeat identical flows
X, y = X[keep], y[keep]
print(f"{len(X):,} rows after dedupe, {X.shape[1]} features")
print(y.value_counts().to_string(), "\n")

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, random_state=0, stratify=y)
clf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=0, class_weight="balanced")
clf.fit(Xtr, ytr)

pred = clf.predict(Xte)
acc = accuracy_score(yte, pred)
binary = accuracy_score(yte != "Benign", pred != "Benign")
report = (f"accuracy: {acc:.4f}\n"
          f"balanced accuracy: {balanced_accuracy_score(yte, pred):.4f}\n"
          f"binary benign/dangerous accuracy: {binary:.4f}\n\n"
          f"{classification_report(yte, pred, digits=4)}\n"
          f"confusion matrix [rows=true, order={sorted(y.unique())}]:\n"
          f"{confusion_matrix(yte, pred)}\n\n"
          "top 20 features:\n"
          + pd.Series(clf.feature_importances_, index=X.columns).nlargest(20).to_string())
print(report)
open("ml/report.txt", "w").write(report)
joblib.dump({"model": clf, "features": list(X.columns)}, "ml/model.joblib")
assert acc >= 0.70, f"below the 70% target: {acc:.4f}"
