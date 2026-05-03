import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.metrics import (classification_report, accuracy_score,
                              confusion_matrix, roc_auc_score)
import joblib
import os

print("Loading dataset...")
df = pd.read_csv('ics_smartgrid_dataset.csv')
print(f"Dataset shape: {df.shape}")
print(df["label"].value_counts())

# ── Encode categoricals ─────────────────────────────────────────────────────
le_proto = LabelEncoder()
le_flag = LabelEncoder()
le_label = LabelEncoder()
df['protocol_enc'] = le_proto.fit_transform(df['protocol'])
df['flag_enc'] = le_flag.fit_transform(df['flag'])
df['label_enc'] = le_label.fit_transform(df['label'])

FEATURES = ['packet_length', 'inter_arrival_time', 'payload_entropy', 'port',
            'num_connections', 'error_rate', 'cpu_usage', 'memory_usage',
            'protocol_enc', 'flag_enc']

# Train to predict attack label (multi-class). 'normal' is one class.
X = df[FEATURES]
y = df['label_enc']

# ── Scale ───────────────────────────────────────────────────────────────────
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# ── Train/Test Split (stratified) ───────────────────────────────────────────
X_train, X_test, y_train, y_test = train_test_split(
    X_scaled, y, test_size=0.25, random_state=42, stratify=y
)
print(f"\nTrain size: {len(X_train)} | Test size: {len(X_test)}")

# ── Regularized Random Forest ────────────────────────────────────────────────
# Key: max_depth, min_samples_leaf, max_features prevent overfitting
clf = RandomForestClassifier(
    n_estimators=200,
    max_depth=12,             # limit tree depth — prevents memorization
    min_samples_leaf=5,       # leaf needs at least 5 samples — forces generalization
    min_samples_split=10,     # split only if 10+ samples
    max_features='sqrt',      # each tree sees sqrt(features) — diversity
    class_weight='balanced',  # handles class imbalance (90/10 split)
    random_state=42,
    n_jobs=-1
)

print("\nTraining Random Forest (regularized)...")
clf.fit(X_train, y_train)

# ── Evaluation ───────────────────────────────────────────────────────────────
y_pred = clf.predict(X_test)
try:
    y_proba = clf.predict_proba(X_test)
except Exception:
    y_proba = None

train_acc = clf.score(X_train, y_train)
test_acc = accuracy_score(y_test, y_pred)
roc_auc = None
if y_proba is not None:
    try:
        # multiclass-safe ROC-AUC
        if y_proba.shape[1] == 2:
            roc_auc = roc_auc_score(y_test, y_proba[:, 1])
        else:
            # binarize labels for multiclass ROC-AUC
            from sklearn.preprocessing import label_binarize
            classes = np.unique(y)
            y_test_bin = label_binarize(y_test, classes=classes)
            roc_auc = roc_auc_score(y_test_bin, y_proba, multi_class='ovr')
    except Exception:
        roc_auc = None

print(f"\n{'='*50}")
print(f"  Train Accuracy : {train_acc:.4f}")
print(f"  Test  Accuracy : {test_acc:.4f}")
print(f"  ROC-AUC Score  : {roc_auc:.4f}")
print(f"  Overfit Gap    : {train_acc - test_acc:.4f} (lower is better)")
print(f"{'='*50}")

try:
    target_names = le_label.inverse_transform(np.arange(len(le_label.classes_)))
except Exception:
    target_names = None
print("Classification Report:")
print(classification_report(y_test, y_pred, target_names=target_names))

print("Confusion Matrix:")
cm = confusion_matrix(y_test, y_pred)
print(f"  TN={cm[0,0]}  FP={cm[0,1]}")
print(f"  FN={cm[1,0]}  TP={cm[1,1]}")

# ── 5-Fold Cross Validation ──────────────────────────────────────────────────
print("\nRunning 5-Fold Cross Validation...")
cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
cv_scores = cross_val_score(clf, X_scaled, y, cv=cv, scoring='f1', n_jobs=-1)
print(f"  CV F1 Scores: {[round(s,4) for s in cv_scores]}")
print(f"  Mean F1: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

# ── Feature Importance ───────────────────────────────────────────────────────
print("\nTop Feature Importances:")
importances = pd.Series(clf.feature_importances_, index=FEATURES).sort_values(ascending=False)
for feat, score in importances.items():
    bar = '█' * int(score * 100)
    print(f"  {feat:<25} {score:.4f} {bar}")

# ── Save Models ──────────────────────────────────────────────────────────────
os.makedirs('detection/ml_models', exist_ok=True)
joblib.dump(clf,       'detection/ml_models/rf_model.pkl')
joblib.dump(scaler,    'detection/ml_models/scaler.pkl')
joblib.dump(le_proto,  'detection/ml_models/le_proto.pkl')
joblib.dump(le_flag,   'detection/ml_models/le_flag.pkl')
joblib.dump(le_label,  'detection/ml_models/le_label.pkl')
print("\n✅ Models saved to detection/ml_models/")
