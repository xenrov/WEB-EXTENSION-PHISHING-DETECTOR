import sys
import io
import pandas as pd
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV, StratifiedKFold
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix, roc_auc_score
)
from feature_extractor import PhishingFeatureExtractor

# Fix Windows terminal encoding (allows emojis to print)
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

# ============================================================
# STEP 1: LOAD & COMBINE DATASETS
# ============================================================
print("=" * 60)
print("  STEP 1: Loading Datasets")
print("=" * 60)

try:
    df_kaggle = pd.read_csv('final_dataset.csv')
    print(f"  ✅ Loaded final_dataset.csv       : {len(df_kaggle):,} rows")
except FileNotFoundError:
    print("  ⚠️  final_dataset.csv not found. Run smart_filter.py first!")
    df_kaggle = pd.DataFrame(columns=['url', 'label'])

try:
    df_malaysian = pd.read_csv('malaysian_dataset.csv')
    print(f"  ✅ Loaded malaysian_dataset.csv   : {len(df_malaysian):,} rows")
except FileNotFoundError:
    print("  ⚠️  malaysian_dataset.csv not found.")
    df_malaysian = pd.DataFrame(columns=['url', 'label'])

try:
    df_phishtank = pd.read_csv('phishtank_dataset.csv')
    # Normalize column names (PhishTank uses 'URL','Label' instead of 'url','label')
    df_phishtank.columns = df_phishtank.columns.str.lower()
    print(f"  ✅ Loaded phishtank_dataset.csv   : {len(df_phishtank):,} rows")
except FileNotFoundError:
    print("  ⚠️  phishtank_dataset.csv not found.")
    df_phishtank = pd.DataFrame(columns=['url', 'label'])

# Combine, clean, shuffle
df = pd.concat([df_kaggle, df_malaysian, df_phishtank], ignore_index=True)
df = df.dropna(subset=['url', 'label'])
df = df[df['url'].astype(str).str.strip() != ""]
df = df.drop_duplicates(subset=['url'])
df['label'] = df['label'].astype(int)
df = df.sample(frac=1, random_state=42).reset_index(drop=True)

print(f"\n  📊 Combined Dataset : {len(df):,} total rows")
print(f"     - Safe     (0)  : {len(df[df['label'] == 0]):,} rows")
print(f"     - Phishing (1)  : {len(df[df['label'] == 1]):,} rows")
print(f"     - Balance       : {len(df[df['label']==1])/len(df)*100:.1f}% phishing")

if len(df) < 50:
    print("  ❌ ERROR: Not enough data to train! Need at least 50 rows.")
    sys.exit(1)

# ============================================================
# STEP 2: EXTRACT FEATURES
# ============================================================
print("\n" + "=" * 60)
print("  STEP 2: Extracting Features (no HTTP calls — fast!)")
print("=" * 60)

extractor = PhishingFeatureExtractor()
feature_list = []

for i, url in enumerate(df['url']):
    features = extractor.extract_features(str(url))
    feature_list.append(features)
    if (i + 1) % 200 == 0 or (i + 1) == len(df):
        print(f"  Processed {i + 1:,}/{len(df):,} URLs...", end='\r')

print(f"\n  ✅ Feature extraction complete!")

X = pd.DataFrame(feature_list)
y = df['label']

# Save the feature names so app.py always uses the same column order
feature_names = list(X.columns)
joblib.dump(feature_names, 'feature_names.pkl')
print(f"  💾 Saved feature_names.pkl ({len(feature_names)} features): {feature_names}")

# ============================================================
# STEP 3: TRAIN / TEST SPLIT
# ============================================================
print("\n" + "=" * 60)
print("  STEP 3: Splitting Data (80% train / 20% test)")
print("=" * 60)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print(f"  Training set : {len(X_train):,} rows")
print(f"  Testing set  : {len(X_test):,} rows")

# ============================================================
# STEP 4: TRAIN & COMPARE MODELS
# ============================================================
print("\n" + "=" * 60)
print("  STEP 4: Training & Comparing Models")
print("=" * 60)

cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

candidates = {
    "Random Forest": RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_split=2,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1
    ),
    "Gradient Boosting": GradientBoostingClassifier(
        n_estimators=200,
        learning_rate=0.1,
        max_depth=5,
        subsample=0.8,
        random_state=42
    ),
}

cv_results = {}
print(f"\n  Running 5-fold cross-validation on training set...\n")
for name, clf in candidates.items():
    scores = cross_val_score(clf, X_train, y_train, cv=cv, scoring='f1', n_jobs=-1)
    cv_results[name] = scores.mean()
    print(f"  [{name}]")
    print(f"    CV F1 scores : {[f'{s:.4f}' for s in scores]}")
    print(f"    Mean F1      : {scores.mean():.4f}  ±{scores.std():.4f}\n")

# Pick the best model by mean CV F1
best_name = max(cv_results, key=cv_results.get)
best_clf = candidates[best_name]
print(f"  🏆 Best model: {best_name} (CV F1 = {cv_results[best_name]:.4f})")

# ============================================================
# STEP 5: HYPERPARAMETER TUNING (on best model)
# ============================================================
print("\n" + "=" * 60)
print(f"  STEP 5: Hyperparameter Tuning → {best_name}")
print("=" * 60)

if best_name == "Random Forest":
    param_grid = {
        'n_estimators': [200, 300],
        'max_depth': [None, 20, 30],
        'min_samples_split': [2, 5],
    }
else:  # Gradient Boosting
    param_grid = {
        'n_estimators': [200, 300],
        'learning_rate': [0.05, 0.1],
        'max_depth': [4, 5, 6],
    }

print(f"  Searching parameter grid: {param_grid}")
grid_search = GridSearchCV(
    best_clf, param_grid,
    cv=cv,
    scoring='f1',
    n_jobs=-1,
    verbose=0
)
grid_search.fit(X_train, y_train)

best_model = grid_search.best_estimator_
print(f"  ✅ Best params : {grid_search.best_params_}")
print(f"  ✅ Best CV F1  : {grid_search.best_score_:.4f}")

# ============================================================
# STEP 6: EVALUATE ON HELD-OUT TEST SET
# ============================================================
print("\n" + "=" * 60)
print("  STEP 6: Final Evaluation on Test Set (never seen during training)")
print("=" * 60)

predictions = best_model.predict(X_test)
proba = best_model.predict_proba(X_test)[:, 1]

accuracy = accuracy_score(y_test, predictions)
roc_auc  = roc_auc_score(y_test, proba)
cm       = confusion_matrix(y_test, predictions)

print(f"\n  🎯 Accuracy   : {accuracy * 100:.2f}%")
print(f"  📈 ROC-AUC    : {roc_auc:.4f}")

tn, fp, fn, tp = cm.ravel()
print(f"\n  📊 Confusion Matrix:")
print(f"                      Predicted Safe  Predicted Phishing")
print(f"  Actual Safe   :         {tn:>4}                {fp:>4}")
print(f"  Actual Phishing:        {fn:>4}                {tp:>4}")

false_positive_rate = fp / (fp + tn) * 100 if (fp + tn) > 0 else 0
false_negative_rate = fn / (fn + tp) * 100 if (fn + tp) > 0 else 0
print(f"\n  ⚠️  False Positive Rate (safe → phishing) : {false_positive_rate:.1f}%")
print(f"  ⚠️  False Negative Rate (phishing → safe) : {false_negative_rate:.1f}%")

print(f"\n  📋 Classification Report:")
print(classification_report(y_test, predictions, target_names=['Safe', 'Phishing']))

# ============================================================
# STEP 7: FEATURE IMPORTANCE
# ============================================================
print("=" * 60)
print("  STEP 7: Feature Importance (Top 15)")
print("=" * 60)

if hasattr(best_model, 'feature_importances_'):
    importance_df = pd.DataFrame({
        'feature': feature_names,
        'importance': best_model.feature_importances_
    }).sort_values('importance', ascending=False)

    print(f"\n  {'Rank':<5} {'Feature':<30} {'Importance':>10}")
    print(f"  {'-'*5} {'-'*30} {'-'*10}")
    for rank, (_, row) in enumerate(importance_df.head(15).iterrows(), 1):
        bar = '█' * int(row['importance'] * 200)
        print(f"  {rank:<5} {row['feature']:<30} {row['importance']:>9.4f}  {bar}")

# ============================================================
# STEP 8: SAVE MODEL
# ============================================================
print("\n" + "=" * 60)
print("  STEP 8: Saving Model")
print("=" * 60)

joblib.dump(best_model, 'model.pkl')
print(f"  💾 Model saved as 'model.pkl' ({best_name})")
print(f"  💾 Feature names saved as 'feature_names.pkl'")
print(f"\n  🚀 Done! Run 'python app.py' to start the server.")
print("=" * 60)