# ============================================================
#  AI Phishing Shield v2.0 — Training Pipeline
#  Dataset: Combined Phishing Email Dataset (Kaggle)
#  Columns: sender, receiver, date, subject, body, label, urls
#  Author : [YOUR NAME]
#  Date   : 2026
# ============================================================

import pandas as pd
import joblib
import re
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (classification_report,
                             confusion_matrix,
                             accuracy_score)

# ── 1. Text Cleaning ─────────────────────────────────────────
def clean_text(text):
    text = str(text)
    text = re.sub(r'http\S+|www\S+',  ' URL_TOKEN ',   text)
    text = re.sub(r'\S+@\S+',         ' EMAIL_TOKEN ', text)
    text = re.sub(r'[^a-zA-Z\s]',     ' ',             text)
    text = re.sub(r'\s+',             ' ',             text)
    return text.lower().strip()

# ── 2. Normalize Labels ───────────────────────────────────────
def normalize_label(val):
    val_str = str(val).strip().lower()
    if val_str in ['1', 'spam', 'phishing', 'phishing email',
                   'phish', 'malicious']:
        return 'Phishing Email'
    return 'Safe Email'

# ── 3. Main Training Pipeline ─────────────────────────────────
def main():

    # ── Load Dataset ─────────────────────────────────────────
    print("📥 Loading dataset...")
    df = pd.read_csv('Phishing_Email.csv', encoding='latin-1')

    print(f"   Raw shape   : {df.shape}")
    print(f"   Columns     : {df.columns.tolist()}")

    # ── Auto Detect Text Column ──────────────────────────────
    text_col = None
    for candidate in ['body', 'Body', 'Email Text', 'text',
                      'Text', 'message', 'Message', 'content']:
        if candidate in df.columns:
            text_col = candidate
            break

    if text_col is None:
        print("\n❌ ERROR: Cannot find email text column.")
        print(f"   Available columns: {df.columns.tolist()}")
        print("   Please tell Claude what columns you see above.")
        return

    # ── Auto Detect Label Column ─────────────────────────────
    label_col = None
    for candidate in ['label', 'Label', 'Email Type',
                      'type', 'Type', 'spam', 'Spam',
                      'class', 'Class', 'category']:
        if candidate in df.columns:
            label_col = candidate
            break

    if label_col is None:
        print("\n❌ ERROR: Cannot find label column.")
        print(f"   Available columns: {df.columns.tolist()}")
        print("   Please tell Claude what columns you see above.")
        return

    print(f"   ✅ Text column  : '{text_col}'")
    print(f"   ✅ Label column : '{label_col}'")

    # ── Extract Only Needed Columns ──────────────────────────
    df = df[[text_col, label_col]].copy()
    df.columns = ['Email Text', 'Email Type']

    # ── Normalize Labels ─────────────────────────────────────
    df['Email Type'] = df['Email Type'].apply(normalize_label)

    # ── Clean Dataset ─────────────────────────────────────────
    print("\n🧹 Cleaning dataset...")
    before = len(df)
    df = df.dropna()
    df = df[df['Email Text'].str.strip().str.len() > 20]
    df = df[df['Email Text'].str.len() < 50000]
    df = df.drop_duplicates(subset=['Email Text'])
    df = df.reset_index(drop=True)

    print(f"   Rows before  : {before}")
    print(f"   Rows after   : {len(df)}")
    print(f"\n📊 Label distribution:")
    print(df['Email Type'].value_counts())
    pct = df['Email Type'].value_counts(normalize=True).mul(100).round(1)
    print(pct.astype(str) + '%')

    # ── Clean Text ────────────────────────────────────────────
    print("\n⚙️  Cleaning email text...")
    df['Email Text'] = df['Email Text'].apply(clean_text)

    X = df['Email Text']
    y = df['Email Type']

    # ── TF-IDF Vectorization ──────────────────────────────────
    print("\n📐 Vectorizing with TF-IDF (15,000 features + trigrams)...")
    vectorizer = TfidfVectorizer(
        stop_words='english',
        max_features=15000,
        ngram_range=(1, 3),
        sublinear_tf=True,
        min_df=2
    )
    X_vec = vectorizer.fit_transform(X)
    print(f"   Vocabulary size: {len(vectorizer.vocabulary_)}")

    # ── Train / Test Split ────────────────────────────────────
    print("\n✂️  Splitting data (80% train / 20% test, stratified)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X_vec, y,
        test_size=0.2,
        random_state=42,
        stratify=y
    )
    print(f"   Train size : {X_train.shape[0]}")
    print(f"   Test size  : {X_test.shape[0]}")

    # ── Train Model ───────────────────────────────────────────
    print("\n🛡️  Training Random Forest (200 trees, balanced)...")
    rf = RandomForestClassifier(
        n_estimators=200,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1
    )
    model = CalibratedClassifierCV(rf, method='isotonic', cv=5)
    model.fit(X_train, y_train)
    print("   Training complete ✅")

    # ── Evaluate ──────────────────────────────────────────────
    preds = model.predict(X_test)
    acc   = accuracy_score(y_test, preds) * 100

    print(f"\n{'='*50}")
    print(f"  📊 MODEL PERFORMANCE")
    print(f"{'='*50}")
    print(f"  Accuracy : {acc:.2f}%")
    print(f"\n{classification_report(y_test, preds)}")

    # ── Confusion Matrix ──────────────────────────────────────
    cm = confusion_matrix(y_test, preds,
                          labels=['Safe Email', 'Phishing Email'])
    plt.figure(figsize=(6, 5))
    sns.heatmap(cm, annot=True, fmt='d',
                xticklabels=['Safe', 'Phishing'],
                yticklabels=['Safe', 'Phishing'],
                cmap='Blues')
    plt.title('Confusion Matrix — AI Phishing Shield v2.0')
    plt.ylabel('Actual')
    plt.xlabel('Predicted')
    plt.tight_layout()
    plt.savefig('confusion_matrix.png', dpi=150)
    print("   Confusion matrix saved → confusion_matrix.png")

    # ── Save Model ────────────────────────────────────────────
    joblib.dump(model,      'phishing_model.pkl')
    joblib.dump(vectorizer, 'tfidf_vectorizer.pkl')

    print(f"\n✅ Model saved      → phishing_model.pkl")
    print(f"✅ Vectorizer saved → tfidf_vectorizer.pkl")
    print(f"\n🎯 Final Accuracy   : {acc:.2f}%")
    print("🚀 Ready! Run: streamlit run app.py")

if __name__ == '__main__':
    main()
