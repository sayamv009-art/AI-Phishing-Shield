<<<<<<< HEAD
# AI-Phishing-Shield
AI-Powered NLP Phishing Detection System
=======
# 📧 AI Phishing Shield: NLP Communication Guard

An end-to-end Natural Language Processing (NLP) and machine learning framework built to run forensic semantic scans on incoming communication streams. This project uses token weighting vectors paired with a **Multinomial Naive Bayes Classifier** to spot social engineering markers, suspicious vocabulary footprint configurations, and phishing traps, served natively through a **Streamlit web dashboard**.

---

## 📌 Project Architecture & Pipeline

The project development workflow handles the complete transition from raw unstructured sentences to real-time risk scores:

1. **Analytical Feature Extraction (`phishing-email-detection.ipynb`)**
   * Conducts initial data exploratory parsing over baseline message logs.
   * Tests classification splits and evaluates text preprocessing constraints.

2. **Core Text Classification Pipeline (`train.py`)**
   * **Missing Feature Sanitization:** Automatically isolates and drops null strings from the incoming dataset pipeline.
   * **TF-IDF Vectorization:** Utilizes a `TfidfVectorizer` (bound to standard English stop-word exclusions and capped at 5,000 max features) to convert raw strings into statistical term frequencies.
   * **Bayesian Model Compilation:** Optimizes a `MultinomialNB` classifier which performs probability estimations on the mathematical presence of high-risk keywords.
   * **Asset Serialization:** Exports the model artifacts into `phishing_model.pkl` and `tfidf_vectorizer.pkl`.

3. **Live Web Console Application (`app.py`)**
   * Built entirely using **Streamlit**, creating an entry area for running immediate content scans.
   * Pulls localized model parameters and performs tokenization on raw text blocks.
   * Evaluates text streams and displays color-coded classification banners alongside exact probability markers.

---

## 🗂️ Project Directory Layout

```text
├── phishing-email-detection.ipynb # Phase 1: Exploratory Notebook & NLP Tests
├── train.py                        # Phase 2: Core Text Tokenizer & ML Pipeline
├── app.py                          # Phase 3: Live Streamlit Application UI
├── Phishing_Email_.csv             # Target raw dataset containing email text samples
├── requirements.txt                # System framework package alignments
├── LICENSE                         # Project open-source permission file (MIT)
│
├── phishing_model.pkl              # Compiled Naive Bayes model brain (Generated after train)
└── tfidf_vectorizer.pkl            # Serialized TF-IDF vocabulary metrics (Generated after train)
https://drive.google.com/file/d/1g0dtx-D7oNfVmWNTjSu33IcG7lnqy98x/view?usp=sharing
🛠️ Step-by-Step Environment Setup Guide
Follow these instructions to activate your project environment and execute the pipeline cleanly.

Step 1: Open Terminal & Navigate
Open your Terminal (macOS/Linux) or Command Prompt/PowerShell (Windows) and navigate to your project directory:

Bash
cd path/to/your/project-folder

Step 2: Establish a Virtual Environment
Setting up a separate virtual environment keeps your project isolated so that visual libraries, Streamlit, and Scikit-Learn don't cause version conflicts with other code on your computer.

Bash
# Create the virtual environment named 'phishing_env'
python -m venv phishing_env

# Activate the environment:
# On Windows (Command Prompt):
phishing_env\Scripts\activate
# On Windows (PowerShell):
.\phishing_env\Scripts\Activate.ps1

# On macOS / Linux:
source phishing_env/bin/activate

Step 3: Install Project Dependencies
Run the install command to populate all necessary text processing and application packages:

Bash
pip install --upgrade pip
pip install -r requirements.txt

Step 4: Verify Dataset Naming
Ensure that your raw source text data file is named exactly Phishing_Email_.csv and placed directly in your root project folder next to train.py.

🚀 Operational & Training Guide
1. Run the Training Engine
Before running your web interface, you must run the background machine learning engine to vectorize the dataset text and train the model. Run this script from your terminal:

Bash
python train.py
This processes the data and generates the phishing_model.pkl and tfidf_vectorizer.pkl files in your project directory.

2. Boot the Interactive Web UI
Once the files are saved in your folder, initiate your frontend dashboard using:

Bash
streamlit run app.py
Streamlit will spin up local hosting channels and automatically open a fresh UI dashboard tab inside your web browser (usually at http://localhost:8501).

🧐 Expected Execution Terminal Log
When executing python train.py, your console will track actions and output validation metrics showing how well the Naive Bayes model can spot phishing content:

Plaintext
📥 Loading Phishing Email text dataset...
⚙️ Vectorizing text using TF-IDF...
🛡️ Training NLP Phishing Detection Engine...

📊 Model Performance Metrics:
              precision    recall  f1-score   support

        Safe       0.96      0.97      0.96      2254
    Phishing       0.95      0.93      0.94      1465

✅ Pipeline compiled. Structural assets saved successfully!
🛡️ Interactive User Simulation Testing
You can use the text entry window in the live Streamlit Web Dashboard to demonstrate how the system works to reviewers or evaluators:

Safe Text Scenario: Paste a standard, casual business message such as: "Hello team, please review the minutes from our meeting yesterday and let me know if you have any questions before our Friday check-in." The engine will return a ✅ Safe Communication verification status.

Phishing Scenario: Paste a high-urgency hook message such as: "URGENT: Your cloud storage limit has exceeded. Click this link to verify your password immediately or your account will be suspended." The classifier will instantly trigger a flashing 🚨 ALERT: Social Engineering / Phishing Signature Flagged! warning panel.

📜 Project Licensing
This summer training project software repository is formally open-sourced under the MIT License guidelines. Full details can be reviewed inside the accompanying LICENSE document file.



##THIS IS THE LINK OF .PKL FILE OF MODEL OPEN THIS TO DOWNLOAD .PKL file OR CAN GENERATE BY TRAIN THE MODEL(https://drive.google.com/file/d/1g0dtx-D7oNfVmWNTjSu33IcG7lnqy98x/view?usp=sharing).

##importance

1. pip install -r requirement.txt
2. Download phishing_model.pkl from: [https://drive.google.com/file/d/1g0dtx-D7oNfVmWNTjSu33IcG7lnqy98x/view?usp=sharing]
3. Place pkl file in this same folder
4. python app.py

>>>>>>> 743cc00 (Initial commit - AI Phishing Shield v2.0)
