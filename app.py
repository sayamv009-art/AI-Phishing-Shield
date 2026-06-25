import streamlit as st
import joblib
import re
import sqlite3
import datetime
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px

# ── Page Config ─────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="AI Phishing Shield",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ── Custom CSS ───────────────────────────────────────────────────────────────
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Inter:wght@400;500;600;700&display=swap');

    .stApp { background: #0a0e1a; color: #e2e8f0; }
    .block-container { padding: 2rem 3rem; max-width: 1200px; }

    .hero-header {
        background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 50%, #0f172a 100%);
        border: 1px solid #3730a3; border-radius: 16px;
        padding: 2.5rem; text-align: center; margin-bottom: 2rem;
    }
    .hero-title {
        font-family: 'Share Tech Mono', monospace; font-size: 2rem;
        color: #818cf8; margin: 0; letter-spacing: 2px; text-transform: uppercase;
    }
    .hero-subtitle { color: #64748b; font-size: 0.9rem; margin-top: 0.5rem; letter-spacing: 1px; }
    .hero-badge {
        display: inline-block; background: rgba(99,102,241,0.15);
        border: 1px solid #4f46e5; color: #818cf8;
        font-family: 'Share Tech Mono', monospace; font-size: 0.7rem;
        padding: 3px 12px; border-radius: 20px; margin-top: 1rem; letter-spacing: 2px;
    }

    .verdict-phishing {
        background: linear-gradient(135deg, #1a0a0a, #2d0f0f);
        border: 1px solid #dc2626; border-radius: 14px;
        padding: 1.8rem; margin: 1rem 0;
        box-shadow: 0 0 30px rgba(220,38,38,0.15);
    }
    .verdict-safe {
        background: linear-gradient(135deg, #0a1a0f, #0f2d1a);
        border: 1px solid #16a34a; border-radius: 14px;
        padding: 1.8rem; margin: 1rem 0;
        box-shadow: 0 0 30px rgba(22,163,74,0.15);
    }
    .verdict-title { font-family: 'Share Tech Mono', monospace; font-size: 1.4rem; letter-spacing: 2px; margin: 0 0 0.5rem 0; }
    .verdict-phishing .verdict-title { color: #f87171; }
    .verdict-safe .verdict-title     { color: #4ade80; }
    .verdict-desc { color: #94a3b8; font-size: 0.85rem; margin: 0; }

    .tactic-pill {
        display: inline-block; background: rgba(220,38,38,0.1);
        border: 1px solid rgba(220,38,38,0.3); color: #fca5a5;
        font-family: 'Share Tech Mono', monospace; font-size: 0.75rem;
        padding: 3px 10px; border-radius: 20px; margin: 3px;
    }

    .section-header {
        font-family: 'Share Tech Mono', monospace; color: #475569;
        font-size: 0.7rem; letter-spacing: 3px; text-transform: uppercase;
        border-bottom: 1px solid #1e293b; padding-bottom: 0.5rem; margin: 1.5rem 0 1rem 0;
    }

    .stTextArea textarea {
        background: #0f172a !important; border: 1px solid #1e293b !important;
        border-radius: 10px !important; color: #e2e8f0 !important;
        font-family: 'Share Tech Mono', monospace !important; font-size: 0.85rem !important;
    }

    .stButton > button {
        background: linear-gradient(135deg, #4f46e5, #7c3aed) !important;
        color: white !important; border: none !important; border-radius: 10px !important;
        font-family: 'Share Tech Mono', monospace !important;
        font-size: 0.9rem !important; letter-spacing: 2px !important; width: 100% !important;
    }

    [data-testid="metric-container"] {
        background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 0.8rem;
    }
    [data-testid="metric-container"] label { color: #475569 !important; }
    [data-testid="metric-container"] [data-testid="stMetricValue"] { color: #818cf8 !important; }

    #MainMenu {visibility: hidden;} footer {visibility: hidden;}
</style>
""", unsafe_allow_html=True)


# ── Helpers ──────────────────────────────────────────────────────────────────

def clean_text(text):
    text = str(text)
    text = re.sub(r'http\S+|www\S+', ' URL_TOKEN ', text)
    text = re.sub(r'\S+@\S+', ' EMAIL_TOKEN ', text)
    text = re.sub(r'[^a-zA-Z\s]', ' ', text)
    text = re.sub(r'\s+', ' ', text)
    return text.lower().strip()


SOCIAL_PATTERNS = {
    'Urgency':    ['urgent','immediately','right now','expires today','act now',
                   'within 24 hours','last chance','deadline','limited time'],
    'Fear':       ['suspended','locked','unauthorized','suspicious activity',
                   'breach','hacked','compromised','blocked','terminated'],
    'Authority':  ['irs','fbi','government','legal action','court','official notice',
                   'compliance','ceo','it department'],
    'Scarcity':   ['limited','only a few','exclusive','selected users','only 3 spots'],
    'Reward':     ['winner','you have won','congratulations','free gift','cash prize',
                   'lottery','reward','unclaimed','prize'],
    'Credential': ['verify','confirm your','enter your password','login details',
                   'account credentials','click here','validate'],
}

def detect_tactics(text):
    t = text.lower()
    return {tactic: [k for k in kws if k in t]
            for tactic, kws in SOCIAL_PATTERNS.items()
            if any(k in t for k in kws)}


def analyze_urls(text):
    urls  = re.findall(r'https?://\S+|www\.\S+|bit\.ly\S+', text)
    flags, score = [], 0
    SUSPICIOUS_TLDS = {'.xyz','.top','.club','.online','.site','.tk','.ml','.ga','.cf'}
    SHORTENERS      = {'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly'}
    BRANDS          = {'paypal','amazon','google','apple','microsoft','netflix','facebook','bank','chase'}
    for url in urls:
        ul = url.lower()
        for brand in BRANDS:
            if brand in ul:
                flags.append(f"Brand keyword `{brand}` found in URL"); score += 30
        for tld in SUSPICIOUS_TLDS:
            if tld in ul:
                flags.append(f"Suspicious TLD `{tld}` detected"); score += 20
        for sh in SHORTENERS:
            if sh in ul:
                flags.append(f"URL shortener `{sh}` — destination hidden"); score += 25
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            flags.append("IP address used instead of a real domain"); score += 40
    return urls, flags, min(score, 100)


# ── SQLite ────────────────────────────────────────────────────────────────────

def init_db():
    conn = sqlite3.connect("feedback.db")
    conn.execute("""CREATE TABLE IF NOT EXISTS feedback
        (id INTEGER PRIMARY KEY AUTOINCREMENT, email_text TEXT,
         predicted TEXT, user_correction TEXT, timestamp TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS scan_history
        (id INTEGER PRIMARY KEY AUTOINCREMENT, verdict TEXT,
         confidence REAL, timestamp TEXT)""")
    conn.commit(); conn.close()

def save_feedback(text, predicted, correction):
    conn = sqlite3.connect("feedback.db")
    conn.execute("INSERT INTO feedback VALUES (NULL,?,?,?,?)",
                 (text, predicted, correction, str(datetime.datetime.now())))
    conn.commit(); conn.close()

def save_scan(verdict, confidence):
    conn = sqlite3.connect("feedback.db")
    conn.execute("INSERT INTO scan_history VALUES (NULL,?,?,?)",
                 (verdict, confidence, str(datetime.datetime.now())))
    conn.commit(); conn.close()

def get_stats():
    try:
        conn = sqlite3.connect("feedback.db")
        df   = pd.read_sql("SELECT * FROM scan_history", conn)
        conn.close(); return df
    except: return pd.DataFrame()

init_db()


# ── Load Model ────────────────────────────────────────────────────────────────

@st.cache_resource
def load_assets():
    return joblib.load("phishing_model.pkl"), joblib.load("tfidf_vectorizer.pkl")


# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown('<p class="section-header">⚙ SYSTEM STATUS</p>', unsafe_allow_html=True)
    try:
        load_assets()
        st.success("🟢 Model Loaded & Ready")
    except:
        st.error("🔴 Model Not Found")
        st.caption("Run `python train.py` first")

    st.markdown('<p class="section-header">📊 SESSION STATS</p>', unsafe_allow_html=True)
    sdf = get_stats()
    if not sdf.empty:
        total    = len(sdf)
        phishing = (sdf['verdict'] == 'Phishing Email').sum()
        st.metric("Total Scans",     total)
        st.metric("Threats Caught",  int(phishing))
        st.metric("Safe Verified",   int(total - phishing))
        st.metric("Threat Rate",     f"{phishing/total*100:.0f}%")
    else:
        st.caption("No scans yet.")

    st.markdown('<p class="section-header">ℹ ABOUT</p>', unsafe_allow_html=True)
    st.caption("NLP + Random Forest trained on 18,000+ real emails. Detects phishing, social engineering & credential harvesting.")
    st.caption("v2.0 — Enhanced Edition")


# ── Hero ──────────────────────────────────────────────────────────────────────

st.markdown("""
<div class="hero-header">
    <p class="hero-title">🛡️ AI Phishing Shield</p>
    <p class="hero-subtitle">NLP-POWERED THREAT DETECTION ENGINE</p>
    <span class="hero-badge">FORENSIC ANALYSIS SYSTEM v2.0</span>
</div>
""", unsafe_allow_html=True)


# ── Tabs ──────────────────────────────────────────────────────────────────────

tab1, tab2, tab3 = st.tabs(["🔍 Single Scanner", "📁 Batch Scanner", "📈 Analytics"])


# ═══════════════════════════════════
# TAB 1 — SINGLE SCANNER
# ═══════════════════════════════════

with tab1:
    try:
        model, vectorizer = load_assets()

        st.markdown('<p class="section-header">📝 INPUT CONSOLE</p>', unsafe_allow_html=True)
        user_input = st.text_area("Email content:", placeholder="Paste full email text here...",
                                  height=200, label_visibility="collapsed")

        col1, col2 = st.columns([3, 1])
        with col1: scan = st.button("🔍 EXECUTE FORENSIC SCAN", use_container_width=True)
        with col2: st.caption(f"📝 {len(user_input.split())} words" if user_input.strip() else "📝 0 words")

        if scan:
            if not user_input.strip():
                st.warning("⚠️ Please paste email content before scanning.")
            else:
                with st.spinner("🔬 Running forensic analysis..."):
                    cleaned    = clean_text(user_input)
                    X_vec      = vectorizer.transform([cleaned])
                    prediction = model.predict(X_vec)[0]
                    confidence = model.predict_proba(X_vec)[0]
                    classes    = list(model.classes_)
                    phish_conf = confidence[classes.index('Phishing Email')]
                    safe_conf  = confidence[classes.index('Safe Email')]
                    tactics    = detect_tactics(user_input)
                    urls, url_flags, url_risk = analyze_urls(user_input)
                    save_scan(prediction, phish_conf)

                st.markdown('<p class="section-header">📋 FORENSIC VERDICT</p>', unsafe_allow_html=True)

                if prediction == 'Phishing Email':
                    st.markdown("""<div class="verdict-phishing">
                        <p class="verdict-title">🚨 PHISHING / THREAT DETECTED</p>
                        <p class="verdict-desc">Text patterns match known phishing signatures —
                        urgency triggers, credential harvesting language, or deceptive URLs detected.</p>
                    </div>""", unsafe_allow_html=True)
                else:
                    st.markdown("""<div class="verdict-safe">
                        <p class="verdict-title">✅ SAFE EMAIL VERIFIED</p>
                        <p class="verdict-desc">No significant phishing patterns detected.
                        Text aligns with legitimate communication signatures.</p>
                    </div>""", unsafe_allow_html=True)

                # Metrics
                st.markdown('<p class="section-header">📊 CONFIDENCE METRICS</p>', unsafe_allow_html=True)
                m1, m2, m3, m4 = st.columns(4)
                m1.metric("🎯 Phishing Risk",  f"{phish_conf*100:.1f}%")
                m2.metric("✅ Safe Score",      f"{safe_conf*100:.1f}%")
                m3.metric("🔗 URLs Found",      len(urls))
                m4.metric("🧠 Tactics Found",   len(tactics))

                # Gauge
                fig = go.Figure(go.Indicator(
                    mode="gauge+number", value=phish_conf*100,
                    title={'text': "Threat Level", 'font': {'color':'#94a3b8','size':14}},
                    number={'suffix':'%','font':{'color':'#e2e8f0','size':28}},
                    gauge={
                        'axis':  {'range':[0,100],'tickcolor':'#334155'},
                        'bar':   {'color':'#dc2626' if phish_conf>0.5 else '#16a34a'},
                        'bgcolor':'#0f172a','bordercolor':'#1e293b',
                        'steps': [{'range':[0,40],'color':'#052e16'},
                                  {'range':[40,65],'color':'#422006'},
                                  {'range':[65,100],'color':'#450a0a'}],
                        'threshold':{'line':{'color':'#f59e0b','width':3},'thickness':0.75,'value':50}
                    }
                ))
                fig.update_layout(height=260, paper_bgcolor='#0a0e1a',
                                  font_color='#94a3b8', margin=dict(l=30,r=30,t=50,b=10))
                st.plotly_chart(fig, use_container_width=True)

                # Tactics
                if tactics:
                    st.markdown('<p class="section-header">🧠 SOCIAL ENGINEERING TACTICS</p>', unsafe_allow_html=True)
                    html = ""
                    for tactic, words in tactics.items():
                        html += f'<b style="color:#94a3b8;font-size:0.8rem">{tactic}:</b> '
                        html += "".join(f'<span class="tactic-pill">{w}</span>' for w in words) + "<br>"
                    st.markdown(html, unsafe_allow_html=True)

                # URL analysis
                if urls:
                    st.markdown('<p class="section-header">🔗 URL INTELLIGENCE</p>', unsafe_allow_html=True)
                    if url_flags:
                        for flag in url_flags: st.error(f"⚠️ {flag}")
                    else:
                        st.success("✅ No suspicious URL patterns detected.")
                    with st.expander(f"View {len(urls)} URL(s)"):
                        for u in urls: st.code(u)

                # Feedback
                st.markdown('<p class="section-header">📣 WAS THIS CORRECT?</p>', unsafe_allow_html=True)
                fb1, fb2 = st.columns(2)
                if fb1.button("✅ Yes, Correct"):
                    save_feedback(user_input, prediction, prediction)
                    st.success("Feedback saved — thank you!")
                if fb2.button("❌ No, Wrong"):
                    correction = 'Safe Email' if prediction=='Phishing Email' else 'Phishing Email'
                    save_feedback(user_input, prediction, correction)
                    st.warning(f"Noted as {correction}. Helps improve the model.")

    except FileNotFoundError:
        st.error("❌ Model not found. Run `python train.py` first.")


# ═══════════════════════════════════
# TAB 2 — BATCH SCANNER
# ═══════════════════════════════════

with tab2:
    st.markdown('<p class="section-header">📁 BATCH EMAIL SCANNER</p>', unsafe_allow_html=True)
    st.caption("Upload a CSV with a column named `Email Text` to scan multiple emails at once.")

    uploaded = st.file_uploader("Upload CSV", type=['csv'], label_visibility="collapsed")
    if uploaded:
        try:
            model, vectorizer = load_assets()
            df_b = pd.read_csv(uploaded).dropna(subset=['Email Text']) if 'Email Text' in pd.read_csv(uploaded).columns else None

            if df_b is None:
                st.error("❌ CSV must have a column named `Email Text`")
            else:
                with st.spinner(f"Scanning {len(df_b)} emails..."):
                    X_b       = vectorizer.transform(df_b['Email Text'].apply(clean_text))
                    preds     = model.predict(X_b)
                    probs     = model.predict_proba(X_b)
                    classes   = list(model.classes_)
                    pidx      = classes.index('Phishing Email')
                    df_b['Verdict']         = preds
                    df_b['Phishing Risk %'] = [f"{p[pidx]*100:.1f}%" for p in probs]
                    df_b['Status']          = ['🚨 THREAT' if p=='Phishing Email' else '✅ Safe' for p in preds]

                total_b  = len(df_b)
                phish_b  = (df_b['Verdict']=='Phishing Email').sum()

                b1,b2,b3,b4 = st.columns(4)
                b1.metric("📧 Scanned",    total_b)
                b2.metric("🚨 Threats",    int(phish_b))
                b3.metric("✅ Safe",        int(total_b-phish_b))
                b4.metric("🎯 Threat Rate", f"{phish_b/total_b*100:.1f}%")

                fig_pie = go.Figure(go.Pie(
                    labels=['Phishing','Safe'], values=[phish_b, total_b-phish_b],
                    hole=0.5, marker_colors=['#dc2626','#16a34a']
                ))
                fig_pie.update_layout(paper_bgcolor='#0a0e1a', font_color='#94a3b8',
                                      height=280, margin=dict(l=0,r=0,t=30,b=0))
                st.plotly_chart(fig_pie, use_container_width=True)

                st.dataframe(df_b[['Email Text','Status','Phishing Risk %']].head(100),
                             use_container_width=True, height=350)
                st.download_button("⬇️ Download Results CSV", df_b.to_csv(index=False),
                                   "scan_results.csv","text/csv", use_container_width=True)

        except FileNotFoundError:
            st.error("❌ Model not found. Run `python train.py` first.")


# ═══════════════════════════════════
# TAB 3 — ANALYTICS
# ═══════════════════════════════════

with tab3:
    st.markdown('<p class="section-header">📈 SCAN ANALYTICS</p>', unsafe_allow_html=True)
    adf = get_stats()

    if adf.empty:
        st.info("📊 No scan data yet. Run some scans in the Single Scanner tab first.")
    else:
        adf['timestamp'] = pd.to_datetime(adf['timestamp'])

        c1, c2 = st.columns(2)
        with c1:
            vc = adf['verdict'].value_counts().reset_index()
            vc.columns = ['Verdict','Count']
            fig_bar = px.bar(vc, x='Verdict', y='Count', color='Verdict',
                             color_discrete_map={'Phishing Email':'#dc2626','Safe Email':'#16a34a'},
                             title='Results Distribution')
            fig_bar.update_layout(paper_bgcolor='#0a0e1a', plot_bgcolor='#0f172a',
                                  font_color='#94a3b8', showlegend=False, title_font_color='#94a3b8')
            st.plotly_chart(fig_bar, use_container_width=True)

        with c2:
            fig_hist = px.histogram(adf, x='confidence', nbins=20, color='verdict',
                                    color_discrete_map={'Phishing Email':'#dc2626','Safe Email':'#16a34a'},
                                    title='Confidence Score Distribution', barmode='overlay')
            fig_hist.update_layout(paper_bgcolor='#0a0e1a', plot_bgcolor='#0f172a',
                                   font_color='#94a3b8', title_font_color='#94a3b8')
            st.plotly_chart(fig_hist, use_container_width=True)

        if len(adf) > 1:
            fig_line = px.scatter(adf.sort_values('timestamp'), x='timestamp', y='confidence',
                                  color='verdict',
                                  color_discrete_map={'Phishing Email':'#dc2626','Safe Email':'#16a34a'},
                                  title='Scan Timeline — Confidence Over Time')
            fig_line.update_layout(paper_bgcolor='#0a0e1a', plot_bgcolor='#0f172a',
                                   font_color='#94a3b8', title_font_color='#94a3b8')
            st.plotly_chart(fig_line, use_container_width=True)

        st.markdown('<p class="section-header">📋 RECENT SCANS</p>', unsafe_allow_html=True)
        st.dataframe(adf[['timestamp','verdict','confidence']].tail(20).sort_values('timestamp',ascending=False),
                     use_container_width=True)