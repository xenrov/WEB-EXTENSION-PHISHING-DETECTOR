from flask import Flask, request, jsonify
from flask_cors import CORS
from feature_extractor import PhishingFeatureExtractor
import tldextract
import joblib
import pandas as pd
import os
import sys
import io

# Fix Windows terminal encoding so emoji prints don't crash
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

# Use bundled TLD list — disable network fetch to prevent hanging on startup
try:
    _tld = tldextract.TLDExtract(update=False)  # type: ignore[unexpected-keyword]
except Exception:
    _tld = tldextract.extract  # fallback

app = Flask(__name__)
CORS(app)  # Allows Chrome Extension to talk to this server
import logging
logging.basicConfig(level=logging.INFO)

extractor = PhishingFeatureExtractor()

# Load the trained model and the saved feature name list
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH        = os.path.join(BASE_DIR, 'model.pkl')
FEATURE_NAMES_PATH = os.path.join(BASE_DIR, 'feature_names.pkl')

model         = None
feature_names = None

try:
    if os.path.exists(MODEL_PATH):
        model = joblib.load(MODEL_PATH)
        print(f"✅ Loaded model from {MODEL_PATH}")
    else:
        print(f"⚠️ model.pkl not found — using rule-based fallback.")
except Exception as e:
    print(f"⚠️ Error loading model: {e}")

try:
    if os.path.exists(FEATURE_NAMES_PATH):
        feature_names = joblib.load(FEATURE_NAMES_PATH)
        print(f"✅ Loaded {len(feature_names)} feature names from feature_names.pkl")
    else:
        print(f"⚠️ feature_names.pkl not found — column order may be wrong!")
except Exception as e:
    print(f"⚠️ Error loading feature names: {e}")

# ── WHITELIST CONFIGURATION ──────────────────────────────────────────────────
# Layer 1: Entire TLD namespaces that are always trusted
TRUSTED_TLDS = {'gov.my', 'edu.my'}

# Layer 2: Trusted domain names (just the SLD, e.g. "maybank2u" not "maybank2u.com.my")
TRUSTED_DOMAINS = {
    # Malaysian Banks
    "maybank2u", "cimbclicks", "cimb", "rhbgroup", "hongleong",
    "pbebank", "ambank", "affinbank", "bsn", "muamalat",
    # Global Tech / Social
    "google", "facebook", "youtube", "microsoft", "apple",
    "linkedin", "twitter", "x", "instagram", "tiktok",
    "snapchat", "pinterest", "whatsapp", "telegram", "threads",
    "twitch", "tumblr", "wechat", "line",
    "github", "stackoverflow", "reddit", "wikipedia",
    "amazon", "netflix", "spotify",
    # AI Services (long UUID-based URLs look like phishing but are legit)
    "claude", "anthropic", "openai", "chatgpt", "gemini",
    "notion", "canva", "figma", "slack", "discord", "zoom",
    "dropbox", "onedrive", "drive",
    # Malaysian services
    "shopee", "lazada", "grabpay", "touchngo", "grab",
    "astro", "unifi", "maxis", "celcom", "digi",
}

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok", "model_loaded": model is not None})

@app.route('/scan', methods=['POST'])
def scan_url():
    try:
        # Log incoming request body to help debug unreachable/backend issues
        try:
            body_text = request.get_data(as_text=True)
        except Exception:
            body_text = '<unreadable>'
        app.logger.info(f"Received /scan request from {request.remote_addr}: {body_text}")

        data = request.json
        url = data.get('url', '')
        
        # Validate URL
        if not url:
            return jsonify({
                "error": "No URL provided",
                "is_phishing": False
            }), 400
        
        # Skip browser internal pages
        if url.startswith('chrome://') or url.startswith('chrome-extension://') or url.startswith('edge://'):
            return jsonify({
                "url": url,
                "is_phishing": False,
                "message": "Cannot scan browser internal pages",
                "features": {}
            })

        # ── WHITELIST CHECK ──────────────────────────────────────────
        ext    = _tld(url)
        suffix = ext.suffix.lower()
        domain = ext.domain.lower()

        # Layer 1: ALL *.gov.my and *.edu.my are automatically trusted
        if suffix in TRUSTED_TLDS:
            app.logger.info(f"SCAN: {url} | Result: SAFE (Whitelisted TLD: .{suffix}) | ML skipped")
            return jsonify({
                "url": url,
                "is_phishing": False,
                "is_suspicious": False,
                "risk_score": 0,
                "confidence": f"100% (Trusted TLD: .{suffix})",
                "features": {}
            })

        # Layer 2: Known trusted domains by SLD name
        if domain in TRUSTED_DOMAINS:
            app.logger.info(f"SCAN: {url} | Result: SAFE (Whitelisted: {domain}) | ML skipped")
            return jsonify({
                "url": url,
                "is_phishing": False,
                "is_suspicious": False,
                "risk_score": 0,
                "confidence": f"100% (Whitelisted: {domain})",
                "features": {}
            })

        # ── EXTRACT FEATURES ─────────────────────────────────────────
        features = extractor.extract_features(url)
        
        # --- 3. USE MACHINE LEARNING MODEL OR FALLBACK TO RULES ---
        risk_score = 0
        risk_factors = []
        is_phishing = False
        is_suspicious = False
        
        if model is not None:
            # === USE ML MODEL ===
            # Build DataFrame and reorder columns to match training order exactly
            features_df = pd.DataFrame([features])
            if feature_names is not None:
                # Add any missing columns as 0, then reorder
                for col in feature_names:
                    if col not in features_df.columns:
                        features_df[col] = 0
                features_df = features_df[feature_names]

            # Probabilities: [prob_safe, prob_phishing]
            prediction_proba = model.predict_proba(features_df)[0]
            risk_score = int(prediction_proba[1] * 100)
            prediction = model.predict(features_df)[0]

            if prediction == 1:
                risk_factors.append(
                    f"ML Model detected phishing pattern (confidence: {risk_score}%)"
                )

            # Three-tier classification
            if risk_score >= 70:
                is_phishing = True
                is_suspicious = False
            elif risk_score >= 40:
                is_phishing = False
                is_suspicious = True
            else:
                is_phishing = False
                is_suspicious = False
        
        else:
            # === FALLBACK: RULE-BASED DETECTION ===
            # (Used when model.pkl is not available)
            
            # High Risk Indicators (30 points each)
            if "campaign" in url.lower():
                risk_score += 30
                risk_factors.append("Contains 'campaign'")
            
            if "login" in url.lower():
                risk_score += 30
                risk_factors.append("Contains 'login'")
            
            if features['uses_ip_address'] == 1:
                risk_score += 35
                risk_factors.append("Uses IP address instead of domain")
            
            # Medium Risk Indicators (15-20 points each)
            if features['count_dots'] > 3:
                risk_score += 20
                risk_factors.append(f"Excessive dots ({features['count_dots']})")
            
            if features['count_at'] > 0:
                risk_score += 25
                risk_factors.append("Contains @ symbol")
            
            if features['is_https'] == 0:
                risk_score += 15
                risk_factors.append("Not using HTTPS")
            
            # Low Risk Indicators (10 points each)
            if features['url_length'] > 75:
                risk_score += 10
                risk_factors.append(f"Very long URL ({features['url_length']} chars)")
            
            if features['count_hyphens'] > 3:
                risk_score += 10
                risk_factors.append(f"Many hyphens ({features['count_hyphens']})")
            
            # Cap at 100
            risk_score = min(risk_score, 100)
            
            # Determine classification
            if risk_score >= 70:
                is_phishing = True
                is_suspicious = False
            elif risk_score >= 40:
                is_phishing = False
                is_suspicious = True
            else:
                is_phishing = False
                is_suspicious = False
            
        response = {
            "url": url,
            "is_phishing": is_phishing,
            "is_suspicious": is_suspicious,
            "risk_score": risk_score,
            "risk_factors": risk_factors,
            "features": features,
            "model_used": "Random Forest" if model is not None else "Rule-based"
        }
        
        # ── SCAN LOG ─────────────────────────────────────────────────
        result_label = "PHISHING" if is_phishing else ("SUSPICIOUS" if is_suspicious else "SAFE")
        model_label = "Random Forest (ML)" if model is not None else "Rule-based (fallback)"
        
        # Pick out the most important features to display
        key_flags = [f"{k}={v}" for k, v in features.items()
                     if v == 1 and k.startswith(('has_', 'is_', 'uses_', 'tld_'))]
        
        app.logger.info(f"SCAN: {url} | Model: {model_label} | Risk: {risk_score}% | Result: {result_label}")
        if key_flags:
            app.logger.info(f"  Flags : {', '.join(key_flags)}")
        if risk_factors:
            app.logger.info(f"  Reason: {'; '.join(risk_factors)}")
        # ─────────────────────────────────────────────────────────────
        
        return jsonify(response)
    
    except Exception as e:
        print(f"Error scanning URL: {str(e)}")
        return jsonify({
            "error": str(e),
            "url": url if 'url' in locals() else '',
            "is_phishing": False
        }), 500

if __name__ == '__main__':
    # Bind to 0.0.0.0 so localhost and 127.0.0.1 both work and external testing is easier
    app.run(debug=True, host='0.0.0.0', port=5000)