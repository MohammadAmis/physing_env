# detection.py
import os
import pickle
import numpy as np
import pandas as pd
from utils.feature import FeatureExtraction  # Make sure this import works in your project structure

# Path to the trained model
MODEL_PATH = os.path.join(os.path.dirname(__file__), '..', 'model', 'model.pkl')

# Load the model once at import
try:
    with open(MODEL_PATH, 'rb') as f:
        model = pickle.load(f)
except Exception as e:
    print("Error loading model:", e)
    model = None

def predict_phishing(url):
    """
    Predict whether a URL is phishing.
    Returns:
        - isPhishing: Boolean
        - confidence: float (0-1)
        - features: list of feature values
        - message: human-readable string
    """
    if model is None:
        raise Exception("Model not loaded. Cannot perform prediction.")

    # Extract features
    obj = FeatureExtraction(url)
    features = obj.getFeaturesList()

    if len(features) != 30:
        raise ValueError(f"Extracted {len(features)} features; expected 30.")

    # Convert to DataFrame
    feature_names = [
        "UsingIP", "LongURL", "ShortURL", "Symbol@", "Redirecting//",
        "PrefixSuffix-", "SubDomains", "HTTPS", "DomainRegLen", "Favicon",
        "NonStdPort", "HTTPSDomainURL", "RequestURL", "AnchorURL", "LinksInScriptTags",
        "ServerFormHandler", "InfoEmail", "AbnormalURL", "WebsiteForwarding", "StatusBarCust",
        "DisableRightClick", "UsingPopupWindow", "IframeRedirection", "AgeofDomain",
        "DNSRecording", "WebsiteTraffic", "PageRank", "GoogleIndex", "LinksPointingToPage",
        "StatsReport"
    ]
    df_features = pd.DataFrame([features], columns=feature_names)

    # Prediction
    try:
        prediction = model.predict(df_features)[0]
    except Exception as e:
        raise Exception(f"Model prediction failed: {e}")

    # Interpret prediction
    is_phishing = True if prediction == -1 else False

    # Confidence
    confidence = None
    if hasattr(model, "predict_proba"):
        try:
            proba = model.predict_proba(df_features)[0]
            # Assuming classes_ = [-1, 1] with -1 = phishing, 1 = safe
            if list(model.classes_) == [-1, 1]:
                confidence = proba[0] if is_phishing else proba[1]
            else:
                # fallback
                confidence = max(proba)
        except Exception:
            confidence = None
    else:
        confidence = 1.0 if not is_phishing else 0.0

    message = "The URL appears to be malicious." if is_phishing else "The URL appears to be safe."
    if confidence is not None:
        message += f" (Confidence: {confidence:.2f})"

    return {
        'isPhishing': is_phishing,
        'confidence': confidence,
        'features': features,
        'message': message
    }
