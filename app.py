from __future__ import annotations

import math
import os
import re
from collections import Counter, deque
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import joblib
import pandas as pd
from flask import Flask, jsonify, render_template, request


MODEL_DIR = Path(__file__).parent / "PhishGuard_Models"
URL_FEATURES = [
    "url_length",
    "dot_count",
    "url_entropy",
    "token_count",
    "subdomain_count",
    "query_param_count",
    "tld_length",
    "path_length",
    "has_hyphen_in_domain",
    "number_of_digits",
    "suspicious_file_extension",
    "domain_name_length",
    "percentage_numeric_chars",
]
SUSPICIOUS_EXTENSIONS = {
    ".apk",
    ".bat",
    ".dll",
    ".exe",
    ".hta",
    ".iso",
    ".jar",
    ".js",
    ".msi",
    ".ps1",
    ".scr",
    ".vbs",
    ".zip",
}
HISTORY_LIMIT = 10
MAX_URL_LENGTH = 4096
MAX_EMAIL_SUBJECT_LENGTH = 500
MAX_EMAIL_BODY_LENGTH = 20_000
MAX_EMAIL_ADDRESS_LENGTH = 320

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

history: deque[dict[str, object]] = deque(maxlen=HISTORY_LIMIT)
stats = {"analyzed": 0, "phishing": 0, "safe": 0}


@lru_cache(maxsize=1)
def load_models():
    url_model = joblib.load(MODEL_DIR / "phishguard_url_model.pkl")
    email_model = joblib.load(MODEL_DIR / "phishguard_email_model.pkl")
    email_preprocessor = joblib.load(
        MODEL_DIR / "phishguard_email_preprocessor.pkl"
    )
    saved_url_features = joblib.load(MODEL_DIR / "phishguard_url_features.pkl")
    if saved_url_features != URL_FEATURES:
        raise ValueError(
            "The URL feature list in the saved model does not match app.py."
        )
    return url_model, email_model, email_preprocessor


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def extract_url_features(value: str) -> dict[str, float]:
    url = value.strip()
    try:
        parsed = urlsplit(url if "://" in url else f"//{url}")
    except ValueError as exc:
        raise ValueError("Enter a valid URL.") from exc
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Enter a valid website link with a domain name.")
    labels = [label for label in host.split(".") if label]
    path = parsed.path
    numeric_count = sum(character.isdigit() for character in url)
    extension = Path(path.lower()).suffix

    return {
        "url_length": len(url),
        "dot_count": url.count("."),
        "url_entropy": _entropy(url),
        "token_count": len([token for token in re.split(r"[./?&=_-]+", url) if token]),
        "subdomain_count": max(len(labels) - 2, 0),
        "query_param_count": len(parse_qsl(parsed.query, keep_blank_values=True)),
        "tld_length": len(labels[-1]) if labels else 0,
        "path_length": len(path),
        "has_hyphen_in_domain": int("-" in host),
        "number_of_digits": numeric_count,
        "suspicious_file_extension": int(extension in SUSPICIOUS_EXTENSIONS),
        "domain_name_length": len(labels[-2]) if len(labels) >= 2 else len(host),
        "percentage_numeric_chars": (
            100 * numeric_count / len(url) if url else 0.0
        ),
    }


def extract_email_features(subject: str, body: str) -> dict[str, object]:
    return {
        "subject": subject,
        "body": body,
        "email_length": len(body),
        "word_count": len(re.findall(r"\b\w+\b", body)),
        "url_count": len(re.findall(r"https?://\S+", body, flags=re.IGNORECASE)),
        "exclamation_count": body.count("!"),
        "uppercase_count": sum(character.isupper() for character in body),
        "subject_length": len(subject),
    }


def _prediction_result(prediction: int) -> dict[str, object]:
    is_phishing = int(prediction) == 1
    return {
        "class": int(prediction),
        "is_phishing": is_phishing,
        "label": "Potentially Phishing" if is_phishing else "Likely Safe",
    }


def _record_analysis(kind: str, result: dict[str, object]) -> dict[str, object]:
    item = {
        "kind": kind,
        "label": result["label"],
        "is_phishing": result["is_phishing"],
        "time": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
    }
    history.appendleft(item)
    stats["analyzed"] += 1
    stats["phishing" if result["is_phishing"] else "safe"] += 1
    return item


def _read_text_field(
    payload: dict[str, object],
    field: str,
    max_length: int,
) -> tuple[str | None, tuple[object, int] | None]:
    value = payload.get(field, "")
    if not isinstance(value, str):
        return None, (jsonify(error=f"{field} must be text."), 400)
    if len(value) > max_length:
        return None, (
            jsonify(error=f"{field} must be {max_length} characters or fewer."),
            400,
        )
    return value, None


def _json_payload() -> tuple[dict[str, object] | None, tuple[object, int] | None]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None, (jsonify(error="Send the input as a JSON object."), 400)
    return payload, None


def _analysis_stats() -> dict[str, int]:
    return dict(stats)


@app.get("/")
def home():
    view = request.args.get("view", "overview")
    if view not in {"overview", "sandbox", "activity"}:
        view = "overview"
    return render_template(
        "index.html",
        view=view,
        stats=_analysis_stats(),
        history=list(history),
    )


@app.get("/health")
def health():
    load_models()
    return jsonify(status="ok")


@app.get("/api/activity")
def get_activity():
    return jsonify(stats=_analysis_stats(), history=list(history))


@app.post("/api/activity/clear")
def clear_activity():
    history.clear()
    stats.update(analyzed=0, phishing=0, safe=0)
    return jsonify(stats=_analysis_stats(), history=[])


@app.post("/api/predict/url")
def predict_url():
    payload, error = _json_payload()
    if error:
        return error

    url, error = _read_text_field(payload, "url", MAX_URL_LENGTH)
    if error:
        return error
    if not url.strip():
        return jsonify(error="Enter a URL to analyze."), 400

    url_model, _, _ = load_models()
    try:
        features = extract_url_features(url)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    feature_frame = pd.DataFrame([features], columns=URL_FEATURES)
    result = _prediction_result(url_model.predict(feature_frame)[0])
    result["kind"] = "URL"
    result["features"] = {
        "URL length": features["url_length"],
        "Subdomains": features["subdomain_count"],
        "Query parameters": features["query_param_count"],
        "Digits": features["number_of_digits"],
    }
    result["analysis"] = _record_analysis("URL", result)
    return jsonify(result=result, stats=_analysis_stats(), history=list(history))


@app.post("/api/predict/email")
def predict_email():
    payload, error = _json_payload()
    if error:
        return error

    subject, error = _read_text_field(
        payload,
        "subject",
        MAX_EMAIL_SUBJECT_LENGTH,
    )
    if error:
        return error
    body, error = _read_text_field(payload, "body", MAX_EMAIL_BODY_LENGTH)
    if error:
        return error
    sender, error = _read_text_field(
        payload,
        "sender",
        MAX_EMAIL_ADDRESS_LENGTH,
    )
    if error:
        return error
    recipient, error = _read_text_field(
        payload,
        "recipient",
        MAX_EMAIL_ADDRESS_LENGTH,
    )
    if error:
        return error
    website_link, error = _read_text_field(payload, "website_link", MAX_URL_LENGTH)
    if error:
        return error
    if not (subject.strip() or body.strip() or website_link.strip()):
        return jsonify(error="Enter email content or a website link to analyze."), 400

    url_features = None
    if website_link.strip():
        try:
            url_features = extract_url_features(website_link)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    url_model, email_model, email_preprocessor = load_models()
    checks = []
    features_summary = {}
    if subject.strip() or body.strip():
        email_features = extract_email_features(subject, body)
        email_frame = pd.DataFrame([email_features])
        transformed = email_preprocessor.transform(email_frame)
        email_check = _prediction_result(email_model.predict(transformed)[0])
        checks.append(
            {
                "model": "Email model",
                "label": email_check["label"],
                "is_phishing": email_check["is_phishing"],
            }
        )
        features_summary.update(
            {
                "Words": email_features["word_count"],
                "Links in message": email_features["url_count"],
                "Exclamation marks": email_features["exclamation_count"],
                "Email length": email_features["email_length"],
            }
        )

    if url_features is not None:
        url_frame = pd.DataFrame([url_features], columns=URL_FEATURES)
        url_check = _prediction_result(url_model.predict(url_frame)[0])
        checks.append(
            {
                "model": "Website link model",
                "label": url_check["label"],
                "is_phishing": url_check["is_phishing"],
            }
        )
        features_summary.update(
            {
                "Website URL length": url_features["url_length"],
                "URL subdomains": url_features["subdomain_count"],
                "URL query parameters": url_features["query_param_count"],
            }
        )

    result = _prediction_result(
        int(any(check["is_phishing"] for check in checks))
    )
    result["kind"] = "Email"
    result["checks"] = checks
    result["sender_provided"] = bool(sender.strip())
    result["recipient_provided"] = bool(recipient.strip())
    result["features"] = features_summary
    result["analysis"] = _record_analysis("Email", result)
    return jsonify(result=result, stats=_analysis_stats(), history=list(history))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5051")), debug=False)
