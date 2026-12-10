"""Simple, transparent rule-based checks. No submitted text is fetched or stored."""
from urllib.parse import urlparse
import ipaddress
import re

MESSAGE_CATEGORIES = {
    "fake authority": (20, ("cbi", "police", "customs", "narcotics", "rbi", "cyber cell", "court", "trai", "officer")),
    "threat": (20, ("arrest", "warrant", "case registered", "legal action", "account blocked", "account will be closed", "fir", "suspended")),
    "secrecy": (20, ("do not tell anyone", "don't disconnect", "stay on call", "confidential")),
    "payment demand": (25, ("transfer", "pay fine", "verification amount", "safe account", "security deposit", "gift card", "upi", "crypto")),
    "urgency": (10, ("urgent", "immediately", "within 2 hours", "today", "last warning")),
}
MESSAGE_EXTRAS = {"video call": (10, "video call"), "digital arrest": (10, "digital arrest"), "parcel": (10, "parcel"), "drugs": (10, "drugs")}
URL_WORDS = ("login", "verify", "kyc", "update", "secure", "bonus", "reward", "refund", "claim", "prize")
RISKY_TLDS = (".xyz", ".top", ".click", ".loan", ".work", ".invalid", ".test")
BRANDS = ("sbi", "hdfc", "paytm", "amazon", "gov", "bank")
OFFICIAL_DOMAINS = ("sbi.co.in", "hdfcbank.com", "paytm.com", "amazon.in", "amazon.com")
ANDROID_PERMISSION_GROUPS = {
    "sms": ("read_sms", "receive_sms", "send_sms"),
    "contacts": ("read_contacts",),
    "microphone": ("record_audio",),
    "location": ("access_fine_location",),
    "accessibility": ("bind_accessibility_service",),
    "overlay": ("system_alert_window",),
    "device admin": ("bind_device_admin",),
    "install packages": ("request_install_packages",),
}

def result(score, reasons):
    score = min(100, max(0, int(score)))
    label = "Safe" if score < 30 else "Suspicious" if score < 60 else "Malicious"
    action = {"Safe": "No major red flags found, but stay careful.", "Suspicious": "Verify through the official website, app or helpline.", "Malicious": "Do not reply, pay or share anything. Call 1930."}[label]
    return {"score": score, "label": label, "reasons": reasons, "action": action}

def analyze_message(text):
    s = text.lower(); score = 0; reasons = []; matches = 0
    for name, (weight, words) in MESSAGE_CATEGORIES.items():
        if any(w in s for w in words): score += weight; matches += 1; reasons.append(f"Message contains {name} language.")
    for name, (weight, word) in MESSAGE_EXTRAS.items():
        if word in s: score += weight; reasons.append(f"Message mentions {name}.")
    prize_hits = sum(w in s for w in ("won", "prize", "claim your reward"))
    if prize_hits: score += 15 * prize_hits; reasons.append("Message makes a prize or reward claim.")
    if re.search(r"\b(otp|pin|cvv|password|aadhaar)\b", s) and re.search(r"(share|send|tell|provide|give|enter|reply|submit).{0,45}\b(otp|pin|cvv|password|aadhaar)\b|\b(otp|pin|cvv|password|aadhaar)\b.{0,45}(share|send|tell|provide|give|enter|reply|submit)", s):
        score += 20; reasons.append("Message asks for sensitive identity or account information.")
    if matches >= 3: score += 15; reasons.append("Several scam warning categories appear together.")
    return result(score, reasons)

def analyze_url(text):
    raw = text.strip(); parsed = urlparse(raw if "://" in raw else "http://" + raw)
    host = (parsed.hostname or "").lower(); score = 0; reasons = []
    def add(points, reason):
        nonlocal score
        score += points; reasons.append(reason)
    try:
        ipaddress.ip_address(host); add(30, "URL uses an IP address instead of a domain name.")
    except ValueError: pass
    if "@" in raw: add(25, "URL contains an @ sign that can disguise its destination.")
    if len(raw) > 75: add(10, "URL is unusually long.")
    if host.count(".") >= 4: add(15, "Host has an unusually deep subdomain structure.")
    if "-" in host: add(10, "Host contains hyphens often used in lookalike domains.")
    matched_words = [w for w in URL_WORDS if w in raw.lower()]
    if matched_words:
        score += 15 * len(matched_words)
        reasons.append("URL contains commonly abused words: " + ", ".join(matched_words) + ".")
    if any(host.endswith(tld) for tld in RISKY_TLDS): add(20, "Host uses a higher-risk or reserved demonstration domain ending.")
    official = host in OFFICIAL_DOMAINS or host.endswith(".gov.in") or host == "sbi.co.in" or host.endswith(".sbi.co.in")
    if not official and any(brand in host for brand in BRANDS): add(30, "Domain includes a brand or government term but is not its listed official domain.")
    if host in ("bit.ly", "tinyurl.com") or host.endswith(".bit.ly") or host.endswith(".tinyurl.com"): add(15, "URL shortener destination is hidden.")
    if parsed.scheme.lower() != "https": add(5, "URL does not use HTTPS.")
    return result(score, reasons)

def analyze_app(name, package="", permissions=None, source="unknown"):
    permissions = permissions or []; normalized = set(); score = 0; reasons = []
    aliases = {"sms":"sms", "contacts":"contacts", "microphone":"microphone", "location":"location"}
    for raw in permissions:
        p = raw.lower().replace("android.permission.", "").replace("-", "_").replace(" ", "_")
        if p in aliases: normalized.add(aliases[p])
        for group, names in ANDROID_PERMISSION_GROUPS.items():
            if p in names: normalized.add(group)
    for group in ("sms", "contacts", "microphone", "location", "accessibility", "overlay", "device admin", "install packages"):
        if group in normalized:
            score += 10; reasons.append(f"App requests {group} access that deserves review.")
    if {"sms", "accessibility", "overlay"}.issubset(normalized): score += 30; reasons.append("SMS, accessibility and overlay access appear together.")
    if source.lower() != "play_store": score += 25; reasons.append("Install source is not the Play Store.")
    unofficial = not package.lower().startswith(("com.sbi.", "in.sbi.", "com.hdfc.", "com.paytm.", "com.amazon."))
    if any(w in name.lower() for w in ("sbi", "hdfc", "bank", "kyc", "gov", "aadhaar", "income tax")) and unofficial:
        score += 25; reasons.append("Name uses a bank or government term with an unofficial-looking package.")
    if any(w in name.lower() for w in ("torch", "flashlight", "wallpaper", "calculator", "notes")) and normalized.intersection({"sms", "contacts"}):
        score += 20; reasons.append("Utility app requests SMS or contacts access unrelated to its stated purpose.")
    checked = result(score, reasons); checked["risk_percent"] = checked["score"]
    return checked
