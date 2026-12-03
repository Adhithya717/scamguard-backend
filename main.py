from fastapi import FastAPI, File, UploadFile, Form
from fastapi.middleware.cors import CORSMiddleware
import hashlib
import re
from typing import Optional
import os

app = FastAPI(title="ScamGuard API")

# Allow frontend to talk to backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["192.168.0.126"], # Vite default port
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory storage for scan history (Replace with PostgreSQL later)
scan_history = []

# --- 1. URL SCANNER ---
@app.post("/scan-url")
async def scan_url(url: str = Form(...)):
    # Smart local heuristic to detect phishing patterns
    threats = []
    
    # Check for IP address instead of domain name (common in phishing)
    if re.match(r"http[s]?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url):
        threats.append("URL uses an IP address instead of a domain name.")
        
    # Check for suspicious keywords
    suspicious_words = ["login", "verify", "secure", "bank", "update", "account", "suspend"]
    if any(word in url.lower() for word in suspicious_words):
        threats.append("URL contains suspicious keywords often used in phishing.")

    # Check for weird TLDs (Top Level Domains)
    suspicious_tlds = [".xyz", ".top", ".click", ".tk", ".ml"]
    if any(url.lower().endswith(tld) for tld in suspicious_tlds):
        threats.append("URL uses a high-risk Top Level Domain (TLD).")

    is_safe = len(threats) == 0
    result = {"url": url, "is_safe": is_safe, "threats": threats}
    scan_history.append({"type": "URL", "target": url, "status": "Safe" if is_safe else "Malicious"})
    return result

# --- 2. FILE SCANNER ---
@app.post("/scan-file")
async def scan_file(file: UploadFile = File(...)):
    contents = await file.read()
    # Calculate SHA-256 hash
    file_hash = hashlib.sha256(contents).hexdigest()
    
    # In a real app, you would send this hash to the VirusTotal API here.
    # For now, we simulate a check.
    is_malware = False 
    if "test_malware" in file.filename: # Just a dummy check for demo
        is_malware = True

    result = {
        "filename": file.filename,
        "sha256_hash": file_hash,
        "is_malware": is_malware,
        "message": "File is clean." if not is_malware else "WARNING: Malware detected!"
    }
    scan_history.append({"type": "File", "target": file.filename, "status": "Malware" if is_malware else "Clean"})
    return result

# --- 3. TEXT ANALYZER ---
@app.post("/analyze-text")
async def analyze_text(text: str = Form(...)):
    # Scam keywords and patterns
    scam_patterns = [
        r"\b(urgent|immediate|act now|expired)\b",
        r"\b(click here|claim prize|winner|congratulations)\b",
        r"\b(bank account|suspended|locked|verify identity)\b",
        r"\b(wire transfer|bitcoin|gift card)\b"
    ]
    
    matches = []
    for pattern in scam_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            matches.append(pattern)
            
    scam_score = min(len(matches) * 30, 100) # 30 points per match, max 100
    
    result = {
        "text": text,
        "scam_score": scam_score,
        "matches_found": len(matches),
        "verdict": "High Risk" if scam_score >= 60 else "Medium Risk" if scam_score >= 30 else "Low Risk"
    }
    scan_history.append({"type": "Text", "target": text[:50] + "...", "status": result["verdict"]})
    return result

# --- 4. HISTORY ---
@app.get("/history")
async def get_history():
    return scan_history[-10:] # Return last 10 scans