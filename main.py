from fastapi import FastAPI
from pydantic import BaseModel
from urllib.parse import urlparse
import re

app = FastAPI(title="Phishing Detector API")

class ScanRequest(BaseModel):
    url: str

class ScanResponse(BaseModel):
    url: str
    risk_score: int
    status: str
    reasons: list[str]
    credits: str

def analyze_url(url: str):
    reasons = []
    score = 0

    url_lower = url.lower()
    parsed = urlparse(url_lower)
    hostname = parsed.hostname or ""

    # 1. IP em vez de domínio
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname):
        reasons.append("URL usa endereço IP em vez de domínio")
        score += 30

    # 2. Sem HTTPS
    if parsed.scheme != "https":
        reasons.append("Conexão não é segura (sem HTTPS)")
        score += 20

    # 3. Palavras suspeitas
    suspicious_words = ["login", "verify", "secure", "account", "update", "bank", "paypal", "signin", "confirm"]
    for word in suspicious_words:
        if word in url_lower:
            reasons.append(f"Palavra suspeita encontrada: '{word}'")
            score += 15
            break

    # 4. Encurtadores
    shorteners = ["bit.ly", "tinyurl", "goo.gl", "ow.ly", "t.co", "is.gd", "buff.ly"]
    if any(s in hostname for s in shorteners):
        reasons.append("URL usa encurtador de link (pode esconder destino real)")
        score += 25

    # 5. Muitos subdomínios
    if hostname.count(".") > 3:
        reasons.append("Muitos subdomínios (possível falsificação)")
        score += 15

    # 6. URL muito longa
    if len(url) > 75:
        reasons.append("URL muito longa")
        score += 10

    score = min(score, 100)

    if score >= 50:
        status = "PHISHING"
    elif score >= 25:
        status = "SUSPEITO"
    else:
        status = "SEGURO"

    if not reasons:
        reasons.append("Nenhuma característica suspeita encontrada")

    return score, status, reasons

@app.post("/scan", response_model=ScanResponse)
def scan_url(request: ScanRequest):
    score, status, reasons = analyze_url(request.url)
    return ScanResponse(
        url=request.url,
        risk_score=score,
        status=status,
        reasons=reasons,
        credits="Desenvolvido por Star One Developed - Ronaldo Ambriz"
    )

@app.get("/health")
def health():
    return {"status": "ok", "credits": "Desenvolvido por Star One Developed - Ronaldo Ambriz"}
