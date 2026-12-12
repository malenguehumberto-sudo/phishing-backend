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

def analyze_text_or_url(texto: str):
    reasons = []
    score = 0
    texto_lower = texto.lower()

    # --- REGRAS PARA URLs ---
    if "http" in texto_lower or "www." in texto_lower:
        parsed = urlparse(texto_lower)
        hostname = parsed.hostname or ""
        
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname):
            reasons.append("URL usa endereço IP em vez de domínio")
            score += 30
        if parsed.scheme != "https":
            reasons.append("Conexão não é segura (sem HTTPS)")
            score += 20
        shorteners = ["bit.ly", "tinyurl", "goo.gl", "t.co"]
        if any(s in hostname for s in shorteners):
            reasons.append("URL usa encurtador suspeito")
            score += 25

    # --- REGRAS PARA TEXTO (SMS / WhatsApp) ---
    palavras_urgencia = [
        "urgente", "bloqueado", "suspenso", "atualize", "verifique", 
        "clique aqui", "ganhou", "prémio", "sorteio", "dados", 
        "conta", "senha", "pin", "confirmar", "segurança", "banco", 
        "paypal", "mbway", "transferência", "multa", "fatura"
    ]
    for palavra in palavras_urgencia:
        if palavra in texto_lower:
            reasons.append(f"Palavra de risco detetada: '{palavra}'")
            score += 15 # Cada palavra suspeita soma 15 pontos
    
    # Se o texto tiver um link suspeito E palavras de urgência, o risco sobe muito
    if score >= 15 and ("http" in texto_lower):
        score += 15
        reasons.append("Mensagem contém link e apelo à ação")

    # --- CLASSIFICAÇÃO FINAL ---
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
    score, status, reasons = analyze_text_or_url(request.url)
    
    # IMPORTANTE: Isto vai aparecer nos logs do Render para você ver o que o app enviou
    print(f"Recebido: {request.url} | Classificado como: {status} ({score}%)")
    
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
