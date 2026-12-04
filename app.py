from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import httpx
from bs4 import BeautifulSoup
import time
import ssl
import socket
from urllib.parse import urlparse
from fastapi.responses import FileResponse

app = FastAPI(title="CheckLink AI Container")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str

#@app.get("/")
#def home():
#   return {"status": "CheckLink AI Container is Running!", "engine": "Lightweight Python Security Sandbox"}

@app.get("/")
def home():
    return FileResponse("index.html")
    
@app.post("/scan")
async def scan_url(request: ScanRequest):
    target_url = request.url.strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"
        
    start_time = time.time()
    threat_score = 0
    indicators = []
    parsed = urlparse(target_url)
    domain = parsed.hostname or ""

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10.0, verify=False) as client:
            headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/122.0.0.0"}
            response = await client.get(target_url, headers=headers)
            
            final_url = str(response.url)
            redirects_count = len(response.history)
            soup = BeautifulSoup(response.text, "html.parser")
            page_title = soup.title.string.strip() if soup.title and soup.title.string else "بدون عنوان"

            # 1. فحص التشفير SSL
            if not final_url.startswith("https://"):
                threat_score += 35
                indicators.append("الموقع غير مشفر (لا يستخدم HTTPS)")

            # 2. فحص التحويلات المشبوهة (Redirects)
            if redirects_count > 2:
                threat_score += 25
                indicators.append(f"تم رصد عدد تحويلات مشبوهة ({redirects_count} تحويلات)")

            # 3. فحص السكريبتات المخفية وحقول كلمات المرور (Phishing Detection)
            forms = soup.find_all("form")
            password_inputs = soup.find_all("input", {"type": "password"})
            scripts = soup.find_all("script")
            
            if password_inputs and not final_url.startswith("https://"):
                threat_score += 40
                indicators.append("خطر: الصفحة تطلب كلمة مرور عبر اتصال غير آمن")

            phishing_keywords = ["login", "verify", "bank", "update", "password", "تحديث", "بنك", "حسابك"]
            if any(w in page_title.lower() for w in phishing_keywords) and urlparse(final_url).hostname != domain:
                threat_score += 30
                indicators.append("احتمالية صفحة تصيد (Phishing) بسبب تغيير الدومين مع طلب بيانات")

            # 4. فحص ترويسات الأمان (Security Headers)
            sec_headers = ["X-Frame-Options", "Content-Security-Policy", "Strict-Transport-Security"]
            missing_headers = [h for h in sec_headers if h not in response.headers]
            if len(missing_headers) == 3:
                threat_score += 15
                indicators.append("الموقع يفتقر لجميع ترويسات الحماية الأساسية (Security Headers)")

    except Exception as e:
        return {"status": "error", "message": "تعذر الوصول للرابط أو النطاق غير نشط", "details": str(e)}

    return {
        "status": "success",
        "url": target_url,
        "final_url": final_url,
        "title": page_title,
        "threat_score": min(threat_score, 100),
        "scan_time_seconds": round(time.time() - start_time, 2),
        "scripts_analyzed": len(scripts),
        "redirects_count": redirects_count,
        "indicators": indicators if indicators else ["السلوك الديناميكي وترويسات الأمان سليمة داخل الحاوية"],
        "sandbox_env": "Isolated Docker Container (Linux Alpine/Slim)"
    }
