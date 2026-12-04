from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from playwright.async_api import async_playwright
import time

app = FastAPI(title="CheckLink AI Container")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str

@app.get("/")
def home():
    return {"status": "CheckLink AI Container is Running!", "engine": "Playwright Sandboxed"}

@app.post("/scan")
async def scan_url(request: ScanRequest):
    target_url = request.url if request.url.startswith("http") else f"https://{request.url}"
    start_time = time.time()
    threat_score = 0
    indicators = []
    redirects = []
    downloads_detected = []

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=["--no-sandbox"])
            context = await browser.new_context(user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0")
            page = await context.new_page()

            page.on("download", lambda download: downloads_detected.append(download.url))
            page.on("response", lambda response: redirects.append(response.url) if response.status in [301, 302] else None)

            await page.goto(target_url, timeout=15000, wait_until="domcontentloaded")
            page_title = await page.title()
            final_url = page.url

            if not final_url.startswith("https://"):
                threat_score += 35
                indicators.append("الموقع غير مشفر (لا يستخدم HTTPS)")
            if len(redirects) > 2:
                threat_score += 25
                indicators.append(f"تم رصد تحويلات مشبوهة ({len(redirects)} تحويلات)")
            if downloads_detected:
                threat_score += 50
                indicators.append("تحذير: الموقع يحاول تحميل ملفات تلقائياً في الخلفية")

            await browser.close()
    except Exception as e:
        return {"status": "error", "message": "تعذر الوصول للرابط", "details": str(e)}

    return {
        "status": "success",
        "url": target_url,
        "final_url": final_url,
        "title": page_title,
        "threat_score": min(threat_score, 100),
        "scan_time_seconds": round(time.time() - start_time, 2),
        "indicators": indicators if indicators else ["السلوك الديناميكي للصفحة آمن داخل الحاوية"],
        "sandbox_env": "Isolated Docker Chromium Container"
    }
