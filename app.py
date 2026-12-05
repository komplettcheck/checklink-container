from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import httpx
from bs4 import BeautifulSoup
import time
import math
import re
from urllib.parse import urlparse, parse_qs

app = FastAPI(title="CheckLink AI Container Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str

@app.get("/")
def serve_home():
    return FileResponse("index.html")

# === قواعد البيانات المحلية المترجمة من كود JS الأصلي ===
TRUSTED_DOMAINS = {
    "google.com", "youtube.com", "gmail.com", "microsoft.com", "live.com", "outlook.com",
    "office.com", "apple.com", "icloud.com", "amazon.com", "facebook.com", "instagram.com",
    "whatsapp.com", "twitter.com", "x.com", "tiktok.com", "linkedin.com", "telegram.org",
    "github.com", "wikipedia.org", "netflix.com", "spotify.com", "paypal.com", "binance.com",
    "nbe.com.eg", "banquemisr.com", "cibeg.com", "vodafone.com.eg", "te.eg", "orange.eg",
    "etisalat.eg", "fawry.com", "instapay.eg", "egypt.gov.eg", "zeroxslam.github.io"
}

USER_CONTENT_HOSTS = {
    "sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "firebaseapp.com",
    "web.app", "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app",
    "vercel.app", "herokuapp.com", "onrender.com", "glitch.me", "replit.dev", "blogspot.com",
    "wordpress.com", "wixsite.com", "notion.site", "amazonaws.com", "cloudfront.net",
    "azurewebsites.net", "linktr.ee", "canva.site", "000webhostapp.com"
}

TUNNEL_DOMAINS = {
    "ngrok.io", "ngrok-free.app", "ngrok-free.dev", "ngrok.app", "ngrok.dev",
    "trycloudflare.com", "loca.lt", "serveo.net", "pinggy.io", "localxpose.io",
    "lt.run", "nip.io", "sslip.io", "devtunnels.ms", "bore.pub", "zrok.io"
}

SHORTENER_DOMAINS = {
    "tinyurl.com", "bit.ly", "t.co", "ow.ly", "buff.ly", "is.gd", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "lnkd.in", "t.ly", "rb.gy", "goo.gl"
}

BAD_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click",
    "work", "rest", "icu", "cyou", "buzz", "cfd", "sbs", "monster", "pw", "vip"
}

BRANDS = {
    "paypal": ["paypal.com"], "google": ["google.com"], "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"], "microsoft": ["microsoft.com", "live.com", "outlook.com"],
    "apple": ["apple.com", "icloud.com"], "amazon": ["amazon.com"], "netflix": ["netflix.com"],
    "whatsapp": ["whatsapp.com"], "binance": ["binance.com"], "vodafone": ["vodafone.com.eg", "vodafone.com"],
    "fawry": ["fawry.com"], "instapay": ["instapay.eg"], "nbe": ["nbe.com.eg"],
    "banquemisr": ["banquemisr.com"], "cib": ["cibeg.com"]
}

KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update", "wallet",
    "password", "confirm", "billing", "recover", "suspend", "unlock", "banking", "prize", "reward"
]

def calc_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((count / len(s)) * math.log2(count / len(s)) for count in freq.values())

def levenshtein(a: str, b: str) -> int:
    m, n = len(a), len(b)
    dp = [[i] + [0] * n for i in range(m + 1)]
    for j in range(1, n + 1):
        dp[0][j] = j
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
    return dp[m][n]

def run_deception_dna(target_url: str, parsed):
    """ترجمة خوارزمية Deception DNA من الواجهة الأمامية إلى Python"""
    sigs = []
    host = (parsed.hostname or "").lower()
    parts = host.split(".")
    tld = parts[-1] if len(parts) >= 2 else ""
    sld = parts[-2] if len(parts) >= 2 else host
    reg = ".".join(parts[-2:]) if len(parts) >= 2 else host
    sub = ".".join(parts[:-2]) if len(parts) > 2 else ""

    if parsed.username:
        sigs.append({"key": "userinfo", "w": 60, "text": f"الرابط يحتوي على علامة @ للتمويه؛ الوجهة الفعلية هي {host}"})
    if "xn--" in host:
        sigs.append({"key": "punycode", "w": 45, "text": "النطاق يستخدم ترميز Punycode (xn--) لتقليد حروف مشابهة (Homograph)"})
    if any(ord(c) > 127 for c in host):
        sigs.append({"key": "nonAscii", "w": 45, "text": "النطاق يحتوي على أحرف غير لاتينية مموهة"})
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host):
        sigs.append({"key": "ip", "w": 40, "text": "الرابط يشير إلى عنوان IP مباشر بدلاً من اسم نطاق رسمي"})

    # كشف انتحال العلامات التجارية (Brand & Typosquatting)
    norm_sld = sld.replace("rn", "m").replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
    tokens = re.split(r"[.\-]", host)
    for brand, official_list in BRANDS.items():
        if any(host == off or host.endswith("." + off) for off in official_list):
            continue
        if brand in tokens:
            sigs.append({"key": "brand", "w": 55, "text": f"انتحال هوية: الرابط يستخدم اسم ({brand}) بينما النطاق الفعلي هو {reg}"})
            break
        if len(brand) >= 5 and (norm_sld == brand or (sld != brand and levenshtein(norm_sld, brand) <= 1)):
            sigs.append({"key": "typo", "w": 55, "text": f"تلاعب إملائي (Typosquatting): النطاق يحاكي العلامة التجارية ({brand})"})
            break

    if tld in BAD_TLDS:
        sigs.append({"key": "tld", "w": 15, "text": f"امتداد النطاق (.{tld}) شائع الاستخدام في حملات التصيد الاحتيالي"})
    if sub and len(sub.split(".")) >= 3:
        sigs.append({"key": "subs", "w": 15, "text": "تعدد النطاقات الفرعية (Subdomains) لإخفاء النطاق الحقيقي"})
    if host.count("-") >= 3:
        sigs.append({"key": "hyphens", "w": 10, "text": "كثرة الشرطات (-) في اسم النطاق وهو نمط تصيد معروف"})
    if len(sld) >= 8 and calc_entropy(sld) > 3.3 and not re.search(r"[aeiou]", sld[:3]):
        sigs.append({"key": "entropy", "w": 10, "text": "اسم النطاق يبدو عشوائياً ومولداً آلياً (High Entropy)"})
    if any(kw in (host + parsed.path).lower() for kw in KEYWORDS):
        sigs.append({"key": "kw", "w": 15, "text": "وجود كلمات حساسة (login / verify / wallet) داخل بنية الرابط"})
    if parsed.scheme == "http":
        sigs.append({"key": "http", "w": 15, "text": "الرابط غير مشفر (يستخدم بروتوكول HTTP)"})
    if re.search(r"[?&][a-z_]*(url|redirect|next|goto|return)=https?", parsed.query, re.I):
        sigs.append({"key": "redirect", "w": 15, "text": "الرابط يحتوي على معامل إعادة توجيه مفتوح (Open Redirect)"})

    dna_score = min(100, sum(s["w"] for s in sigs))
    return {"score": dna_score, "signals": sigs, "registrable_domain": reg}

async def check_urlhaus(client: httpx.AsyncClient, target_url: str, domain: str):
    try:
        res = await client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": target_url}, timeout=5.0)
        data = res.json()
        if data.get("query_status") == "ok":
            return True, f"مدرج في قاعدة بيانات التهديدات العالمية URLhaus (التصنيف: {data.get('threat', 'Malware')})"
        h_res = await client.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": domain}, timeout=5.0)
        h_data = h_res.json()
        if h_data.get("query_status") == "ok" and h_data.get("url_count", 0) > 0:
            return True, f"النطاق ({domain}) مسجل بنشاط خبيث سابق ({h_data.get('url_count')} روابط ضارة)"
    except Exception:
        pass
    return False, None

@app.post("/scan")
async def scan_url(request: ScanRequest):
    target_url = request.url.strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"

    start_time = time.time()
    parsed = urlparse(target_url)
    domain = (parsed.hostname or "").lower()

    is_trusted = any(domain == t or domain.endswith("." + t) for t in TRUSTED_DOMAINS)
    is_tunnel = any(domain == t or domain.endswith("." + t) for t in TUNNEL_DOMAINS)
    is_shortener = any(domain == s or domain.endswith("." + s) for s in SHORTENER_DOMAINS)
    is_user_content = any(domain == u or domain.endswith("." + u) for u in USER_CONTENT_HOSTS)

    dna_result = run_deception_dna(target_url, parsed)
    threat_score = dna_result["score"]
    indicators = [s["text"] for s in dna_result["signals"]]

    if is_trusted and not is_user_content:
        threat_score = 0
        indicators = ["النطاق يتبع منصة رسمية موثقة عالمياً"]
    if is_tunnel:
        threat_score = max(threat_score, 85)
        indicators.insert(0, "تهديد حرج (Tunneling Service): الرابط يستخدم خدمة نفق شبكي مؤقت لإخفاء الخادم الحقيقي")
    if is_shortener and parsed.path not in ("", "/"):
        threat_score = max(threat_score, 30)
        indicators.insert(0, "تنبيه (رابط مختصر): الرابط يخفي الوجهة النهائية خلف خدمة اختصار روابط")
    if is_user_content:
        threat_score = max(threat_score, 25)
        indicators.append("منصة استضافة عامة تسمح لأي مستخدم بنشر صفحات عليها")

    final_url = target_url
    page_title = "لم يتم جلب العنوان"
    redirects_count = 0
    scripts_count = 0

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=12.0, verify=False) as client:
            if not is_trusted:
                blacklisted, intel_msg = await check_urlhaus(client, target_url, domain)
                if blacklisted:
                    threat_score = 95
                    indicators.insert(0, f"🚨 استخبارات التهديدات: {intel_msg}")

            headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0"}
            response = await client.get(target_url, headers=headers)

            final_url = str(response.url)
            redirects_count = len(response.history)
            soup = BeautifulSoup(response.text, "html.parser")
            page_title = soup.title.string.strip() if soup.title and soup.title.string else "بدون عنوان"
            scripts_count = len(soup.find_all("script"))

            if redirects_count > 2:
                threat_score = min(100, threat_score + 20)
                indicators.append(f"رصد سلسلة تحويلات متعددة ({redirects_count} تحويلات متتالية)")

            password_inputs = soup.find_all("input", {"type": "password"})
            if password_inputs and not final_url.startswith("https://"):
                threat_score = max(threat_score, 85)
                indicators.insert(0, "خطر حرج: الصفحة تحتوي على حقل كلمة مرور عبر اتصال غير مشفر (HTTP)")

            sec_headers = ["X-Frame-Options", "Content-Security-Policy", "Strict-Transport-Security"]
            missing = [h for h in sec_headers if h not in response.headers]
            if len(missing) == 3 and not is_trusted:
                threat_score = min(100, threat_score + 10)
                indicators.append("الموقع يفتقر إلى ترويسات الحماية الأساسية (Security Headers)")

    except Exception as e:
        if threat_score < 25:
            return {"status": "error", "message": "تعذر الوصول للرابط أو النطاق غير نشط", "details": str(e)}

    return {
        "status": "success",
        "url": target_url,
        "final_url": final_url,
        "title": page_title,
        "threat_score": min(100, threat_score),
        "is_tunnel": is_tunnel,
        "is_shortener": is_shortener,
        "is_trusted": is_trusted,
        "dna": dna_result,
        "scan_time_seconds": round(time.time() - start_time, 2),
        "scripts_analyzed": scripts_count,
        "redirects_count": redirects_count,
        "indicators": indicators if indicators else ["السلوك الديناميكي وترويسات الأمان سليمة داخل الحاوية"],
        "sandbox_env": "Isolated Python Docker Container (Deception DNA + URLhaus)"
    }
