import os
import re
import json
import base64
import hashlib
import zipfile
import difflib
import webbrowser
from threading import Timer
from datetime import datetime
from urllib.parse import urlparse

import cv2
import numpy as np
import pytesseract
import whois
from flask import Flask, request, jsonify, render_template_string
from google import genai

app = Flask(__name__)

# ==========================================
# إعدادات الذكاء الاصطناعي وملف رادار التهديدات
# ==========================================
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
RADAR_FILE = "threat_radar.json"

# إذا كنت على ويندوز وثبتت برنامج Tesseract لقراءة الصور، فعّل السطر الجوه:
# pytesseract.pytesseract.tesseract_cmd = r'C:\Program Files\Tesseract-OCR\tesseract.exe'


# ==========================================
# 1. دوال الرادار وحفظ التهديدات
# ==========================================
def load_radar():
    if not os.path.exists(RADAR_FILE):
        return []
    try:
        with open(RADAR_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []

def save_to_radar(target, threat_type, score, reason):
    data = load_radar()
    entry = {
        "target": target,
        "type": threat_type,
        "score": score,
        "reason": reason,
        "time": datetime.now().strftime("%Y-%m-%d %H:%M")
    }
    data.insert(0, entry)
    with open(RADAR_FILE, "w", encoding="utf-8") as f:
        json.dump(data[:20], f, ensure_ascii=False, indent=2)


# ==========================================
# 2. دوال العدسة واستخراج النص (كتابة / كاميرا / QR)
# ==========================================
def extract_urls_from_text(text):
    pattern = r'(https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?)'
    return list(set(re.findall(pattern, text)))

def process_image_bytes(image_bytes):
    """يقرأ الصورة من الكاميرا أو الجهاز ويستخرج الـ QR أو النص أولاً"""
    np_arr = np.frombuffer(image_bytes, np.uint8)
    img = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
    if img is None:
        return "تعذر قراءة الصورة", "خطأ"

    # أولاً: فحص هل يوجد QR Code بالصورة (مدمج بـ OpenCV بدون مكتبات إضافية)
    qr_detector = cv2.QRCodeDetector()
    qr_data, _, _ = qr_detector.detectAndDecode(img)
    if qr_data:
        return qr_data.strip(), "تم التقاط رمز QR Code"

    # ثانياً: قراءة النص المكتوب داخل الصورة (OCR)
    try:
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        text = pytesseract.image_to_string(gray, lang='eng+ara').strip()
        if text:
            return text, "تم استخراج النص من الصورة (عدسة OCR)"
        return "لم يتم العثور على نص واضح في الصورة، جرب تقرب الكاميرا أكثر.", "تنبيه"
    except Exception:
        return "ملاحظة: لقراءة النصوص من الصور العادية يرجى تثبيت Tesseract-OCR، أما الـ QR Code فيعمل مباشرة.", "تنبيه"


# ==========================================
# 3. دوال الفحص الأمني (روابط + برامج ومجلدات)
# ==========================================
def analyze_link(url):
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    score = 0
    reasons = []

    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain):
        score += 50
        reasons.append("الرابط يستخدم رقم IP مباشر بدل اسم موقع رسمي.")

    if len(url) > 75:
        score += 15
        reasons.append("الرابط طويل بشكل مريب.")

    if '@' in url:
        score += 45
        reasons.append("يحتوي على رمز @ لخداع المستخدم وإخفاء الموقع الحقيقي.")

    trusted_brands = ["google.com", "facebook.com", "paypal.com", "apple.com", "microsoft.com", "instagram.com", "whatsapp.com", "youtube.com"]
    clean_domain = domain.replace("www.", "")
    for brand in trusted_brands:
        sim = difflib.SequenceMatcher(None, clean_domain, brand).ratio()
        if 0.80 <= sim < 1.0:
            score += 55
            reasons.append(f"محاولة انتحال وتقليد اسم موقع رسمي ({brand}).")
            break

    if parsed.scheme != 'https':
        score += 20
        reasons.append("الاتصال غير مشفر (لا يستخدم HTTPS).")

    try:
        w = whois.whois(clean_domain)
        c_date = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        if c_date:
            age = (datetime.now() - c_date).days
            if age < 30:
                score += 35
                reasons.append(f"الدومين جديد جداً (عمره {age} يوم فقط).")
    except Exception:
        score += 10
        reasons.append("تعذر التحقق من تاريخ تسجيل الدومين.")

    score = min(score, 100)
    if score <= 25:
        verdict = "تمام خويا! الموقع سليم وما بيه مؤشرات تصيد واضحة."
        level = "safe"
    elif score <= 60:
        verdict = "دير بالك! الموقع مشبوه وبيه علامات مريبة، لا تدخل بياناتك بيه."
        level = "warning"
    else:
        verdict = "إياك تدخل هذا الموقع! خطر تصيد واحتيال مؤكد."
        level = "danger"
        save_to_radar(url, "رابط تصيد", score, reasons[0] if reasons else "رابط خبيث")

    return {"target": url, "score": score, "level": level, "verdict": verdict, "reasons": reasons}


def analyze_uploaded_file(filename, file_bytes):
    file_hash = hashlib.sha256(file_bytes).hexdigest()
    score = 0
    reasons = []
    lower_name = filename.lower()

    # فخ الامتداد المزدوج
    parts = lower_name.split('.')
    if len(parts) > 2 and parts[-1] in ['exe', 'bat', 'vbs', 'scr', 'ps1', 'cmd']:
        score += 65
        reasons.append(f"فخ الامتداد المزدوج! الملف متنكر بصيغة ({parts[-2]}) وهو برنامج تنفيذي ({parts[-1]}).")

    if lower_name.endswith(('.exe', '.bat', '.vbs', '.scr', '.ps1', '.apk')):
        score += 20
        reasons.append("ملف تنفيذي قادر على تشغيل أوامر مباشرة على جهازك.")

    suspicious_sigs = [b"powershell -enc", b"cmd.exe /c", b"createremotethread", b"keylogger", b"ransom", b"wscript.shell", b"eval(base64_decode"]

    # إذا كان مجلد مضغوط ZIP نفحص ملفاته الداخلية
    if lower_name.endswith('.zip'):
        import io
        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes), 'r') as z:
                reasons.append(f"تم فتح المجلد المضغوط وفحص ({len(z.namelist())}) ملف بداخله.")
                for member in z.namelist():
                    if not member.endswith('/'):
                        if member.lower().endswith(('.exe', '.bat', '.vbs', '.ps1')):
                            score += 25
                            reasons.append(f"المجلد يحتوي على برنامج تنفيذي: {member}")
                        content = z.read(member).lower()
                        for sig in suspicious_sigs:
                            if sig in content:
                                score += 45
                                reasons.append(f"أمر خبيث مكتشف داخل الملف ({member}): {sig.decode()}")
        except Exception:
            reasons.append("تعذر فك ضغط المجلد المضغوط.")
    else:
        content_lower = file_bytes[:2 * 1024 * 1024].lower()
        for sig in suspicious_sigs:
            if sig in content_lower:
                score += 40
                reasons.append(f"تم العثور على أمر برمجي خبيث داخل البرنامج: {sig.decode()}")

    score = min(score, 100)
    if score <= 25:
        verdict = "تمام خويا! البرنامج / المجلد سليم وما بيه مؤشرات فيروسات."
        level = "safe"
    elif score <= 60:
        verdict = "تحذير: الملف بيه أوامر تحتاج حذر، لا تشغله إلا إذا كنت واثق من مصدره."
        level = "warning"
    else:
        verdict = "إياك تشغل هذا البرنامج! تم اكتشاف مؤشرات فيروس أو برمجية خبيثة."
        level = "danger"
        save_to_radar(filename, "ملف / برنامج خبيث", score, reasons[0] if reasons else "برمجية ضارة")

    return {"filename": filename, "sha256": file_hash, "score": score, "level": level, "verdict": verdict, "reasons": reasons}


# ==========================================
# 4. دالة الذكاء الاصطناعي (Gemini AI)
# ==========================================
def get_ai_explanation(content_text, report):
    if not GEMINI_API_KEY:
        if report["level"] == "safe":
            return "الذكاء الاصطناعي (الوضع المحلي): الأمور طيبة والمؤشرات سليمة، بس هم لا تنطي رمز التحقق (OTP) لأي شخص."
        return f"الذكاء الاصطناعي (الوضع المحلي): انتبه! نسبة الخطورة {report['score']}% — {report['verdict']} ابتعد عنه فوراً."

    try:
        client = genai.Client(api_key=GEMINI_API_KEY)
        prompt = f"""
        أنت خبير أمن سيبراني ذكي تحجي باللهجة العراقية المهذبة والواضحة.
        المستخدم فحص هذا الشي: {content_text}
        نتيجة الفحص التقني: {report}
        اشرح للمستخدم بـ 3 أسطر فقط شنو السالفة، وإذا بيه خطر كوله بوضوح إياك تفتحه وليش، وإذا سليم طمّنه.
        """
        res = client.models.generate_content(model="gemini-3.5-flash-lite", contents=prompt)
        return res.text
    except Exception as e:
        return f"تعذر الاتصال بـ Gemini AI: {e}"


# ==========================================
# 5. واجهة الموقع الكاملة (HTML + CSS + JS)
# ==========================================
HTML_PAGE = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>الدرع السيبراني الذكي | عدسة الفحص والحماية</title>
    <style>
        :root {
            --bg: #0b1120; --card: #1e293b; --accent: #38bdf8;
            --safe: #10b981; --warn: #f59e0b; --danger: #ef4444; --text: #f8fafc;
        }
        * { box-sizing: border-box; font-family: 'Segoe UI', Tahoma, sans-serif; }
        body { background: var(--bg); color: var(--text); margin: 0; padding: 20px; }
        .container { max-width: 900px; margin: auto; }
        header { text-align: center; padding: 20px 0; }
        header h1 { color: var(--accent); margin-bottom: 5px; font-size: 2rem; }
        header p { color: #94a3b8; margin-top: 0; }

        /* التبويبات */
        .tabs { display: flex; gap: 10px; justify-content: center; flex-wrap: wrap; margin-bottom: 25px; }
        .tab-btn {
            background: var(--card); color: var(--text); border: 1px solid #334155;
            padding: 12px 20px; border-radius: 12px; cursor: pointer; font-weight: bold; transition: 0.2s;
        }
        .tab-btn.active, .tab-btn:hover { background: var(--accent); color: #0f172a; border-color: var(--accent); }
        .tab-content { display: none; background: var(--card); padding: 25px; border-radius: 16px; border: 1px solid #334155; }
        .tab-content.active { display: block; }

        /* شريط العدسة الذكية */
        .lens-bar {
            display: flex; align-items: center; background: #0f172a; border: 2px solid #334155;
            border-radius: 14px; padding: 8px 14px; gap: 10px;
        }
        .lens-bar:focus-within { border-color: var(--accent); }
        .lens-bar input {
            flex: 1; background: transparent; border: none; color: white; font-size: 1rem; outline: none; padding: 8px;
        }
        .icon-btn {
            background: #1e293b; color: var(--accent); border: 1px solid #334155;
            padding: 10px 14px; border-radius: 10px; cursor: pointer; font-size: 1.1rem;
        }
        .icon-btn:hover { background: var(--accent); color: #0f172a; }
        .primary-btn {
            background: var(--accent); color: #0f172a; border: none; padding: 12px 24px;
            border-radius: 10px; font-weight: bold; cursor: pointer; font-size: 1rem; margin-top: 12px;
        }
        .primary-btn:hover { opacity: 0.9; }

        /* صندوق النص المستخرج أولاً */
        .extracted-box {
            display: none; background: #0f172a; border: 1px dashed var(--accent);
            padding: 15px; border-radius: 12px; margin-top: 20px;
        }
        textarea {
            width: 100%; background: #1e293b; color: #f8fafc; border: 1px solid #475569;
            border-radius: 8px; padding: 10px; font-size: 1rem; margin-top: 8px;
        }

        /* بطاقة النتيجة */
        .result-card { display: none; margin-top: 20px; padding: 20px; border-radius: 14px; }
        .result-safe { background: rgba(16, 185, 129, 0.15); border: 2px solid var(--safe); }
        .result-warning { background: rgba(245, 158, 11, 0.15); border: 2px solid var(--warn); }
        .result-danger { background: rgba(239, 68, 68, 0.15); border: 2px solid var(--danger); }

        .ai-box {
            background: rgba(56, 189, 248, 0.1); border-right: 4px solid var(--accent);
            padding: 12px 15px; border-radius: 8px; margin-top: 15px;
        }
        .warning-share {
            background: #0f172a; padding: 15px; border-radius: 10px; margin-top: 15px; border: 1px solid var(--danger);
        }

        /* الكاميرا */
        #cameraModal {
            display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.85);
            justify-content: center; align-items: center; z-index: 999;
        }
        .modal-box { background: var(--card); padding: 20px; border-radius: 16px; text-align: center; max-width: 500px; width: 90%; }
        video { width: 100%; border-radius: 12px; background: black; }

        /* الرادار والاختبار */
        .radar-item { background: #0f172a; padding: 12px; border-radius: 10px; margin-bottom: 10px; border-right: 4px solid var(--danger); }
        .quiz-option { display: block; width: 100%; text-align: right; background: #0f172a; color: white; border: 1px solid #334155; padding: 12px; margin: 8px 0; border-radius: 10px; cursor: pointer; }
        .quiz-option:hover { border-color: var(--accent); }
    </style>
</head>
<body>
<div class="container">
    <header>
        <h1>🛡️ الدرع السيبراني الذكي</h1>
        <p>عدسة كشف التصيد، فحص البرامج من الفيروسات، ومحلل الذكاء الاصطناعي</p>
    </header>

    <div class="tabs">
        <button class="tab-btn active" onclick="switchTab('lensTab', this)">🔍 العدسة وفحص الروابط</button>
        <button class="tab-btn" onclick="switchTab('virusTab', this)">🦠 فحص برنامج أو مجلد</button>
        <button class="tab-btn" onclick="switchTab('radarTab', this); loadRadar();">📡 رادار التهديدات</button>
        <button class="tab-btn" onclick="switchTab('quizTab', this)">🎯 اختبر وعيك</button>
    </div>

    <!-- 1. تبويب العدسة وفحص الروابط -->
    <div id="lensTab" class="tab-content active">
        <h3>الصق رابط أو رسالة، أو افتح الكاميرا / ارفع صورة QR أو شاشة:</h3>
        <div class="lens-bar">
            <input type="text" id="searchInput" placeholder="اكتب أو الصق الرابط أو الرسالة هنا...">
            <button class="icon-btn" title="فتح الكاميرا" onclick="openCamera()">📷 كاميرا</button>
            <label class="icon-btn" title="رفع صورة شاشة أو QR">
                🖼️ صورة
                <input type="file" id="imageUpload" accept="image/*" hidden onchange="uploadImage(this)">
            </label>
        </div>
        <button class="primary-btn" onclick="extractTextFirst()">1️⃣ استخراج النص أولاً</button>

        <!-- الخطوة الأولى: عرض النص المستخرج للتأكيد -->
        <div id="extractedBox" class="extracted-box">
            <strong id="extractSource" style="color: var(--accent);">📝 النص المستخرج:</strong>
            <textarea id="extractedTextArea" rows="3"></textarea>
            <button class="primary-btn" style="background: #10b981; color: white;" onclick="confirmAndScan()">✅ نعم، افحص هذا النص / الرابط الآن</button>
        </div>

        <!-- النتيجة النهائية -->
        <div id="linkResult" class="result-card"></div>
    </div>

    <!-- 2. تبويب فحص البرامج والمجلدات -->
    <div id="virusTab" class="tab-content">
        <h3>ارفع ملف برنامج (.exe, .apk, .py, .bat) أو مجلد مضغوط (.zip) لفحصه:</h3>
        <input type="file" id="programFile" style="margin: 15px 0; display: block;">
        <button class="primary-btn" onclick="scanProgram()">🛡️ فحص البرنامج بالذكاء الاصطناعي</button>
        <div id="virusResult" class="result-card"></div>
    </div>

    <!-- 3. تبويب رادار التهديدات -->
    <div id="radarTab" class="tab-content">
        <h3>📡 أحدث الروابط والبرامج الخطيرة اللي انكشفت بالموقع:</h3>
        <div id="radarList">جاري التحميل...</div>
    </div>

    <!-- 4. تبويب اختبر وعيك -->
    <div id="quizTab" class="tab-content">
        <h3>🎯 تحدي كشف التصيد: تكدر تكتشف الفخ قبل البرنامج؟</h3>
        <div id="quizContainer"></div>
    </div>
</div>

<!-- نافذة الكاميرا -->
<div id="cameraModal">
    <div class="modal-box">
        <h3>📷 وجّه الكاميرا على الرابط أو الـ QR Code</h3>
        <video id="videoFeed" autoplay playsinline></video>
        <canvas id="canvas" hidden></canvas>
        <div style="margin-top: 15px; display: flex; gap: 10px; justify-content: center;">
            <button class="primary-btn" onclick="capturePhoto()">📸 التقط الصورة</button>
            <button class="icon-btn" onclick="closeCamera()">إغلاق</button>
        </div>
    </div>
</div>

<script>
let videoStream = null;

function switchTab(tabId, btn) {
    document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
    document.getElementById(tabId).classList.add('active');
    btn.classList.add('active');
}

// استخراج النص من الكتابة
function extractTextFirst() {
    const val = document.getElementById('searchInput').value.trim();
    if (!val) return alert("اكتب نص أو الصق رابط أو التقط صورة أولاً!");
    showExtractedBox(val, "📝 النص المدخل (تأكد منه قبل الفحص):");
}

function showExtractedBox(text, sourceLabel) {
    document.getElementById('extractSource').innerText = sourceLabel;
    document.getElementById('extractedTextArea').value = text;
    document.getElementById('extractedBox').style.display = 'block';
    document.getElementById('linkResult').style.display = 'none';
}

// رفع صورة من الجهاز
async function uploadImage(input) {
    if (!input.files[0]) return;
    const formData = new FormData();
    formData.append('image', input.files[0]);
    const res = await fetch('/extract_image', { method: 'POST', body: formData });
    const data = await res.json();
    showExtractedBox(data.text, "🖼️ " + data.source);
}

// الكاميرا الحية
async function openCamera() {
    try {
        videoStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
        document.getElementById('videoFeed').srcObject = videoStream;
        document.getElementById('cameraModal').style.display = 'flex';
    } catch (e) {
        alert("تعذر فتح الكاميرا: تأكد من إعطاء صلاحية الكاميرا للمتصفح.");
    }
}

function closeCamera() {
    if (videoStream) videoStream.getTracks().forEach(t => t.stop());
    document.getElementById('cameraModal').style.display = 'none';
}

async function capturePhoto() {
    const video = document.getElementById('videoFeed');
    const canvas = document.getElementById('canvas');
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    canvas.getContext('2d').drawImage(video, 0, 0);
    const base64Img = canvas.toDataURL('image/jpeg');
    closeCamera();

    const res = await fetch('/extract_camera', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ image: base64Img })
    });
    const data = await res.json();
    showExtractedBox(data.text, "📷 " + data.source);
}

// تأكيد وفحص النص/الرابط
async function confirmAndScan() {
    const text = document.getElementById('extractedTextArea').value.trim();
    if (!text) return;
    const res = await fetch('/scan_text', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text })
    });
    const data = await res.json();
    renderResult('linkResult', data);
}

// فحص برنامج أو مجلد
async function scanProgram() {
    const fileInput = document.getElementById('programFile');
    if (!fileInput.files[0]) return alert("اختر ملف برنامج أو مجلد مضغوط ZIP أولاً!");
    const formData = new FormData();
    formData.append('file', fileInput.files[0]);

    const res = await fetch('/scan_file', { method: 'POST', body: formData });
    const data = await res.json();
    renderResult('virusResult', data);
}

function renderResult(elementId, data) {
    const box = document.getElementById(elementId);
    box.className = 'result-card result-' + data.report.level;
    box.style.display = 'block';

    let reasonsHtml = data.report.reasons.length
        ? "<ul>" + data.report.reasons.map(r => `<li>${r}</li>`).join('') + "</ul>"
        : "<p>لم يتم العثور على مؤشرات خطورة.</p>";

    let warningCardHtml = "";
    if (data.report.level !== 'safe') {
        const targetName = data.report.target || data.report.filename;
        const msg = `⚠️ تحذير أمني!\nتم فحص الرابط/الملف التالي وثبت إنه خطير (نسبة الخطورة ${data.report.score}%):\n${targetName}\nالسبب: ${data.report.verdict}\nلا تفتحه ولا تشاركه!`;
        warningCardHtml = `
            <div class="warning-share">
                <strong>📢 بطاقة تحذير جاهزة للنشر (حذّر غيرك):</strong>
                <textarea id="warnMsg" rows="4" readonly>${msg}</textarea>
                <button class="primary-btn" style="background:#ef4444; color:white;" onclick="copyWarning()">📋 نسخ بطاقة التحذير</button>
            </div>`;
    }

    box.innerHTML = `
        <h2>${data.report.verdict}</h2>
        <p><strong>نسبة الخطورة:</strong> ${data.report.score}%</p>
        ${data.report.sha256 ? `<p style="font-size:0.85rem; color:#94a3b8;">SHA-256: ${data.report.sha256}</p>` : ''}
        ${reasonsHtml}
        <div class="ai-box"><strong>🤖 تحليل الذكاء الاصطناعي:</strong><br>${data.ai_reply}</div>
        ${warningCardHtml}
    `;
}

function copyWarning() {
    const copyText = document.getElementById("warnMsg");
    copyText.select();
    navigator.clipboard.writeText(copyText.value);
    alert("تم نسخ بطاقة التحذير! تكدر تلصقها بالواتساب أو التليكرام.");
}

// تحميل رادار التهديدات
async function loadRadar() {
    const res = await fetch('/radar');
    const items = await res.json();
    const list = document.getElementById('radarList');
    if (!items.length) {
        list.innerHTML = "<p>الرادار نظيف حالياً — لم يتم تسجيل تهديدات بعد.</p>";
        return;
    }
    list.innerHTML = items.map(i => `
        <div class="radar-item">
            <strong>🚨 ${i.type}:</strong> <code>${i.target}</code><br>
            <small>الخطورة: ${i.score}% | السبب: ${i.reason} | الوقت: ${i.time}</small>
        </div>
    `).join('');
}

// اختبار الوعي السيبراني
const quizQuestions = [
    {
        q: "وصلك رابط على الواتساب يكول: 'تم إيقاف بطاقتك البنكية، حدثها فوراً عبر: http://rafidain-bank-update.xyz/login' — شنو قرارك؟",
        options: ["أدخله بسرعة حتى لا تنقفل البطاقة", "رابط تصيد مزور لأن الدومين .xyz وغير مشفر HTTPS"],
        correct: 1
    },
    {
        q: "حملت لعبة مجانية ولقيت بداخل المجلد ملف اسمه 'Game_Setup.pdf.exe' — شنو يعني هذا؟",
        options: ["ملف تعليمات PDF عادي", "فخ امتداد مزدوج! هو بالحقيقة برنامج تنفيذي (.exe) غالباً فيروس"],
        correct: 1
    }
];

function initQuiz() {
    const container = document.getElementById('quizContainer');
    container.innerHTML = quizQuestions.map((item, idx) => `
        <div style="margin-bottom:20px;">
            <p><strong>سؤال ${idx + 1}:</strong> ${item.q}</p>
            ${item.options.map((opt, oIdx) => `
                <button class="quiz-option" onclick="checkAnswer(${idx}, ${oIdx}, this)">${opt}</button>
            `).join('')}
        </div>
    `).join('');
}

function checkAnswer(qIdx, oIdx, btn) {
    if (quizQuestions[qIdx].correct === oIdx) {
        btn.style.borderColor = "#10b981";
        btn.innerHTML += " ✅ (إجابة صحيحة! وعيك عالي)";
    } else {
        btn.style.borderColor = "#ef4444";
        btn.innerHTML += " ❌ (خطأ! انتبه هذا فخ تصيد)";
    }
}
initQuiz();
</script>
</body>
</html>
"""


# ==========================================
# 6. مسارات الربط بين المتصفح والبايثون (Routes)
# ==========================================
@app.route("/")
def home():
    return render_template_string(HTML_PAGE)

@app.route("/extract_image", methods=["POST"])
def route_extract_image():
    file = request.files["image"]
    text, source = process_image_bytes(file.read())
    return jsonify({"text": text, "source": source})

@app.route("/extract_camera", methods=["POST"])
def route_extract_camera():
    data_url = request.json["image"]
    encoded = data_url.split(",", 1)[1]
    img_bytes = base64.b64decode(encoded)
    text, source = process_image_bytes(img_bytes)
    return jsonify({"text": text, "source": source})

@app.route("/scan_text", methods=["POST"])
def route_scan_text():
    text = request.json["text"]
    urls = extract_urls_from_text(text)
    if not urls:
        report = {
            "target": text[:40] + "...",
            "score": 0,
            "level": "safe",
            "verdict": "تمام خويا! النص ما يحتوي على أي رابط مشبوه.",
            "reasons": ["لا توجد روابط بداخل هذا النص."]
        }
    else:
        report = analyze_link(urls[0])

    ai_reply = get_ai_explanation(text, report)
    return jsonify({"report": report, "ai_reply": ai_reply})

@app.route("/scan_file", methods=["POST"])
def route_scan_file():
    f = request.files["file"]
    report = analyze_uploaded_file(f.filename, f.read())
    ai_reply = get_ai_explanation(f.filename, report)
    return jsonify({"report": report, "ai_reply": ai_reply})

@app.route("/radar")
def route_radar():
    return jsonify(load_radar())


# ==========================================
# 7. تشغيل الموقع وفتح المتصفح تلقائياً
# ==========================================
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
