import json
from pathlib import Path

def update_locales(new_keys_ar):
    base_dir = Path("g:/SwiftEx/myburpsuitepro/data/locales")
    en_path = base_dir / "en.json"
    ar_path = base_dir / "ar.json"

    with open(en_path, 'r', encoding='utf-8') as f:
        en_data = json.load(f)
    with open(ar_path, 'r', encoding='utf-8') as f:
        ar_data = json.load(f)

    for en_key, ar_val in new_keys_ar.items():
        if en_key not in en_data:
            en_data[en_key] = en_key
        if en_key not in ar_data:
            ar_data[en_key] = ar_val

    with open(en_path, 'w', encoding='utf-8') as f:
        json.dump(en_data, f, ensure_ascii=False, indent=4)
    with open(ar_path, 'w', encoding='utf-8') as f:
        json.dump(ar_data, f, ensure_ascii=False, indent=4)

if __name__ == "__main__":
    translations = {
        # Intruder
        "Target Request (use § as injection point)": "طلب الهدف (استخدم § كنقطة حقن)",
        "Load Wordlist File": "تحميل ملف قائمة الكلمات",
        "Or enter payloads (one per line):": "أو أدخل الحمولات (واحدة في كل سطر):",
        "8 payloads loaded": "تم تحميل 8 حمولات",
        "Start Attack": "بدء الهجوم",
        "Stop": "إيقاف",
        "Throttle (ms):": "خانق الوقت (ملي ثانية):",
        "Results": "النتائج",
        "Payload": "الحمولة",
        "Length": "الطول",
        "Time (ms)": "الوقت (ملي ثانية)",
        "Text Files (*.txt);;All Files (*)": "ملفات نصية (*.txt);;جميع الملفات (*)",
        "Load Wordlist": "تحميل قائمة الكلمات",
        "{count} payloads loaded": "تم تحميل {count} حمولات",
        "Error loading file: {e}": "خطأ في تحميل الملف: {e}",
        "Running {count} payloads...": "جاري تشغيل {count} حمولات...",
        "Progress: {current}/{total}": "التقدم: {current}/{total}",
        "Completed - {count} results": "مكتمل - {count} نتائج",
        
        # Target
        "Target Scope & Sitemap": "نطاق الهدف وخريطة الموقع",
        "Scope": "النطاق",
        "Enter target host (e.g., example.com)": "أدخل المضيف الهدف (مثل example.com)",
        "Add to Scope": "إضافة إلى النطاق",
        "Host": "المضيف",
        "Protocol": "البروتوكول",
        "Sitemap": "خريطة الموقع",
        "URL": "الرابط",
        "Status": "الحالة",
        "Type": "النوع",
        "Details": "التفاصيل",
        "Select a sitemap entry to view details...": "حدد إدخال خريطة الموقع لعرض التفاصيل...",
        "Host: {host}\\nDiscovered paths: {count}\\n\\n": "المضيف: {host}\\nالمسارات المكتشفة: {count}\\n\\n",
        "URL:": "الرابط:",
        "Method:": "الطريقة:",
        "Status:": "الحالة:",
        "Content-Type:": "نوع المحتوى:",
        "Content-Length:": "طول المحتوى:",
        "── Response Headers ──\\n": "── رؤوس الاستجابة ──\\n",
        "Remove": "إزالة",
        
        # Scanner
        "Vulnerability Scanner": "الماسح الضوئي لنقاط الضعف",
        "Filter Severity:": "تصفية الخطورة:",
        "All": "الكل",
        "High": "عالي",
        "Medium": "متوسط",
        "Low": "منخفض",
        "Info": "معلومات",
        "0 findings": "0 نتائج",
        "Clear": "مسح",
        "Severity": "الخطورة",
        "Vulnerability": "نقطة الضعف",
        "Confidence": "الثقة",
        "Finding Details": "تفاصيل النتيجة",
        "{count} findings": "{count} نتائج",
        "VULNERABILITY:": "نقطة الضعف:",
        "Severity:": "الخطورة:",
        "Confidence:": "الثقة:",
        "DESCRIPTION:": "الوصف:",
        "EVIDENCE:": "الدليل:",
        "REMEDIATION:": "العلاج:",
        
        # Repeater
        "HTTP Repeater": "مكرر HTTP",
        "+ New Tab": "+ علامة تبويب جديدة",
        "Request #{count}": "طلب #{count}",
        "Send": "إرسال",
        "Follow Redirects": "اتباع عمليات إعادة التوجيه",
        "Timeout (s):": "مهلة (ثواني):",
        "Request": "طلب",
        "Response": "استجابة",
        "Response will appear here after sending...": "ستظهر الاستجابة هنا بعد الإرسال...",
        "Sending...": "جاري الإرسال...",
        "Connecting...": "جاري الاتصال...",
        "Status: {sc} | Length: {cl} | Time: {ms}ms": "الحالة: {sc} | الطول: {cl} | الوقت: {ms}ms",
        "Unknown error": "خطأ غير معروف",
        "Error": "خطأ"
    }
    update_locales(translations)
    print("Locales updated.")
