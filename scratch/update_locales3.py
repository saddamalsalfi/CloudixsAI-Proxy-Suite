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
        "Smart Decoder / Encoder": "المشفر / المفكك الذكي",
        "Encoding Method:": "طريقة التشفير:",
        "Auto-Detect": "كشف تلقائي",
        "Base64 URL-Safe": "Base64 آمن للروابط",
        "URL Encoded": "مشفر URL",
        "Unicode Escape (Arabic/UTF-8)": "هروب Unicode (عربي/UTF-8)",
        "Hex": "سداسي عشري",
        "HTML Entity": "كيان HTML",
        "Base32": "Base32",
        "ROT13": "ROT13",
        "Gzip (Base64)": "Gzip (Base64)",
        "Deflate (Base64)": "Deflate (Base64)",
        "Plain Text (None)": "نص عادي (لا شيء)",
        "Original Encoded Text:": "النص المشفر الأصلي:",
        "Decoded Plain Text (Edit Here):": "النص العادي المفكك (عدل هنا):",
        "Re-Encoded Text:": "النص المُعاد تشفيره:",
        "Smart Decode / Edit Selected...": "فك تشفير ذكي / تعديل المحدد...",
        "View and Edit Arabic Texts (Full Decode)": "عرض وتعديل النصوص العربية (فك التشفير بالكامل)",
        "Intercept": "الاعتراض",
        "HTTP history": "سجل HTTP",
        "Options": "خيارات",
        "Intercept is on": "الاعتراض يعمل",
        "Intercept is off": "الاعتراض متوقف",
        "Intercept Responses is off": "اعتراض الاستجابات متوقف",
        "Intercept Responses is on": "اعتراض الاستجابات يعمل",
        "Forward": "تمرير",
        "Drop": "إسقاط",
        "ID": "المعرف",
        "Method": "الطريقة",
        "Host": "المضيف",
        "Path": "المسار",
        "No pending request.": "لا يوجد طلب معلق.",
        "Request": "طلب",
        "Response": "استجابة",
        "Filter by host, path, or method...": "تصفية حسب المضيف، المسار، أو الطريقة...",
        "Clear History": "مسح السجل",
        "{count} requests": "{count} طلبات",
        "Status": "الحالة",
        "Length": "الطول",
        "Time": "الوقت",
        "Auto-Forward Whitelist (Intercept Bypass)": "القائمة البيضاء للتمرير التلقائي (تجاوز الاعتراض)",
        "Requests to the following hosts will be automatically forwarded without being intercepted.": "الطلبات الموجهة إلى المضيفين التاليين سيتم تمريرها تلقائياً بدون اعتراض.",
        "Add Host": "إضافة مضيف",
        "Remove Selected": "إزالة المحدد",
        "Clear All": "مسح الكل",
        "Add Whitelist Rule": "إضافة قاعدة قائمة بيضاء",
        "Rule Type:": "نوع القاعدة:",
        "Value:": "القيمة:",
        "Domain": "النطاق",
        "Subdomain": "نطاق فرعي",
        "Extension": "امتداد",
        "Send to Repeater": "إرسال إلى المكرر",
        "Send to Intruder": "إرسال إلى المتطفل",
        "Add to Auto-Forward Whitelist": "إضافة إلى القائمة البيضاء للتمرير التلقائي",
        "Exact Path:": "مسار دقيق:"
    }
    update_locales(translations)
    print("Locales updated.")
