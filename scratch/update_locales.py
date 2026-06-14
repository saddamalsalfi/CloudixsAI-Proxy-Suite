import json
import os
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
        # Browser Tab
        "⚠️ Browser engine not available.\\n\\nInstall PyQt6-WebEngine:\\npip install PyQt6-WebEngine\\n\\nThen restart the application.": "⚠️ محرك المتصفح غير متوفر.\\n\\nقم بتثبيت PyQt6-WebEngine:\\npip install PyQt6-WebEngine\\n\\nثم أعد تشغيل التطبيق.",
        "Back": "الخلف",
        "Forward": "الأمام",
        "Reload": "إعادة تحميل",
        "Home": "الرئيسية",
        "Enter URL and press Enter...": "أدخل الرابط واضغط Enter...",
        "Go": "اذهب",
        "New Tab": "علامة تبويب جديدة",
        "Console": "وحدة التحكم",
        "JS Execute": "تنفيذ JS",
        "Page Source": "مصدر الصفحة",
        "Cookies": "ملفات تعريف الارتباط",
        "JavaScript Console output...": "مخرجات وحدة تحكم JavaScript...",
        "Enter JavaScript to execute...": "أدخل JavaScript للتنفيذ...",
        "Execute JS": "تنفيذ JS",
        "Clear": "مسح",
        "Chromium Engine: Active": "محرك Chromium: نشط",
        "Engine: Unavailable": "المحرك: غير متوفر",
        "Total Cookies: ": "إجمالي ملفات تعريف الارتباط: ",
        "No cookies captured yet.": "لم يتم التقاط أي ملفات تعريف ارتباط بعد.",
        "Name:   ": "الاسم:   ",
        "Value:  ": "القيمة:  ",
        "Domain: ": "النطاق: ",
        "Path:   ": "المسار:   ",
        "Flags:  ": "العلامات:  ",
        "None": "لا شيء",
        "Secure": "آمن",
        "HttpOnly": "HTTP فقط",
        
        # Decoder Tab
        "Encoder / Decoder / Hasher": "المشفر / المفكك / الهاش",
        "Input": "المدخلات",
        "Enter text to encode/decode/hash...": "أدخل النص للتشفير/فك التشفير/الهاش...",
        "Transform": "تحويل",
        "Smart Decode": "فك تشفير ذكي",
        "Clear All": "مسح الكل",
        "Output → Input": "المخرجات → المدخلات",
        "Output": "المخرجات",
        "Result will appear here...": "ستظهر النتيجة هنا...",
        "Quick Hash Reference": "مرجع الهاش السريع",
        "Tip: Use the dropdown to select encoding type.\\nAvailable: URL, Base64, HTML, Hex, MD5, SHA1, SHA256, SHA512,\\nASCII Hex, Binary, ROT13, JSON Beautify/Minify, Unicode Escape, and more.": "تلميح: استخدم القائمة المنسدلة لتحديد نوع التشفير.\\nالمتاح: URL, Base64, HTML, Hex, MD5, SHA1, SHA256, SHA512,\\nASCII Hex, Binary, ROT13, تجميل/تصغير JSON, هروب Unicode, والمزيد.",
        
        # We will add more as we scan other files
    }
    update_locales(translations)
    print("Locales updated.")
