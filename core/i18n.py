import json
import os
from PyQt6.QtCore import QObject, pyqtSignal
from core.logging_utils import get_logger


logger = get_logger("i18n")


class Translator(QObject):
    language_changed = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.current_lang = "en"
        self.translations = {}
        self.locales_dir = os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "data", "locales"
        )

        # We will load language from db later, default to en first
        self.load_language(self.current_lang)

    def set_db(self, db):
        self.db = db
        saved_lang = self.db.get_setting("language", "en")
        if saved_lang != self.current_lang:
            self.load_language(saved_lang)

    def load_language(self, lang_code):
        file_path = os.path.join(self.locales_dir, f"{lang_code}.json")
        if os.path.exists(file_path):
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    self.translations = json.load(f)
                self.current_lang = lang_code
                if hasattr(self, "db") and self.db:
                    self.db.set_setting("language", lang_code)
                self.language_changed.emit(lang_code)
                return True
            except Exception as e:
                logger.warning("Error loading translation for %s: %s", lang_code, e)
        return False

    def get_translation(self, text):
        if not text:
            return text
        return self.translations.get(text, text)


# Global translator instance
translator = Translator()


def _(text):
    return translator.get_translation(text)
