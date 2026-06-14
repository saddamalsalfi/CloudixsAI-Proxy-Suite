"""Utility helpers for the browser window."""

from core.i18n import _


def normalize_browser_url(url_string):
    if not url_string:
        return ""
    if url_string.startswith(("http://", "https://", "file://")):
        return url_string
    return "https://" + url_string


def truncate_title(title, max_length=25):
    if len(title) > max_length:
        return title[:max_length] + "..."
    return title or _("New Tab")


def format_cookies_text(cookies):
    if not cookies:
        return _("No cookies captured yet.")

    text = f"{_('Total Cookies: ')}{len(cookies)}\n"
    text += "=" * 60 + "\n\n"
    for cookie in cookies:
        flags = []
        if cookie.get("secure"):
            flags.append(_("Secure"))
        if cookie.get("httponly"):
            flags.append(_("HttpOnly"))
        text += f"{_('Name:   ')}{cookie.get('name', '')}\n"
        text += f"{_('Value:  ')}{cookie.get('value', '')[:80]}\n"
        text += f"{_('Domain: ')}{cookie.get('domain', '')}\n"
        text += f"{_('Path:   ')}{cookie.get('path', '')}\n"
        text += f"{_('Flags:  ')}{', '.join(flags) if flags else _('None')}\n"
        text += "-" * 40 + "\n"
    return text
