#include "i18n.h"
#include <QSettings>

I18n& I18n::instance() {
    static I18n inst;
    return inst;
}

I18n::I18n(QObject *parent) : QObject(parent) {
    QSettings settings("BypassDPI", "BypassDPI");
    int saved = settings.value("language", static_cast<int>(AppLang::Russian)).toInt();
    m_lang.store((saved == static_cast<int>(AppLang::English))
                 ? static_cast<int>(AppLang::English)
                 : static_cast<int>(AppLang::Russian));
}

void I18n::setLanguage(AppLang lang) {
    int target = static_cast<int>(lang);
    if (m_lang.load() == target) return;
    m_lang.store(target);
    QSettings settings("BypassDPI", "BypassDPI");
    settings.setValue("language", target);
    emit languageChanged(lang);
}

void I18n::toggleLanguage() {
    setLanguage(isRussian() ? AppLang::English : AppLang::Russian);
}

QString I18n::pick(const char *ru, const char *en) {
    return instance().isRussian() ? QString::fromUtf8(ru) : QString::fromUtf8(en);
}
