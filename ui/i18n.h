#ifndef I18N_H
#define I18N_H

#include <QObject>
#include <QString>
#include <atomic>

enum class AppLang {
    Russian = 0,
    English = 1,
};

class I18n : public QObject {
    Q_OBJECT

public:
    static I18n& instance();

    AppLang language() const { return static_cast<AppLang>(m_lang.load()); }
    bool isRussian() const { return m_lang.load() == static_cast<int>(AppLang::Russian); }
    void setLanguage(AppLang lang);
    void toggleLanguage();

    static QString pick(const char *ru, const char *en);

signals:
    void languageChanged(AppLang newLang);

private:
    explicit I18n(QObject *parent = nullptr);
    std::atomic<int> m_lang{static_cast<int>(AppLang::Russian)};
};

#define L(ru, en) I18n::pick((ru), (en))

#endif // I18N_H
