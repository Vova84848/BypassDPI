#ifndef SETTINGSPAGE_H
#define SETTINGSPAGE_H

#include <QWidget>
#include <QSpinBox>
#include <QComboBox>
#include <QCheckBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QLabel>
#include <QPointer>

class EngineWorker;
class LangToggle;

class SettingsPage : public QWidget {
    Q_OBJECT

public:
    explicit SettingsPage(QWidget *parent, EngineWorker *worker);

public slots:
    void reloadFromQSettings();
    void syncControlsFromQSettings();

signals:
    void requestApplySettings(int fakeTtl, int repeats, int fragmentCount,
                              int foolingMode, int quicMode,
                              int autoTtlDelta, int splitPos,
                              bool allDomains, bool syndataOnSyn,
                              QString hostlist, QString ipRanges);
    void requestSetPreset(int presetIndex);

private slots:
    void onSaveClicked();
    void onResetClicked();
    void retranslateUi();

private:
    QWidget* buildCard(const QString &title, QWidget *content, QLabel **titleOut = nullptr);
    void loadFromQSettings();
    void saveToQSettings();
    void applyDefaults();

    QLabel *m_langCardTitle = nullptr;
    QLabel *m_langRowLabel = nullptr;
    LangToggle *m_langToggle = nullptr;

    QLabel *m_paramsCardTitle = nullptr;
    QLabel *m_fakeTtlLbl = nullptr;
    QLabel *m_autoTtlLbl = nullptr;
    QLabel *m_splitPosLbl = nullptr;
    QLabel *m_repeatsLbl = nullptr;
    QLabel *m_fragsLbl = nullptr;
    QLabel *m_foolingLbl = nullptr;
    QLabel *m_quicLbl = nullptr;
    QLabel *m_paramsHint = nullptr;

    QSpinBox *m_fakeTtlSpin;
    QSpinBox *m_autoTtlSpin;
    QSpinBox *m_splitPosSpin;
    QSpinBox *m_repeatsSpin;
    QSpinBox *m_fragmentCountSpin;
    QComboBox *m_foolingCombo;
    QComboBox *m_quicCombo;
    QCheckBox *m_allDomainsCheck;
    QCheckBox *m_syndataCheck;

    QLabel *m_hostlistCardTitle = nullptr;
    QLabel *m_hostlistHint = nullptr;
    QPlainTextEdit *m_hostlistEdit;

    QLabel *m_ipCardTitle = nullptr;
    QLabel *m_ipHint = nullptr;
    QPlainTextEdit *m_ipRangesEdit;

    QPushButton *m_saveBtn = nullptr;
    QPushButton *m_resetBtn = nullptr;
    QLabel *m_statusLabel;

    QPointer<EngineWorker> m_worker;
};

#endif // SETTINGSPAGE_H
