#ifndef TELEGRAMPAGE_H
#define TELEGRAMPAGE_H

#include <QWidget>
#include <QPushButton>
#include <QLabel>
#include <QCheckBox>
#include <QSpinBox>
#include <QLineEdit>
#include <QTimer>
#include <QThread>
#include <QPointer>
#include <array>
#include <atomic>
#include <memory>
#include "engine.h"

class PowerOrbButton;
class QrCodeWidget;

struct DcProbeBatch {
    int count = 0;
    std::array<tg_dc_probe_t, 5> probes{};
};

class TelegramPage : public QWidget {
    Q_OBJECT

public:
    explicit TelegramPage(QWidget *parent = nullptr);
    ~TelegramPage() override;

    bool isRunning() const { return m_running; }
    void startProxy();
    void stopProxy();
    void setEnabledByUser(bool enabled);
    void autoStartIfSaved();

public slots:
    void setProMode(bool proMode);
    void openConnectLink();

signals:
    void tgStateChanged(bool running);

private slots:
    void onToggleClicked();
    void onLanToggled(bool checked);
    void onCopyLinkClicked();
    void onApplyProClicked();
    void onTestDcsClicked();
    void onDcTestFinished(DcProbeBatch batch);
    void pollStats();
    void retranslateUi();

private:
    QWidget* buildCard(const QString &title, QWidget *content, QLabel **titleOut = nullptr);
    void loadSettings();
    void saveSettings();
    void updateQrAndLinks();
    void updateButtonStyles();
    void configureFirewallRule(bool enable, int port);
    QString buildLocalTgUri() const;
    QString buildLanTgUri() const;
    static QString formatBytes(quint64 bytes);
    static QString generatePassword();

    PowerOrbButton *m_orbBtn = nullptr;
    QLabel *m_statusCardTitle = nullptr;
    QLabel *m_statusLabel = nullptr;
    QLabel *m_dcBadgeLabel = nullptr;
    QLabel *m_activeLbl = nullptr;
    QLabel *m_activeVal = nullptr;
    QLabel *m_wsLbl = nullptr;
    QLabel *m_wsVal = nullptr;
    QLabel *m_trafficLbl = nullptr;
    QLabel *m_trafficVal = nullptr;

    QPushButton *m_toggleBtn = nullptr;
    QPushButton *m_connectTgBtn = nullptr;
    QPushButton *m_copyLinkBtn = nullptr;
    QLabel *m_hintLabel = nullptr;

    QLabel *m_lanCardTitle = nullptr;
    QCheckBox *m_lanCheck = nullptr;
    QWidget *m_lanBody = nullptr;
    QrCodeWidget *m_qrWidget = nullptr;
    QLabel *m_lanInfoLabel = nullptr;
    QPushButton *m_copyLanBtn = nullptr;

    QWidget *m_proCard = nullptr;
    QLabel *m_proCardTitle = nullptr;
    QLabel *m_portLbl = nullptr;
    QSpinBox *m_portSpin = nullptr;
    QLabel *m_workerLbl = nullptr;
    QLineEdit *m_workerEdit = nullptr;
    QPushButton *m_applyProBtn = nullptr;
    QPushButton *m_testDcsBtn = nullptr;
    std::array<QLabel *, 5> m_dcPills{};

    QTimer *m_pollTimer = nullptr;
    std::shared_ptr<std::atomic_bool> m_alive = std::make_shared<std::atomic_bool>(true);

    bool m_running = false;
    bool m_proMode = false;
    bool m_testingDcs = false;
    int m_port = 1080;
    bool m_allowLan = false;
    QString m_lanIp;
    QString m_lanUser = "tg";
    QString m_lanPass;
    QString m_customDomain;
    DcProbeBatch m_lastBatch;
};

#endif // TELEGRAMPAGE_H
