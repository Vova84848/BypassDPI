#ifndef DASHBOARDPAGE_H
#define DASHBOARDPAGE_H

#include <QWidget>
#include <QPushButton>
#include <QLabel>
#include <QComboBox>
#include <QCheckBox>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>

class PowerOrbButton;
class EngineWorker;

class DashboardPage : public QWidget {
    Q_OBJECT

public:
    explicit DashboardPage(QWidget *parent, EngineWorker *worker);

public slots:
    void setAutoTestRunning(bool running);
    void setProMode(bool proMode);
    void setTelegramRunning(bool running);
    void showQuickSetupBanner(bool success, const QString &strategyName);

signals:
    void requestStart();
    void requestStop();
    void requestSetStrategy(int presetIndex);
    void requestSetCustomCmdline(QString cmdline);
    void requestSetAllDomains(bool allDomains);
    void requestQuickAutoSetup();
    void requestOpenTelegram();
    void profileImported();
    void strategyParamsSynced();

private slots:
    void onToggleClicked();
    void onApplyCmdlineClicked();
    void onCopyCmdlineClicked();
    void onImportClicked();
    void onExportClicked();
    void onStatsUpdated(quint64 packetsProcessed, quint64 packetsModified, quint64 bytesProcessed);
    void onStateChanged(bool running);
    void onStrategyChanged(int presetIndex, QString cmdline);
    void onLogMessage(int level, QString message);
    void retranslateUi();

private:
    QWidget* buildCard(const QString &title, QWidget *content, QLabel **titleOut = nullptr);
    QWidget* buildMiniStat(QLabel **titleOut, QLabel **valueOut, const QString &initialValue);
    static QString formatBytes(quint64 bytes);

    /* Simple mode (Amnezia / WARP minimalist hero) */
    QWidget *m_simpleContainer = nullptr;
    PowerOrbButton *m_heroOrb = nullptr;
    QLabel *m_heroStatusLabel = nullptr;
    QLabel *m_heroModePill = nullptr;
    QLabel *m_heroHintLabel = nullptr;
    QLabel *m_miniBytesLbl = nullptr;
    QLabel *m_miniBytesVal = nullptr;
    QLabel *m_miniModLbl = nullptr;
    QLabel *m_miniModVal = nullptr;
    QLabel *m_miniTgLbl = nullptr;
    QLabel *m_miniTgVal = nullptr;
    QPushButton *m_quickAutoBtn = nullptr;
    QPushButton *m_quickTgBtn = nullptr;

    /* Pro mode (compact header + full Profile & Logs workspace) */
    QWidget *m_proContainer = nullptr;
    PowerOrbButton *m_proOrb = nullptr;
    QLabel *m_proStatusLabel = nullptr;
    QPushButton *m_toggleButton = nullptr;
    QLabel *m_packetsTitleLabel = nullptr;
    QLabel *m_modifiedTitleLabel = nullptr;
    QLabel *m_bytesTitleLabel = nullptr;
    QLabel *m_packetsLabel = nullptr;
    QLabel *m_modifiedLabel = nullptr;
    QLabel *m_bytesLabel = nullptr;
    QLabel *m_profileCardTitle = nullptr;
    QLabel *m_logsCardTitle = nullptr;
    QComboBox *m_profileCombo = nullptr;
    QCheckBox *m_allDomainsCheck = nullptr;
    QLineEdit *m_cmdlineEdit = nullptr;
    QPushButton *m_applyCmdBtn = nullptr;
    QPushButton *m_copyCmdBtn = nullptr;
    QPushButton *m_importBtn = nullptr;
    QPushButton *m_exportBtn = nullptr;
    QLabel *m_versionLabel = nullptr;
    QPlainTextEdit *m_logsView = nullptr;

    QPointer<EngineWorker> m_worker;
    bool m_enabled = false;
    bool m_autoTestRunning = false;
    bool m_proMode = false;
    bool m_tgRunning = false;
    bool m_hasLogs = false;
    bool m_hasQuickSetupBanner = false;
    bool m_quickBannerSuccess = false;
    QString m_quickBannerName;
    QString m_currentModeName;
};

#endif // DASHBOARDPAGE_H
