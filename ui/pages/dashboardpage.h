#ifndef DASHBOARDPAGE_H
#define DASHBOARDPAGE_H

#include <QWidget>
#include <QPushButton>
#include <QLabel>
#include <QComboBox>
#include <QCheckBox>
#include <QLineEdit>
#include <QPlainTextEdit>

class StatusIndicator;
class EngineWorker;

class DashboardPage : public QWidget {
    Q_OBJECT

public:
    explicit DashboardPage(QWidget *parent, EngineWorker *worker);

signals:
    void requestStart();
    void requestStop();
    void requestSetStrategy(int presetIndex);
    void requestSetCustomCmdline(QString cmdline);
    void requestSetAllDomains(bool allDomains);
    void profileImported();

private slots:
    void onToggleClicked();
    void onApplyCmdlineClicked();
    void onImportClicked();
    void onExportClicked();
    void onStatsUpdated(quint64 packetsProcessed, quint64 packetsModified, quint64 bytesProcessed);
    void onStateChanged(bool running);
    void onStrategyChanged(int presetIndex, QString cmdline);
    void onLogMessage(int level, QString message);
    void retranslateUi();

private:
    QWidget* buildCard(const QString &title, QWidget *content, QLabel **titleOut = nullptr);

    StatusIndicator *m_statusIndicator;
    QLabel *m_statusCardTitle = nullptr;
    QLabel *m_statsCardTitle = nullptr;
    QLabel *m_profileCardTitle = nullptr;
    QLabel *m_logsCardTitle = nullptr;

    QLabel *m_statusLabel;
    QPushButton *m_toggleButton;
    QLabel *m_packetsTitleLabel = nullptr;
    QLabel *m_modifiedTitleLabel = nullptr;
    QLabel *m_bytesTitleLabel = nullptr;
    QLabel *m_packetsLabel;
    QLabel *m_modifiedLabel;
    QLabel *m_bytesLabel;
    QComboBox *m_profileCombo;
    QCheckBox *m_allDomainsCheck;
    QLineEdit *m_cmdlineEdit;
    QPushButton *m_applyCmdBtn;
    QPushButton *m_importBtn;
    QPushButton *m_exportBtn;
    QLabel *m_versionLabel = nullptr;
    QPlainTextEdit *m_logsView;

    EngineWorker *m_worker;
    bool m_enabled = false;
    bool m_hasLogs = false;
};

#endif // DASHBOARDPAGE_H
