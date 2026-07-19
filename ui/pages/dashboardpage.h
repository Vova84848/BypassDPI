#ifndef DASHBOARDPAGE_H
#define DASHBOARDPAGE_H

#include <QWidget>
#include <QPushButton>
#include <QLabel>
#include <QComboBox>
#include <QPlainTextEdit>

class StatusIndicator;
class EngineWorker;

class DashboardPage : public QWidget {
    Q_OBJECT

public:
    explicit DashboardPage(QWidget *parent, EngineWorker *worker);

private slots:
    void onToggleClicked();
    void onStatsUpdated(quint64 packetsProcessed, quint64 packetsModified, quint64 bytesProcessed);
    void onStateChanged(bool running);
    void onLogMessage(int level, QString message);

signals:
    void requestStart();
    void requestStop();
    void requestSetStrategy(int presetIndex);

private:
    QWidget* buildCard(const QString &title, QWidget *content);

    StatusIndicator *m_statusIndicator;
    QLabel *m_statusLabel;
    QPushButton *m_toggleButton;
    QLabel *m_packetsLabel;
    QLabel *m_bytesLabel;
    QComboBox *m_profileCombo;
    QPlainTextEdit *m_logsView;

    EngineWorker *m_worker;
    bool m_enabled = false;
};

#endif // DASHBOARDPAGE_H
