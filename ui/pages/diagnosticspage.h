#ifndef DIAGNOSTICSPAGE_H
#define DIAGNOSTICSPAGE_H

#include <QWidget>
#include <QLabel>
#include <QPushButton>
#include <QThread>
#include <QStringList>
#include <QPointer>
#include <atomic>
#include <memory>

struct DiagnosticsSnapshot {
    bool hasData = false;
    int isAdmin = 0;
    int windivertOk = 0;
    int windivertErrorCode = 0;
    bool dnsSuspicious = false;
    QString dnsSummary;
    bool hostsSuspicious = false;
    QStringList hostsConflicts;
};

class DiagnosticsPage : public QWidget {
    Q_OBJECT

public:
    explicit DiagnosticsPage(QWidget *parent = nullptr);
    ~DiagnosticsPage() override;

private slots:
    void runChecks();
    void onChecksFinished(DiagnosticsSnapshot snapshot);
    void retranslateUi();

private:
    QWidget* buildCard(const QString &title, QWidget *content, QLabel **titleOut = nullptr);
    QWidget* buildCheckRow(QLabel **nameOut, QLabel **statusOut, QLabel **detailOut);
    void renderSnapshot();

    QLabel *m_cardTitle = nullptr;
    QLabel *m_adminName = nullptr;
    QLabel *m_adminStatus;
    QLabel *m_adminDetail;
    QLabel *m_windivertName = nullptr;
    QLabel *m_windivertStatus;
    QLabel *m_windivertDetail;
    QLabel *m_dnsName = nullptr;
    QLabel *m_dnsStatus;
    QLabel *m_dnsDetail;
    QLabel *m_hostsName = nullptr;
    QLabel *m_hostsStatus = nullptr;
    QLabel *m_hostsDetail = nullptr;
    QPushButton *m_rerunBtn = nullptr;

    QPointer<QThread> m_workerThread;
    std::shared_ptr<std::atomic_bool> m_alive = std::make_shared<std::atomic_bool>(true);
    bool m_checking = false;
    DiagnosticsSnapshot m_snapshot;
};

#endif // DIAGNOSTICSPAGE_H
