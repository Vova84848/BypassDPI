#ifndef AUTOTESTPAGE_H
#define AUTOTESTPAGE_H

#include <QWidget>
#include <QTableWidget>
#include <QPushButton>
#include <QLineEdit>
#include <QLabel>
#include <QThread>
#include <QStringList>

class EngineWorker;
class AutoTestWorker;

class AutoTestPage : public QWidget {
    Q_OBJECT

public:
    explicit AutoTestPage(QWidget *parent, EngineWorker *mainWorker);
    ~AutoTestPage() override;

signals:
    void requestRunTest(QStringList hosts, QString savedHostlist);
    void requestApplyCmdline(QString cmdline);

private slots:
    void onRunClicked();
    void onStopClicked();
    void onApplyClicked();
    void onRowDoubleClicked(int row, int col);
    void onPresetStarted(int rowIndex, QString presetName);
    void onHostTested(int rowIndex, QString host, bool success, int latencyMs);
    void onPresetFinished(int rowIndex, QString cmdline, double successRate, double avgLatencyMs);
    void onTestCompleted(bool cancelled);
    void onTestAborted(QString reason);
    void retranslateUi();

private:
    QWidget* buildCard(const QString &title, QWidget *content, QLabel **titleOut = nullptr);
    void rebuildTableHeaders();
    void applyCandidateRow(int row);

    QLabel *m_introLabel = nullptr;
    QLabel *m_hostsLbl = nullptr;
    QLabel *m_cardTitle = nullptr;
    QLineEdit *m_hostsInput;
    QTableWidget *m_table;
    QPushButton *m_runBtn;
    QPushButton *m_stopBtn;
    QPushButton *m_applyBtn;
    QLabel *m_statusLabel;

    QThread *m_testThread;
    AutoTestWorker *m_testWorker;
    EngineWorker *m_mainWorker;

    QStringList m_hosts;
    QStringList m_candidateNames;
    QStringList m_candidateCmdlines;

    int m_bestRowIndex = -1;
    double m_bestSuccessRate = -1.0;
    double m_bestLatency = 999999.0;
};

#endif // AUTOTESTPAGE_H
