#ifndef AUTOTESTPAGE_H
#define AUTOTESTPAGE_H

#include <QWidget>
#include <QTableWidget>
#include <QPushButton>
#include <QLineEdit>
#include <QComboBox>
#include <QProgressBar>
#include <QLabel>
#include <QThread>
#include <QStringList>
#include <QPointer>

class EngineWorker;
class AutoTestWorker;

class AutoTestPage : public QWidget {
    Q_OBJECT

public:
    explicit AutoTestPage(QWidget *parent, EngineWorker *mainWorker);
    ~AutoTestPage() override;

    void shutdown();

public slots:
    void startQuickAutoSetup();

signals:
    void requestRunTest(QStringList hosts, QString savedHostlist);
    void requestApplyCmdline(QString cmdline);
    void requestStartEngine();
    void requestStopEngine();
    void strategyApplied();
    void runningChanged(bool running);
    void quickSetupFinished(bool success, QString strategyName);

private slots:
    void onSuiteChanged(int index);
    void onRunClicked();
    void onStopClicked();
    void onApplyClicked();
    void onRowDoubleClicked(int row, int col);
    void onBaselineCompleted(int openCount, int totalCount, QStringList blockedHosts);
    void onPresetStarted(int rowIndex, QString presetName);
    void onHostTested(int rowIndex, QString host, bool success, int latencyMs);
    void onPresetFinished(int rowIndex, QString cmdline, int passedCount, int totalCount,
                          double avgLatencyMs, QStringList failedHosts);
    void onTestCompleted(bool cancelled);
    void onTestAborted(QString reason);
    void retranslateUi();

private:
    QWidget* buildCard(const QString &title, QWidget *content, QLabel **titleOut = nullptr);
    void rebuildTableHeaders();
    void applyCandidateRow(int row, bool autoStartEngine);
    static QString suiteHostsForIndex(int index);
    static QString shortHostHeader(const QString &host);

    QLabel *m_introLabel = nullptr;
    QLabel *m_suiteLbl = nullptr;
    QComboBox *m_suiteCombo = nullptr;
    QLabel *m_hostsLbl = nullptr;
    QLabel *m_cardTitle = nullptr;
    QLineEdit *m_hostsInput = nullptr;
    QLabel *m_baselineLabel = nullptr;
    QProgressBar *m_progressBar = nullptr;
    QTableWidget *m_table = nullptr;
    QPushButton *m_runBtn = nullptr;
    QPushButton *m_stopBtn = nullptr;
    QPushButton *m_applyBtn = nullptr;
    QLabel *m_statusLabel = nullptr;

    QThread *m_testThread = nullptr;
    AutoTestWorker *m_testWorker = nullptr;
    QPointer<EngineWorker> m_mainWorker;

    QStringList m_hosts;
    QStringList m_candidateNames;
    QStringList m_candidateCmdlines;

    int m_bestRowIndex = -1;
    int m_bestPassed = -1;
    int m_bestTotal = 0;
    double m_bestLatency = 999999.0;
    QStringList m_bestFailedHosts;
    int m_baselineOpen = -1;
    int m_baselineTotal = 0;
    bool m_quickAutoSetupMode = false;
};

#endif // AUTOTESTPAGE_H
