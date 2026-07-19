#ifndef AUTOTESTPAGE_H
#define AUTOTESTPAGE_H

#include <QWidget>
#include <QTableWidget>
#include <QPushButton>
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
    void requestRunTest(QStringList hosts, int fakeTtl, int repeats, int fragmentCount);
    void requestApplyPreset(int presetIndex);

private slots:
    void onRunClicked();
    void onApplyClicked();
    void onPresetStarted(int presetIndex, QString presetName);
    void onHostTested(int presetIndex, QString host, bool success, int latencyMs);
    void onPresetFinished(int presetIndex, double successRate, double avgLatencyMs);
    void onTestCompleted();
    void onTestAborted(QString reason);

private:
    QWidget* buildCard(const QString &title, QWidget *content);

    QTableWidget *m_table;
    QPushButton *m_runBtn;
    QPushButton *m_applyBtn;
    QLabel *m_statusLabel;

    QThread *m_testThread;
    AutoTestWorker *m_testWorker;
    EngineWorker *m_mainWorker;

    QStringList m_hosts;
    QStringList m_presetNames;

    int m_bestPresetIndex = -1;
    double m_bestSuccessRate = -1.0;
    double m_bestLatency = 999999.0;
};

#endif // AUTOTESTPAGE_H
