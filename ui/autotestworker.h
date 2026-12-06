#ifndef AUTOTESTWORKER_H
#define AUTOTESTWORKER_H

#include <QObject>
#include <QStringList>
#include <atomic>

struct AutoTestCandidate {
    QString name;
    QString cmdline;
};

class AutoTestWorker : public QObject {
    Q_OBJECT

public:
    explicit AutoTestWorker(QObject *parent = nullptr);

    static QList<AutoTestCandidate> defaultCandidates();
    void requestCancel();

public slots:
    void runFullTest(QStringList hosts, QString savedHostlist);

signals:
    void presetStarted(int rowIndex, QString presetName);
    void hostTested(int rowIndex, QString host, bool success, int latencyMs);
    void presetFinished(int rowIndex, QString cmdline, double successRate, double avgLatencyMs);
    void testCompleted(bool cancelled);
    void testAborted(QString reason);

private:
    std::atomic<bool> m_cancelRequested{false};
};

#endif // AUTOTESTWORKER_H
