#ifndef AUTOTESTWORKER_H
#define AUTOTESTWORKER_H

#include <QObject>
#include <QStringList>

class AutoTestWorker : public QObject {
    Q_OBJECT

public:
    explicit AutoTestWorker(QObject *parent = nullptr);

public slots:
    void runFullTest(QStringList hosts, int fakeTtl, int repeats, int fragmentCount);

signals:
    void presetStarted(int presetIndex, QString presetName);
    void hostTested(int presetIndex, QString host, bool success, int latencyMs);
    void presetFinished(int presetIndex, double successRate, double avgLatencyMs);
    void testCompleted();
    void testAborted(QString reason);
};

#endif // AUTOTESTWORKER_H
