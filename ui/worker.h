#ifndef WORKER_H
#define WORKER_H

#include <QObject>
#include <QThread>
#include <QTimer>
#include "engine.h"

class EngineWorker : public QObject {
    Q_OBJECT

public:
    explicit EngineWorker(QObject *parent = nullptr);
    ~EngineWorker() override;

public slots:
    void start();
    void stop();
    void setStrategy(int presetIndex);
    void applySettings(int fakeTtl, int repeats, int fragmentCount, QString hostlist);

signals:
    void statsUpdated(quint64 packetsProcessed, quint64 packetsModified, quint64 bytesProcessed);
    void stateChanged(bool running);
    void logMessage(int level, QString message);

private slots:
    void pollStats();

private:
    QTimer *m_pollTimer;
    strategy_t m_strategy;
};

#endif // WORKER_H
