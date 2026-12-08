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

    static int foolingModeFromFlags(fooling_flags_t flags);

public slots:
    void start();
    void stop();
    void setStrategy(int presetIndex);
    void setCustomCmdline(QString cmdline);
    void setAllDomains(bool allDomains);
    void applySettings(int fakeTtl, int repeats, int fragmentCount,
                       int foolingMode, int quicMode,
                       int autoTtlDelta, int splitPos,
                       bool allDomains, bool syndataOnSyn,
                       QString hostlist, QString ipRanges);

signals:
    void statsUpdated(quint64 packetsProcessed, quint64 packetsModified, quint64 bytesProcessed);
    void detailedStatsUpdated(quint64 packetsProcessed, quint64 packetsModified,
                              quint64 bytesProcessed, quint64 quicBlocked);
    void stateChanged(bool running);
    void strategyChanged(int presetIndex, QString cmdline);
    void logMessage(int level, QString message);

private slots:
    void pollStats();

private:
    void rebuildFromPreset();
    void applyParamsToStrategy(strategy_t &s) const;

    QTimer *m_pollTimer;
    strategy_t m_strategy;
    int m_presetIndex = 8;
    QString m_customCmdline;

    int m_fakeTtl = 8;
    int m_repeats = 3;
    int m_fragmentCount = 16;
    int m_foolingMode = 0;
    int m_quicMode = 1;
    int m_autoTtlDelta = 2;
    int m_splitPos = 0;
    bool m_allDomains = false;
    bool m_syndataOnSyn = false;
};

#endif // WORKER_H
