#include "worker.h"
#include "logger.h"

static EngineWorker *g_loggingTarget = nullptr;

static void engineLogTrampoline(log_level_t level, const char *message) {
    if (g_loggingTarget) {
        g_loggingTarget->logMessage(static_cast<int>(level), QString::fromUtf8(message));
    }
}

EngineWorker::EngineWorker(QObject *parent) : QObject(parent) {
    m_pollTimer = new QTimer(this);
    m_pollTimer->setInterval(500);
    connect(m_pollTimer, &QTimer::timeout, this, &EngineWorker::pollStats);

    m_strategy = strategy_preset_split();

    g_loggingTarget = this;
    logger_set_callback(engineLogTrampoline);
}

EngineWorker::~EngineWorker() {
    stop();
    if (g_loggingTarget == this) {
        g_loggingTarget = nullptr;
        logger_set_callback(nullptr);
    }
}

void EngineWorker::setStrategy(int presetIndex) {
    switch (presetIndex) {
        case 0: m_strategy = strategy_preset_split(); break;
        case 1: m_strategy = strategy_preset_fake_split(); break;
        case 2: m_strategy = strategy_preset_disorder(); break;
        case 3: m_strategy = strategy_preset_multisplit(); break;
        default: m_strategy = strategy_preset_split(); break;
    }
}

void EngineWorker::applySettings(int fakeTtl, int repeats, int fragmentCount, QString hostlist) {
    m_strategy.fake_ttl = static_cast<uint8_t>(qBound(1, fakeTtl, 255));
    m_strategy.repeats = static_cast<uint8_t>(qBound(1, repeats, 20));
    m_strategy.fragment_count = static_cast<uint8_t>(qBound(2, fragmentCount, 64));

    QByteArray utf8 = hostlist.toUtf8();
    engine_set_hostlist(utf8.constData());

    LOG_I("Settings applied: fake_ttl=%d repeats=%d fragments=%d",
          m_strategy.fake_ttl, m_strategy.repeats, m_strategy.fragment_count);
}

void EngineWorker::start() {
    engine_result_t res = engine_start(&m_strategy);

    if (res == ENGINE_OK) {
        m_pollTimer->start();
        emit stateChanged(true);
    } else {
        emit stateChanged(false);
    }
}

void EngineWorker::stop() {
    engine_stop();
    m_pollTimer->stop();
    emit stateChanged(false);
}

void EngineWorker::pollStats() {
    engine_stats_t stats;
    engine_get_stats(&stats);
    emit statsUpdated(stats.packets_processed, stats.packets_modified, stats.bytes_processed);
}
