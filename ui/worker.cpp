#include "worker.h"
#include "logger.h"
#include "strategycmdline.h"
#include <QMutex>
#include <QMutexLocker>

static QMutex g_loggingMutex;
static EngineWorker *g_loggingTarget = nullptr;

static void engineLogTrampoline(log_level_t level, const char *message) {
    QMutexLocker locker(&g_loggingMutex);
    if (g_loggingTarget) {
        emit g_loggingTarget->logMessage(static_cast<int>(level), QString::fromUtf8(message));
    }
}

EngineWorker::EngineWorker(QObject *parent) : QObject(parent) {
    m_pollTimer = new QTimer(this);
    m_pollTimer->setInterval(500);
    connect(m_pollTimer, &QTimer::timeout, this, &EngineWorker::pollStats);

    rebuildFromPreset();

    {
        QMutexLocker locker(&g_loggingMutex);
        g_loggingTarget = this;
    }
    logger_set_callback(engineLogTrampoline);
}

EngineWorker::~EngineWorker() {
    {
        QMutexLocker locker(&g_loggingMutex);
        if (g_loggingTarget == this) {
            g_loggingTarget = nullptr;
        }
    }
    logger_set_callback(nullptr);
    stop();
}

void EngineWorker::rebuildFromPreset() {
    const int customIdx = StrategyCmdline::presets().size();
    if (m_presetIndex >= customIdx && !m_customCmdline.isEmpty()) {
        strategy_t parsed;
        if (StrategyCmdline::parse(m_customCmdline, &parsed, nullptr)) {
            m_strategy = parsed;
            if (m_allDomains) m_strategy.all_domains = 1;
            return;
        }
    }

    m_strategy = StrategyCmdline::presetStrategy(m_presetIndex);
    m_strategy.fake_ttl = static_cast<uint8_t>(qBound(1, m_fakeTtl, 255));
    m_strategy.repeats = static_cast<uint8_t>(qBound(1, m_repeats, 20));
    m_strategy.fragment_count = static_cast<uint8_t>(qBound(2, m_fragmentCount, 64));
    m_strategy.autottl_delta = static_cast<uint8_t>(qBound(0, m_autoTtlDelta, 30));
    m_strategy.autottl_min = 3;
    m_strategy.autottl_max = 20;
    m_strategy.all_domains = m_allDomains ? 1 : 0;
    m_strategy.syndata_on_syn = (m_syndataOnSyn || m_strategy.method == DESYNC_SYNDATA) ? 1 : 0;
    if (m_splitPos >= 0) {
        m_strategy.split_pos = static_cast<uint32_t>(m_splitPos);
    }

    switch (m_foolingMode) {
        case 1: m_strategy.fooling = static_cast<fooling_flags_t>(FOOL_BADSEQ | FOOL_BADSUM); break;
        case 2: m_strategy.fooling = FOOL_BADSEQ; break;
        case 3: m_strategy.fooling = FOOL_BADSUM; break;
        case 4: m_strategy.fooling = static_cast<fooling_flags_t>(FOOL_BADSUM | FOOL_DATANOACK); break;
        case 5: m_strategy.fooling = FOOL_DATANOACK; break;
        case 6: m_strategy.fooling = FOOL_NONE; break;
        default: break;
    }

    switch (m_quicMode) {
        case 1: m_strategy.quic_mode = QUIC_BLOCK; break;
        case 2: m_strategy.quic_mode = QUIC_PASS; break;
        default: m_strategy.quic_mode = QUIC_FRAGMENT; break;
    }
}

void EngineWorker::setStrategy(int presetIndex) {
    const int customIdx = StrategyCmdline::presets().size();
    m_presetIndex = qBound(0, presetIndex, customIdx);
    rebuildFromPreset();
    emit strategyChanged(m_presetIndex, StrategyCmdline::format(m_strategy));
}

void EngineWorker::setCustomCmdline(QString cmdline) {
    strategy_t parsed;
    QString err;
    if (!StrategyCmdline::parse(cmdline, &parsed, &err)) {
        LOG_W("Invalid cmdline \"%s\": %s", cmdline.toUtf8().constData(), err.toUtf8().constData());
        return;
    }

    m_customCmdline = StrategyCmdline::format(parsed);
    m_presetIndex = StrategyCmdline::presets().size();
    m_strategy = parsed;
    m_fakeTtl = parsed.fake_ttl;
    m_repeats = parsed.repeats;
    m_fragmentCount = parsed.fragment_count;
    m_autoTtlDelta = parsed.autottl_delta;
    m_splitPos = static_cast<int>(parsed.split_pos);
    m_allDomains = parsed.all_domains != 0;
    m_syndataOnSyn = parsed.syndata_on_syn != 0;

    LOG_I("Custom strategy applied: %s", m_customCmdline.toUtf8().constData());
    emit strategyChanged(m_presetIndex, m_customCmdline);
}

void EngineWorker::setAllDomains(bool allDomains) {
    m_allDomains = allDomains;
    m_strategy.all_domains = allDomains ? 1 : 0;
    if (m_presetIndex >= StrategyCmdline::presets().size() && !m_customCmdline.isEmpty()) {
        m_customCmdline = StrategyCmdline::format(m_strategy);
    }
    emit strategyChanged(m_presetIndex, StrategyCmdline::format(m_strategy));
}

void EngineWorker::applySettings(int fakeTtl, int repeats, int fragmentCount,
                                 int foolingMode, int quicMode,
                                 int autoTtlDelta, int splitPos,
                                 bool allDomains, bool syndataOnSyn,
                                 QString hostlist, QString ipRanges) {
    m_fakeTtl = qBound(1, fakeTtl, 255);
    m_repeats = qBound(1, repeats, 20);
    m_fragmentCount = qBound(2, fragmentCount, 64);
    m_foolingMode = qBound(0, foolingMode, 6);
    m_quicMode = qBound(0, quicMode, 2);
    m_autoTtlDelta = qBound(0, autoTtlDelta, 30);
    m_splitPos = qMax(0, splitPos);
    m_allDomains = allDomains;
    m_syndataOnSyn = syndataOnSyn;

    if (m_presetIndex < StrategyCmdline::presets().size()) {
        rebuildFromPreset();
    } else {
        m_strategy.all_domains = m_allDomains ? 1 : 0;
        m_strategy.syndata_on_syn = m_syndataOnSyn ? 1 : 0;
    }

    QByteArray hostUtf8 = hostlist.toUtf8();
    engine_set_hostlist(hostUtf8.constData());

    QByteArray ipUtf8 = ipRanges.toUtf8();
    engine_set_ip_ranges(ipUtf8.constData());

    LOG_I("Settings applied: %s", StrategyCmdline::format(m_strategy).toUtf8().constData());
    emit strategyChanged(m_presetIndex, StrategyCmdline::format(m_strategy));
}

void EngineWorker::start() {
    engine_result_t res = engine_start(&m_strategy);

    if (res == ENGINE_OK) {
        m_pollTimer->start();
        emit stateChanged(true);
    } else {
        if (res == ENGINE_ERR_NOT_ADMIN) {
            LOG_E("Engine start denied: run BypassDPI.exe as Administrator");
        } else if (res == ENGINE_ERR_WINDIVERT_OPEN) {
            LOG_E("Engine start failed: could not open WinDivert driver");
        }
        emit stateChanged(false);
    }
}

void EngineWorker::stop() {
    engine_stop();
    m_pollTimer->stop();
    emit stateChanged(false);
}

void EngineWorker::pollStats() {
    if (!engine_is_running()) {
        stop();
        return;
    }
    engine_stats_t stats;
    engine_get_stats(&stats);
    emit statsUpdated(stats.packets_processed, stats.packets_modified, stats.bytes_processed);
    emit detailedStatsUpdated(stats.packets_processed, stats.packets_modified,
                              stats.bytes_processed, stats.quic_packets_blocked);
}
