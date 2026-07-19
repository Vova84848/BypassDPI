#include "autotestworker.h"
#include "engine.h"
#include "logger.h"
#include <QThread>

struct PresetInfo {
    desync_method_t method;
    const char *name;
};

AutoTestWorker::AutoTestWorker(QObject *parent) : QObject(parent) {}

void AutoTestWorker::runFullTest(QStringList hosts, int fakeTtl, int repeats, int fragmentCount) {
    if (engine_is_running()) {
        emit testAborted("Сначала выключи защиту на Dashboard — автотест не может "
                          "работать одновременно с активным движком.");
        return;
    }

    // Быстрая проверка перед тестом: example.com нигде не блокируется, поэтому
    // если он не открывается даже без всякой стратегии - дело не в DPI, а в
    // сети/DNS/прокси вообще, и гонять все 4 стратегии по мёртвому интернету
    // бессмысленно (и только путает, выглядя так же, как "DPI победил везде").
    int baselineLatencyMs = 0;
    int baselineOk = engine_test_host_https("example.com", 4000, &baselineLatencyMs);
    if (!baselineOk) {
        emit testAborted("example.com не открылся даже без стратегии обхода — "
                          "похоже, дело не в DPI, а в сети вообще (нет интернета, "
                          "упал DNS, или мешает антивирус/прокси). Проверь "
                          "соединение и попробуй снова.");
        return;
    }

    static const PresetInfo presets[] = {
        { DESYNC_SPLIT,      "Split" },
        { DESYNC_FAKE_SPLIT, "Fake + Split" },
        { DESYNC_DISORDER,   "Disorder" },
        { DESYNC_MULTISPLIT, "Multisplit" },
    };
    const int presetCount = 4;

    for (int p = 0; p < presetCount; ++p) {
        emit presetStarted(p, QString::fromUtf8(presets[p].name));

        strategy_t strat;
        switch (presets[p].method) {
            case DESYNC_SPLIT:      strat = strategy_preset_split(); break;
            case DESYNC_FAKE_SPLIT: strat = strategy_preset_fake_split(); break;
            case DESYNC_DISORDER:   strat = strategy_preset_disorder(); break;
            case DESYNC_MULTISPLIT: strat = strategy_preset_multisplit(); break;
            default:                strat = strategy_preset_split(); break;
        }
        strat.fake_ttl = static_cast<uint8_t>(fakeTtl);
        strat.repeats = static_cast<uint8_t>(repeats);
        strat.fragment_count = static_cast<uint8_t>(fragmentCount);

        engine_result_t res = engine_start(&strat);
        if (res != ENGINE_OK) {
            emit testAborted(QString("Не удалось запустить движок для стратегии %1")
                              .arg(presets[p].name));
            return;
        }

        // Даём WinDivert время открыть хендл перед первым запросом
        QThread::msleep(400);

        int successCount = 0;
        double totalLatency = 0;

        for (const QString &host : hosts) {
            QByteArray hostUtf8 = host.toUtf8();
            int latencyMs = 0;
            int ok = engine_test_host_https(hostUtf8.constData(), 4000, &latencyMs);

            emit hostTested(p, host, ok != 0, latencyMs);

            if (ok) {
                successCount++;
                totalLatency += latencyMs;
            }
        }

        engine_stop();

        double successRate = hosts.isEmpty() ? 0.0 : (100.0 * successCount / hosts.size());
        double avgLatency = successCount > 0 ? (totalLatency / successCount) : 0.0;

        emit presetFinished(p, successRate, avgLatency);

        QThread::msleep(200);
    }

    emit testCompleted();
}