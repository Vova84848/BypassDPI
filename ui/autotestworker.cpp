#include "autotestworker.h"
#include "i18n.h"
#include "strategycmdline.h"
#include "engine.h"
#include "logger.h"
#include <QThread>

AutoTestWorker::AutoTestWorker(QObject *parent) : QObject(parent) {}

QList<AutoTestCandidate> AutoTestWorker::defaultCandidates() {
    return {
        { "Split (midsld)",
          "--dpi-desync=split --dpi-desync-split-pos=midsld --quic=fragment" },
        { "Disorder (midsld)",
          "--dpi-desync=disorder --dpi-desync-split-pos=midsld --quic=fragment" },
        { "Multisplit (16 frags)",
          "--dpi-desync=multisplit --dpi-desync-fragments=16 --quic=fragment" },
        { "Fake (AutoTTL + BadSum)",
          "--dpi-desync=fake --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --quic=fragment" },
        { "Fake + Split (AutoTTL + BadSeq)",
          "--dpi-desync=fake,split --dpi-desync-split-pos=1 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --quic=fragment" },
        { "Fake + Split (TTL=6 + BadSum + DataNoAck)",
          "--dpi-desync=fake,split --dpi-desync-split-pos=midsld --dpi-desync-ttl=6 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=4 --quic=block" },
        { "Fake + Disorder (AutoTTL + BadSum)",
          "--dpi-desync=fake,disorder --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --quic=fragment" },
        { "Fake + Disorder (TTL=6 + BadSum + DataNoAck)",
          "--dpi-desync=fake,disorder --dpi-desync-split-pos=midsld --dpi-desync-ttl=6 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=4 --quic=block" },
        { "Fake + Multisplit (AutoTTL + BadSum)",
          "--dpi-desync=fake,multisplit --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --quic=fragment" },
        { "Fake + Multidisorder (AutoTTL + BadSum)",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --quic=block" },
        { "Fake + Multidisorder (TTL=6 + BadSum + DataNoAck)",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-ttl=6 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=4 --quic=block" },
        { "Fake + Multidisorder + Syndata (Discord/YT)",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --syndata --quic=block" },
        { "Syndata + Split (TTL=6 + BadSum)",
          "--dpi-desync=syndata --dpi-desync-ttl=6 --dpi-desync-fooling=badsum --dpi-desync-repeats=2 --quic=block" },
    };
}

void AutoTestWorker::requestCancel() {
    m_cancelRequested.store(true);
}

void AutoTestWorker::runFullTest(QStringList hosts, QString savedHostlist) {
    m_cancelRequested.store(false);

    if (engine_is_running()) {
        emit testAborted(L("Сначала выключи защиту на Главной — автоподбор не может "
                           "работать одновременно с активным движком.",
                           "Disable protection on Dashboard first — Strategy Finder cannot "
                           "run while the engine is active."));
        return;
    }

    int baselineLatencyMs = 0;
    int baselineOk = engine_test_host_https("example.com", 4000, &baselineLatencyMs);
    if (!baselineOk) {
        emit testAborted(L("example.com не открылся даже без стратегии обхода — "
                           "похоже, дело не в DPI, а в сети вообще (нет интернета, "
                           "упал DNS, или мешает антивирус/прокси).",
                           "example.com failed to open even without DPI bypass — "
                           "it looks like a general network/DNS/proxy issue rather than DPI."));
        return;
    }

    QByteArray testHostlistUtf8 = hosts.join("\n").toUtf8();
    engine_set_hostlist(testHostlistUtf8.constData());

    const auto candidates = defaultCandidates();
    bool cancelled = false;

    for (int p = 0; p < candidates.size(); ++p) {
        if (m_cancelRequested.load()) {
            cancelled = true;
            break;
        }

        const auto &cand = candidates[p];
        emit presetStarted(p, cand.name);

        strategy_t strat;
        if (!StrategyCmdline::parse(cand.cmdline, &strat, nullptr)) {
            continue;
        }

        engine_result_t res = engine_start(&strat);
        if (res != ENGINE_OK) {
            QByteArray savedUtf8 = savedHostlist.toUtf8();
            engine_set_hostlist(savedUtf8.constData());
            emit testAborted(QString("Не удалось запустить движок для стратегии %1").arg(cand.name));
            return;
        }

        QThread::msleep(30);

        int successCount = 0;
        double totalLatency = 0;

        for (const QString &host : hosts) {
            if (m_cancelRequested.load()) {
                cancelled = true;
                break;
            }
            QByteArray hostUtf8 = host.toUtf8();
            int latencyMs = 0;
            int ok = engine_test_host_https(hostUtf8.constData(), 3500, &latencyMs);

            emit hostTested(p, host, ok != 0, latencyMs);

            if (ok) {
                successCount++;
                totalLatency += latencyMs;
            }
        }

        engine_stop();

        double successRate = hosts.isEmpty() ? 0.0 : (100.0 * successCount / hosts.size());
        double avgLatency = successCount > 0 ? (totalLatency / successCount) : 0.0;

        emit presetFinished(p, cand.cmdline, successRate, avgLatency);

        if (cancelled) break;
        QThread::msleep(20);
    }

    QByteArray savedUtf8 = savedHostlist.toUtf8();
    engine_set_hostlist(savedUtf8.constData());

    emit testCompleted(cancelled);
}
