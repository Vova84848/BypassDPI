#include "autotestworker.h"
#include "i18n.h"
#include "strategycmdline.h"
#include "engine.h"
#include "logger.h"
#include <QThread>
#include <algorithm>
#include <atomic>
#include <thread>
#include <vector>

namespace {

struct HostProbeResult {
    QString host;
    bool ok = false;
    int latencyMs = 0;
};

static std::vector<HostProbeResult> probeHostsParallel(const QStringList &hosts,
                                                       int timeoutMs,
                                                       const std::atomic<bool> &cancelFlag,
                                                       int maxConcurrency = 6) {
    const int n = hosts.size();
    std::vector<HostProbeResult> results(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i) {
        results[static_cast<size_t>(i)].host = hosts[i];
    }
    if (n == 0) return results;

    const int workers = std::max(1, std::min(maxConcurrency, n));
    std::atomic<int> nextIdx{0};
    std::vector<std::thread> threads;
    threads.reserve(static_cast<size_t>(workers));

    for (int w = 0; w < workers; ++w) {
        threads.emplace_back([&]() {
            for (;;) {
                if (cancelFlag.load()) break;
                int idx = nextIdx.fetch_add(1);
                if (idx >= n) break;
                QByteArray hostUtf8 = hosts[idx].toUtf8();
                int latency = 0;
                int ok = engine_test_host_https(hostUtf8.constData(), timeoutMs, &latency);
                results[static_cast<size_t>(idx)].ok = (ok != 0);
                results[static_cast<size_t>(idx)].latencyMs = latency;
            }
        });
    }
    for (auto &t : threads) {
        if (t.joinable()) t.join();
    }
    return results;
}

} // namespace

AutoTestWorker::AutoTestWorker(QObject *parent) : QObject(parent) {}

QList<AutoTestCandidate> AutoTestWorker::defaultCandidates() {
    return {
        { "Split (midsld)",
          "--dpi-desync=split --dpi-desync-split-pos=midsld --quic=fragment" },
        { "Disorder (midsld)",
          "--dpi-desync=disorder --dpi-desync-split-pos=midsld --quic=fragment" },
        { "Multisplit (16 frags)",
          "--dpi-desync=multisplit --dpi-desync-fragments=16 --quic=fragment" },
        { "Fake (AutoTTL + BadSeq)",
          "--dpi-desync=fake --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --quic=fragment" },
        { "Fake + Split (AutoTTL + BadSeq)",
          "--dpi-desync=fake,split --dpi-desync-split-pos=1 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --quic=fragment" },
        { "Fake + Split (TTL=8 + BadSeq)",
          "--dpi-desync=fake,split --dpi-desync-split-pos=midsld --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=4 --quic=block" },
        { "Fake + Split (TTL=6 + BadSum + DataNoAck)",
          "--dpi-desync=fake,split --dpi-desync-split-pos=midsld --dpi-desync-ttl=6 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=4 --quic=block" },
        { "Fake + Disorder (AutoTTL + BadSeq, TTL=8)",
          "--dpi-desync=fake,disorder --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --quic=block" },
        { "Fake + Disorder (AutoTTL + BadSum)",
          "--dpi-desync=fake,disorder --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --quic=fragment" },
        { "Fake + Disorder (TTL=6 + BadSum + DataNoAck)",
          "--dpi-desync=fake,disorder --dpi-desync-split-pos=midsld --dpi-desync-ttl=6 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=4 --quic=block" },
        { "Fake + Multisplit (AutoTTL + BadSeq)",
          "--dpi-desync=fake,multisplit --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --quic=fragment" },
        { "Fake + Multidisorder + Syndata (AutoTTL + BadSeq, TTL=8)",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --syndata --quic=block" },
        { "Fake + Multidisorder (AutoTTL + BadSum)",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --quic=block" },
        { "Fake + Multidisorder (TTL=6 + BadSum + DataNoAck)",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-ttl=6 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=4 --quic=block" },
        { "Syndata + Split (TTL=8 + BadSeq)",
          "--dpi-desync=syndata --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=2 --quic=block" },
    };
}

void AutoTestWorker::requestCancel() {
    m_cancelRequested.store(true);
}

void AutoTestWorker::runFullTest(QStringList hosts, QString savedHostlist) {
    m_cancelRequested.store(false);

    if (engine_is_running()) {
        LOG_I("AutoTest: stopping active engine before starting strategy search...");
        engine_stop();
        QThread::msleep(60);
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

    /* Параллельный замер ДО обхода: честно показываем, сколько из выбранных сайтов реально заблокированы */
    const auto baseResults = probeHostsParallel(hosts, 3000, m_cancelRequested, 6);
    if (m_cancelRequested.load()) {
        emit testCompleted(true);
        return;
    }
    int baseOpen = 0;
    QStringList baseBlocked;
    for (const auto &r : baseResults) {
        if (r.ok) baseOpen++;
        else baseBlocked << r.host;
    }
    emit baselineCompleted(baseOpen, hosts.size(), baseBlocked);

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
            emit testAborted(L("Не удалось запустить движок для стратегии %1",
                               "Failed to start engine for strategy %1").arg(cand.name));
            return;
        }

        QThread::msleep(35);

        /* Тестируем все сайты параллельно (до 6 одновременно) — 10-16 сайтов проверяются за ~3.5-5с! */
        const auto probeRes = probeHostsParallel(hosts, 3500, m_cancelRequested, 6);
        engine_stop();

        if (m_cancelRequested.load()) {
            cancelled = true;
        }

        int successCount = 0;
        double totalLatency = 0.0;
        QStringList failedHosts;

        for (const auto &r : probeRes) {
            emit hostTested(p, r.host, r.ok, r.latencyMs);
            if (r.ok) {
                successCount++;
                totalLatency += r.latencyMs;
            } else {
                failedHosts << r.host;
            }
        }

        double avgLatency = successCount > 0 ? (totalLatency / successCount) : 0.0;
        emit presetFinished(p, cand.cmdline, successCount, hosts.size(), avgLatency, failedHosts);

        if (cancelled) break;
        QThread::msleep(20);
    }

    QByteArray savedUtf8 = savedHostlist.toUtf8();
    engine_set_hostlist(savedUtf8.constData());

    emit testCompleted(cancelled);
}
