#include "autotestpage.h"
#include "../i18n.h"
#include "../autotestworker.h"
#include "../strategycmdline.h"
#include "../worker.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QHeaderView>
#include <QSettings>
#include <QMessageBox>
#include <QRegularExpression>
#include <QSignalBlocker>

static const QString kSuiteStandard =
    "www.youtube.com, redirector.googlevideo.com, i.ytimg.com, "
    "discord.com, gateway.discord.gg, web.telegram.org, "
    "instagram.com, x.com, rutracker.org, roblox.com";

static const QString kSuiteFull =
    "www.youtube.com, redirector.googlevideo.com, i.ytimg.com, "
    "discord.com, gateway.discord.gg, cdn.discordapp.com, "
    "web.telegram.org, instagram.com, x.com, rutracker.org, "
    "roblox.com, twitch.tv, soundcloud.com, reddit.com, "
    "store.steampowered.com, ntc.party";

static const QString kSuiteYtDiscord =
    "www.youtube.com, redirector.googlevideo.com, i.ytimg.com, "
    "discord.com, gateway.discord.gg, cdn.discordapp.com";

QString AutoTestPage::suiteHostsForIndex(int index) {
    switch (index) {
        case 0: return kSuiteStandard;
        case 1: return kSuiteFull;
        case 2: return kSuiteYtDiscord;
        default: return QString();
    }
}

QString AutoTestPage::shortHostHeader(const QString &host) {
    if (host == "redirector.googlevideo.com") return "googlevideo";
    if (host == "store.steampowered.com") return "steam";
    if (host == "gateway.discord.gg") return "discord-gw";
    if (host == "cdn.discordapp.com") return "discord-cdn";
    if (host == "web.telegram.org") return "web.tg";
    if (host.startsWith("www.")) return host.mid(4);
    return host;
}

AutoTestPage::AutoTestPage(QWidget *parent, EngineWorker *mainWorker)
    : QWidget(parent), m_mainWorker(mainWorker)
{
    const auto candidates = AutoTestWorker::defaultCandidates();
    for (const auto &c : candidates) {
        m_candidateNames << c.name;
        m_candidateCmdlines << c.cmdline;
    }

    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(28, 24, 28, 24);
    outer->setSpacing(12);

    m_introLabel = new QLabel();
    m_introLabel->setWordWrap(true);
    m_introLabel->setStyleSheet("color:#8992A3; font-size:12px;");
    outer->addWidget(m_introLabel);

    auto *suiteRow = new QHBoxLayout();
    suiteRow->setSpacing(10);
    m_suiteLbl = new QLabel();
    m_suiteLbl->setStyleSheet("color:#8992A3; font-size:12px; font-weight:600;");
    suiteRow->addWidget(m_suiteLbl);

    m_suiteCombo = new QComboBox();
    m_suiteCombo->addItems({ "", "", "", "" });
    m_suiteCombo->setStyleSheet(
        "QComboBox { background-color:#131824; color:#E8ECF1; border:1px solid #222B3E; "
        "border-radius:8px; padding:6px 10px; font-size:12px; }"
        "QComboBox QAbstractItemView { background-color:#131824; color:#E8ECF1; "
        "selection-background-color:#1D273B; }"
    );
    suiteRow->addWidget(m_suiteCombo, 1);
    outer->addLayout(suiteRow);

    auto *hostsRow = new QHBoxLayout();
    hostsRow->setSpacing(10);
    m_hostsLbl = new QLabel();
    m_hostsLbl->setStyleSheet("color:#8992A3; font-size:12px; font-weight:600;");
    hostsRow->addWidget(m_hostsLbl);

    QSettings settings("BypassDPI", "BypassDPI");
    QString savedHosts = settings.value("autotestHosts", "").toString().trimmed();
    int savedSuite = qBound(0, settings.value("autotestSuite", 0).toInt(), 3);
    /* Авто-миграция со старого короткого набора из 4 доменов (с github.com) на честный набор из 10 */
    if (settings.value("autotestHostsVersion", 0).toInt() < 2) {
        if (savedHosts.isEmpty() ||
            savedHosts == "youtube.com, discord.com, googlevideo.com, github.com" ||
            savedHosts == "www.youtube.com, discord.com, googlevideo.com, github.com") {
            savedHosts = kSuiteStandard;
            savedSuite = 0;
            settings.setValue("autotestHosts", savedHosts);
            settings.setValue("autotestSuite", savedSuite);
        }
        settings.setValue("autotestHostsVersion", 2);
    }
    if (savedHosts.isEmpty()) {
        savedHosts = kSuiteStandard;
        savedSuite = 0;
    }

    {
        QSignalBlocker sb(m_suiteCombo);
        m_suiteCombo->setCurrentIndex(savedSuite);
    }

    m_hostsInput = new QLineEdit(savedHosts);
    m_hostsInput->setStyleSheet(
        "QLineEdit { background-color:#131824; color:#E8ECF1; border:1px solid #222B3E; "
        "border-radius:8px; padding:7px 10px; font-family:Consolas,monospace; font-size:12px; }"
    );
    hostsRow->addWidget(m_hostsInput, 1);
    outer->addLayout(hostsRow);

    connect(m_suiteCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &AutoTestPage::onSuiteChanged);
    connect(m_hostsInput, &QLineEdit::textEdited, this, [this]() {
        QSignalBlocker b(m_suiteCombo);
        m_suiteCombo->setCurrentIndex(3);
    });

    auto *tableContent = new QWidget();
    auto *tableLayout = new QVBoxLayout(tableContent);
    tableLayout->setContentsMargins(0, 0, 0, 0);
    tableLayout->setSpacing(10);

    auto *metaRow = new QHBoxLayout();
    metaRow->setSpacing(12);
    m_baselineLabel = new QLabel("");
    m_baselineLabel->setStyleSheet("color:#8DA9C4; font-size:11px; font-weight:600;");
    metaRow->addWidget(m_baselineLabel, 1);

    m_progressBar = new QProgressBar();
    m_progressBar->setRange(0, m_candidateNames.size());
    m_progressBar->setValue(0);
    m_progressBar->setFixedWidth(180);
    m_progressBar->setFixedHeight(14);
    m_progressBar->setTextVisible(false);
    m_progressBar->setStyleSheet(
        "QProgressBar { background-color:#0D111A; border:1px solid #1E2738; border-radius:7px; }"
        "QProgressBar::chunk { background-color:#39FF88; border-radius:6px; }"
    );
    metaRow->addWidget(m_progressBar);
    tableLayout->addLayout(metaRow);

    m_table = new QTableWidget(m_candidateNames.size(), 3);
    m_table->verticalHeader()->setVisible(false);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->horizontalHeader()->setStretchLastSection(false);
    m_table->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    m_table->setStyleSheet(
        "QTableWidget { background-color:#0D111A; color:#C7CEDA; border:none; "
        "gridline-color:#1A2130; font-size:12px; }"
        "QTableWidget::item:selected { background-color:#1D273B; }"
        "QHeaderView::section { background-color:#131824; color:#8992A3; "
        "border:none; padding:7px 6px; font-size:11px; font-weight:700; }"
    );
    m_table->setMinimumHeight(260);
    connect(m_table, &QTableWidget::cellDoubleClicked, this, &AutoTestPage::onRowDoubleClicked);

    rebuildTableHeaders();

    tableLayout->addWidget(m_table);
    outer->addWidget(buildCard("STRATEGY FINDER", tableContent, &m_cardTitle), 1);

    auto *btnRow = new QHBoxLayout();
    btnRow->setSpacing(12);

    m_runBtn = new QPushButton();
    m_runBtn->setObjectName("ToggleButton");
    m_runBtn->setMinimumHeight(46);
    m_runBtn->setCursor(Qt::PointingHandCursor);
    connect(m_runBtn, &QPushButton::clicked, this, &AutoTestPage::onRunClicked);
    btnRow->addWidget(m_runBtn, 2);

    m_stopBtn = new QPushButton();
    m_stopBtn->setEnabled(false);
    m_stopBtn->setMinimumHeight(46);
    m_stopBtn->setCursor(Qt::PointingHandCursor);
    m_stopBtn->setStyleSheet(
        "QPushButton { background-color:#2A1A1A; color:#FF8A8A; border:none; "
        "border-radius:12px; font-size:14px; font-weight:600; padding:12px; }"
        "QPushButton:hover:enabled { background-color:#3A2020; }"
        "QPushButton:disabled { background-color:#141925; color:#4A5468; }"
    );
    connect(m_stopBtn, &QPushButton::clicked, this, &AutoTestPage::onStopClicked);
    btnRow->addWidget(m_stopBtn, 1);

    m_applyBtn = new QPushButton();
    m_applyBtn->setEnabled(false);
    m_applyBtn->setStyleSheet(
        "QPushButton { background-color:#1A2130; color:#C7CEDA; border:none; "
        "border-radius:12px; font-size:14px; font-weight:600; padding:12px; }"
        "QPushButton:hover:enabled { background-color:#212A3D; }"
        "QPushButton:disabled { color:#4A5468; }"
    );
    m_applyBtn->setMinimumHeight(46);
    m_applyBtn->setCursor(Qt::PointingHandCursor);
    connect(m_applyBtn, &QPushButton::clicked, this, &AutoTestPage::onApplyClicked);
    btnRow->addWidget(m_applyBtn, 2);

    outer->addLayout(btnRow);

    m_statusLabel = new QLabel("");
    m_statusLabel->setWordWrap(true);
    m_statusLabel->setStyleSheet("color:#8992A3; font-size:12px;");
    m_statusLabel->setAlignment(Qt::AlignCenter);
    outer->addWidget(m_statusLabel);

    m_testThread = new QThread(this);
    m_testWorker = new AutoTestWorker();
    m_testWorker->moveToThread(m_testThread);

    connect(this, &AutoTestPage::requestRunTest, m_testWorker, &AutoTestWorker::runFullTest);
    connect(m_testWorker, &AutoTestWorker::baselineCompleted, this, &AutoTestPage::onBaselineCompleted);
    connect(m_testWorker, &AutoTestWorker::presetStarted, this, &AutoTestPage::onPresetStarted);
    connect(m_testWorker, &AutoTestWorker::hostTested, this, &AutoTestPage::onHostTested);
    connect(m_testWorker, &AutoTestWorker::presetFinished, this, &AutoTestPage::onPresetFinished);
    connect(m_testWorker, &AutoTestWorker::testCompleted, this, &AutoTestPage::onTestCompleted);
    connect(m_testWorker, &AutoTestWorker::testAborted, this, &AutoTestPage::onTestAborted);
    connect(this, &AutoTestPage::requestApplyCmdline, m_mainWorker, &EngineWorker::setCustomCmdline);
    connect(this, &AutoTestPage::requestStartEngine, m_mainWorker, &EngineWorker::start);
    connect(this, &AutoTestPage::requestStopEngine, m_mainWorker, &EngineWorker::stop);
    connect(&I18n::instance(), &I18n::languageChanged, this, &AutoTestPage::retranslateUi);

    m_testThread->start();
    retranslateUi();
}

AutoTestPage::~AutoTestPage() {
    shutdown();
}

void AutoTestPage::shutdown() {
    if (m_testWorker) {
        m_testWorker->requestCancel();
    }
    if (m_testThread && m_testThread->isRunning()) {
        if (m_testWorker) {
            m_testWorker->deleteLater();
            m_testWorker = nullptr;
        }
        m_testThread->quit();
        m_testThread->wait();
    } else if (m_testWorker) {
        delete m_testWorker;
        m_testWorker = nullptr;
    }
}

void AutoTestPage::onSuiteChanged(int index) {
    const QString presetHosts = suiteHostsForIndex(index);
    if (!presetHosts.isEmpty()) {
        m_hostsInput->setText(presetHosts);
        rebuildTableHeaders();
    }
}

void AutoTestPage::retranslateUi() {
    if (m_introLabel) {
        m_introLabel->setText(L(
            "Честный многопоточный автоподбор: сначала замеряет, сколько сайтов заблокировано БЕЗ обхода, "
            "затем параллельно проверяет все выбранные сайты на каждой стратегии и показывает реальный счёт (N/M) "
            "и список непробитых доменов.",
            "Honest parallel Strategy Finder: measures how many sites are blocked WITHOUT bypass first, "
            "then probes all selected sites concurrently per strategy and reports exact N/M score plus any failed hosts."
        ));
    }
    if (m_suiteLbl) m_suiteLbl->setText(L("Набор проверки:", "Test suite:"));
    if (m_suiteCombo) {
        QSignalBlocker b(m_suiteCombo);
        m_suiteCombo->setItemText(0, L("Стандартный (10 сайтов — YouTube, Discord, TG, соцсети, игры)",
                                       "Standard (10 sites — YouTube, Discord, TG, social, games)"));
        m_suiteCombo->setItemText(1, L("Полный (16 сайтов — максимум охвата)",
                                       "Full (16 sites — maximum coverage)"));
        m_suiteCombo->setItemText(2, L("YouTube + Discord (6 сайтов — быстрый)",
                                       "YouTube + Discord (6 sites — fast)"));
        m_suiteCombo->setItemText(3, L("Свой список доменов", "Custom host list"));
    }
    if (m_hostsLbl) m_hostsLbl->setText(L("Домены:", "Domains:"));
    if (m_cardTitle) m_cardTitle->setText(L("РЕЗУЛЬТАТЫ АВТОПОДБОРА", "STRATEGY FINDER RESULTS"));

    m_runBtn->setText(L("Запустить автоподбор", "Run Strategy Finder"));
    m_stopBtn->setText(L("Стоп", "Stop"));
    m_applyBtn->setText(L("Применить и включить", "Apply & Enable"));

    if (m_baselineLabel && m_baselineOpen < 0) {
        m_baselineLabel->setText(L("Готов к проверке (%1 сайтов параллельно)",
                                   "Ready to probe (%1 sites in parallel)").arg(m_hosts.size()));
    }

    QStringList headers;
    headers << L("Стратегия", "Strategy")
            << L("Итог", "Score")
            << L("Пинг", "Ping");
    for (const QString &h : m_hosts) headers << shortHostHeader(h);
    if (m_table->columnCount() == headers.size()) {
        m_table->setHorizontalHeaderLabels(headers);
        for (int i = 0; i < m_hosts.size(); ++i) {
            if (auto *hi = m_table->horizontalHeaderItem(3 + i)) {
                hi->setToolTip(m_hosts[i]);
            }
        }
    }
}

void AutoTestPage::rebuildTableHeaders() {
    static const QRegularExpression splitRe(QStringLiteral("[,\\s]+"));
    const QString raw = m_hostsInput->text().trimmed();
    const QStringList rawList = raw.split(splitRe, Qt::SkipEmptyParts);
    m_hosts.clear();
    for (QString h : rawList) {
        h = h.trimmed().toLower();
        if (h.startsWith("https://")) h = h.mid(8);
        else if (h.startsWith("http://")) h = h.mid(7);
        int slash = h.indexOf('/');
        if (slash >= 0) h = h.left(slash);
        int colon = h.indexOf(':');
        if (colon >= 0) h = h.left(colon);
        if (!h.isEmpty() && !m_hosts.contains(h)) {
            m_hosts.append(h);
        }
    }
    if (m_hosts.isEmpty()) {
        m_hosts = kSuiteStandard.split(splitRe, Qt::SkipEmptyParts);
    }

    QStringList headers;
    headers << L("Стратегия", "Strategy")
            << L("Итог", "Score")
            << L("Пинг", "Ping");
    for (const QString &h : m_hosts) headers << shortHostHeader(h);

    m_table->clear();
    m_table->setRowCount(m_candidateNames.size());
    m_table->setColumnCount(headers.size());
    m_table->setHorizontalHeaderLabels(headers);
    m_table->setColumnWidth(0, 240);
    m_table->setColumnWidth(1, 96);
    m_table->setColumnWidth(2, 68);
    for (int i = 0; i < m_hosts.size(); ++i) {
        m_table->setColumnWidth(3 + i, 92);
        if (auto *hi = m_table->horizontalHeaderItem(3 + i)) {
            hi->setToolTip(m_hosts[i]);
        }
    }

    for (int row = 0; row < m_candidateNames.size(); ++row) {
        auto *nameItem = new QTableWidgetItem(m_candidateNames[row]);
        nameItem->setForeground(QColor("#E8ECF1"));
        nameItem->setToolTip(m_candidateCmdlines[row]);
        m_table->setItem(row, 0, nameItem);

        for (int col = 1; col < headers.size(); ++col) {
            auto *item = new QTableWidgetItem("—");
            item->setForeground(QColor("#4A5468"));
            item->setTextAlignment(Qt::AlignCenter);
            m_table->setItem(row, col, item);
        }
    }

    if (m_baselineLabel && m_baselineOpen < 0) {
        m_baselineLabel->setText(L("Готов к проверке (%1 сайтов параллельно)",
                                   "Ready to probe (%1 sites in parallel)").arg(m_hosts.size()));
    }
}

QWidget* AutoTestPage::buildCard(const QString &title, QWidget *content, QLabel **titleOut) {
    auto *card = new QFrame();
    card->setObjectName("Card");

    auto *shadow = new QGraphicsDropShadowEffect(card);
    shadow->setBlurRadius(18);
    shadow->setColor(QColor(0, 0, 0, 100));
    shadow->setOffset(0, 3);
    card->setGraphicsEffect(shadow);

    auto *layout = new QVBoxLayout(card);
    layout->setContentsMargins(20, 18, 20, 18);
    layout->setSpacing(12);

    if (!title.isEmpty()) {
        auto *titleLabel = new QLabel(title.toUpper());
        titleLabel->setObjectName("CardTitle");
        layout->addWidget(titleLabel);
        if (titleOut) *titleOut = titleLabel;
    }
    layout->addWidget(content);

    return card;
}

void AutoTestPage::startQuickAutoSetup() {
    if (!m_runBtn->isEnabled()) return;
    m_quickAutoSetupMode = true;
    onRunClicked();
}

void AutoTestPage::onRunClicked() {
    rebuildTableHeaders();

    QSettings settings("BypassDPI", "BypassDPI");
    settings.setValue("autotestHosts", m_hostsInput->text().trimmed());
    settings.setValue("autotestSuite", m_suiteCombo->currentIndex());
    QString savedHostlist = settings.value("hostlist", "").toString();

    m_bestRowIndex = -1;
    m_bestPassed = -1;
    m_bestTotal = m_hosts.size();
    m_bestLatency = 999999.0;
    m_bestFailedHosts.clear();
    m_baselineOpen = -1;
    m_baselineTotal = m_hosts.size();

    m_progressBar->setRange(0, m_candidateNames.size());
    m_progressBar->setValue(0);
    m_applyBtn->setEnabled(false);
    m_runBtn->setEnabled(false);
    m_stopBtn->setEnabled(true);
    m_suiteCombo->setEnabled(false);
    m_hostsInput->setEnabled(false);
    m_baselineLabel->setStyleSheet("color:#8DA9C4; font-size:11px; font-weight:600;");
    m_baselineLabel->setText(L("Замеряем базовую доступность %1 сайтов БЕЗ обхода...",
                               "Measuring baseline across %1 sites WITHOUT bypass...").arg(m_hosts.size()));
    m_statusLabel->setText(L("Проверка интернета и базовых блокировок...", "Checking baseline connectivity..."));

    emit requestStopEngine();
    emit runningChanged(true);
    emit requestRunTest(m_hosts, savedHostlist);
}

void AutoTestPage::onStopClicked() {
    m_testWorker->requestCancel();
    m_stopBtn->setEnabled(false);
    m_statusLabel->setText(L("Останавливаем автоподбор...", "Stopping Strategy Finder..."));
}

void AutoTestPage::onBaselineCompleted(int openCount, int totalCount, QStringList blockedHosts) {
    m_baselineOpen = openCount;
    m_baselineTotal = totalCount;
    int blocked = totalCount - openCount;
    if (blocked > 0) {
        m_baselineLabel->setStyleSheet("color:#FFD400; font-size:11px; font-weight:600;");
        m_baselineLabel->setText(
            L("Без обхода: %1/%2 открыто  •  заблокировано: %3",
              "Without bypass: %1/%2 open  •  blocked: %3")
                .arg(openCount).arg(totalCount).arg(blocked));
        m_baselineLabel->setToolTip(L("Заблокированы без обхода: ", "Blocked without bypass: ")
                                    + blockedHosts.join(", "));
    } else {
        m_baselineLabel->setStyleSheet("color:#39FF88; font-size:11px; font-weight:600;");
        m_baselineLabel->setText(
            L("Без обхода: %1/%2 уже открыты (возможно, включён VPN)",
              "Without bypass: %1/%2 already open (VPN may be active)")
                .arg(openCount).arg(totalCount));
    }
}

void AutoTestPage::onPresetStarted(int rowIndex, QString presetName) {
    m_statusLabel->setText(L("Тестируем (%1/%2): %3 (%4 сайтов параллельно)...",
                             "Testing (%1/%2): %3 (%4 sites in parallel)...")
                               .arg(rowIndex + 1)
                               .arg(m_candidateNames.size())
                               .arg(presetName)
                               .arg(m_hosts.size()));
    m_table->selectRow(rowIndex);
}

void AutoTestPage::onHostTested(int rowIndex, QString host, bool success, int latencyMs) {
    int hostIdx = m_hosts.indexOf(host);
    if (hostIdx < 0) return;
    int col = 3 + hostIdx;

    auto *item = m_table->item(rowIndex, col);
    if (!item) return;

    if (success) {
        item->setText(QString("✓ %1ms").arg(latencyMs));
        item->setForeground(QColor("#39FF88"));
        item->setToolTip(QString("%1: OK (%2 ms)").arg(host).arg(latencyMs));
    } else {
        item->setText("✗");
        item->setForeground(QColor("#FF5C5C"));
        item->setToolTip(QString("%1: FAILED (%2 ms)").arg(host).arg(latencyMs));
    }
}

void AutoTestPage::onPresetFinished(int rowIndex, QString cmdline, int passedCount, int totalCount,
                                    double avgLatencyMs, QStringList failedHosts) {
    Q_UNUSED(cmdline);
    m_progressBar->setValue(rowIndex + 1);

    auto *scoreItem = m_table->item(rowIndex, 1);
    auto *latencyItem = m_table->item(rowIndex, 2);
    const double pct = (totalCount > 0) ? (100.0 * passedCount / totalCount) : 0.0;

    scoreItem->setText(QString("%1/%2 (%3%)")
                           .arg(passedCount)
                           .arg(totalCount)
                           .arg(QString::number(pct, 'f', 0)));
    if (passedCount == totalCount && totalCount > 0) {
        scoreItem->setForeground(QColor("#39FF88"));
        scoreItem->setToolTip(L("Все %1 сайтов открылись!", "All %1 sites opened!").arg(totalCount));
    } else if (pct >= 75.0) {
        scoreItem->setForeground(QColor("#A3E635"));
        scoreItem->setToolTip(L("Не открылись: ", "Failed: ") + failedHosts.join(", "));
    } else if (pct >= 50.0) {
        scoreItem->setForeground(QColor("#FFD400"));
        scoreItem->setToolTip(L("Не открылись: ", "Failed: ") + failedHosts.join(", "));
    } else {
        scoreItem->setForeground(QColor("#FF5C5C"));
        scoreItem->setToolTip(L("Не открылись: ", "Failed: ") + failedHosts.join(", "));
    }

    if (passedCount > 0) {
        latencyItem->setText(QString("%1 ms").arg(QString::number(avgLatencyMs, 'f', 0)));
        latencyItem->setForeground(QColor("#E8ECF1"));
    } else {
        latencyItem->setText("—");
    }

    bool isBetter = (passedCount > m_bestPassed) ||
                    (passedCount == m_bestPassed && avgLatencyMs < m_bestLatency);

    if (passedCount > 0 && isBetter) {
        m_bestRowIndex = rowIndex;
        m_bestPassed = passedCount;
        m_bestTotal = totalCount;
        m_bestLatency = avgLatencyMs;
        m_bestFailedHosts = failedHosts;
        m_applyBtn->setEnabled(true);
    }
}

void AutoTestPage::onTestCompleted(bool cancelled) {
    m_runBtn->setEnabled(true);
    m_stopBtn->setEnabled(false);
    m_suiteCombo->setEnabled(true);
    m_hostsInput->setEnabled(true);
    emit runningChanged(false);

    const bool quickMode = m_quickAutoSetupMode;
    m_quickAutoSetupMode = false;

    if (m_bestRowIndex >= 0) {
        m_table->selectRow(m_bestRowIndex);
        const double pct = (m_bestTotal > 0) ? (100.0 * m_bestPassed / m_bestTotal) : 0.0;
        QString summary = L("%1 Лучшая: %2 — %3/%4 (%5%, %6 ms)",
                            "%1 Best: %2 — %3/%4 (%5%, %6 ms)")
                              .arg(cancelled ? L("Остановлено.", "Stopped.") : L("Готово.", "Done."))
                              .arg(m_candidateNames[m_bestRowIndex])
                              .arg(m_bestPassed)
                              .arg(m_bestTotal)
                              .arg(QString::number(pct, 'f', 0))
                              .arg(QString::number(m_bestLatency, 'f', 0));
        if (!m_bestFailedHosts.isEmpty()) {
            summary += L("  •  Не открылись: %1", "  •  Failed: %1").arg(m_bestFailedHosts.join(", "));
        }
        m_statusLabel->setText(summary);
        m_applyBtn->setEnabled(true);

        if (quickMode && !cancelled) {
            applyCandidateRow(m_bestRowIndex, true);
            emit quickSetupFinished(true, QString("%1 (%2/%3)")
                                              .arg(m_candidateNames[m_bestRowIndex])
                                              .arg(m_bestPassed)
                                              .arg(m_bestTotal));
        }
    } else {
        m_statusLabel->setText(cancelled
            ? L("Автоподбор остановлен.", "Strategy finder stopped.")
            : L("Готово. Ни одна стратегия не пробила тестовые домены. Проверь вкладку «Диагностика» (DNS / IPv6).",
                "Done. No strategy succeeded. Check the Diagnostics tab (DNS / IPv6)."));
        if (quickMode) {
            emit quickSetupFinished(false, QString());
        }
    }
}

void AutoTestPage::onTestAborted(QString reason) {
    m_quickAutoSetupMode = false;
    m_runBtn->setEnabled(true);
    m_stopBtn->setEnabled(false);
    m_suiteCombo->setEnabled(true);
    m_hostsInput->setEnabled(true);
    emit runningChanged(false);
    m_statusLabel->setText(reason);
    QMessageBox::warning(this, L("Автоподбор остановлен", "Auto Test stopped"), reason);
}

void AutoTestPage::applyCandidateRow(int row, bool autoStartEngine) {
    if (row < 0 || row >= m_candidateCmdlines.size()) return;

    const QString cmd = m_candidateCmdlines[row];
    strategy_t parsed;
    if (StrategyCmdline::parse(cmd, &parsed, nullptr)) {
        QSettings settings("BypassDPI", "BypassDPI");
        settings.setValue("activePreset", StrategyCmdline::presets().size());
        settings.setValue("customCmdline", StrategyCmdline::format(parsed));
        settings.setValue("fakeTtl", static_cast<int>(parsed.fake_ttl));
        settings.setValue("autoTtlDelta", static_cast<int>(parsed.autottl_delta));
        settings.setValue("splitPos", static_cast<int>(parsed.split_pos));
        settings.setValue("repeats", static_cast<int>(parsed.repeats));
        settings.setValue("fragmentCount", static_cast<int>(parsed.fragment_count));
        settings.setValue("foolingMode", EngineWorker::foolingModeFromFlags(parsed.fooling));
        settings.setValue("quicMode", static_cast<int>(parsed.quic_mode));
        settings.setValue("allDomains", parsed.all_domains != 0);
        settings.setValue("syndataOnSyn", parsed.syndata_on_syn != 0);
    }

    emit requestApplyCmdline(cmd);
    emit strategyApplied();

    if (autoStartEngine) {
        emit requestStartEngine();
        m_statusLabel->setText(
            L("Применено и включено: \"%1\"!", "Applied and enabled: \"%1\"!")
                .arg(m_candidateNames[row]));
    } else {
        m_statusLabel->setText(
            L("Применено: \"%1\". Включи защиту на Главной.",
              "Applied: \"%1\". Enable protection on Dashboard.")
                .arg(m_candidateNames[row]));
    }
}

void AutoTestPage::onApplyClicked() {
    applyCandidateRow(m_bestRowIndex, true);
}

void AutoTestPage::onRowDoubleClicked(int row, int col) {
    Q_UNUSED(col);
    if (!m_runBtn->isEnabled()) return;
    applyCandidateRow(row, true);
}
