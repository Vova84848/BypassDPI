#include "dashboardpage.h"
#include "../i18n.h"
#include "../widgets/powerorbbutton.h"
#include "../worker.h"
#include "../strategycmdline.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QStyle>
#include <QScrollBar>
#include <QDateTime>
#include <QSettings>
#include <QSignalBlocker>
#include <QFileDialog>
#include <QMessageBox>
#include <QApplication>
#include <QClipboard>
#include <QTimer>

static const QString kLogScrollStyle =
    "QScrollBar:vertical { background:transparent; width:8px; margin:2px 0; }"
    "QScrollBar::handle:vertical { background:rgba(148,163,184,0.22); border-radius:4px; min-height:24px; }"
    "QScrollBar::handle:vertical:hover { background:rgba(148,163,184,0.38); }"
    "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; border:none; }"
    "QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background:transparent; }";

DashboardPage::DashboardPage(QWidget *parent, EngineWorker *worker)
    : QWidget(parent), m_worker(worker)
{
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(28, 22, 28, 22);
    outer->setSpacing(16);

    /* =====================================================================
     * SIMPLE MODE: AmneziaVPN / Cloudflare WARP minimalist centered layout
     * ===================================================================== */
    m_simpleContainer = new QWidget();
    auto *simpleRoot = new QVBoxLayout(m_simpleContainer);
    simpleRoot->setContentsMargins(0, 0, 0, 0);
    simpleRoot->setSpacing(16);

    auto *heroInner = new QWidget();
    auto *heroLayout = new QVBoxLayout(heroInner);
    heroLayout->setContentsMargins(20, 20, 20, 16);
    heroLayout->setSpacing(12);
    heroLayout->setAlignment(Qt::AlignCenter);

    heroLayout->addStretch(1);

    m_heroOrb = new PowerOrbButton(nullptr, 156);
    connect(m_heroOrb, &PowerOrbButton::clicked, this, &DashboardPage::onToggleClicked);
    heroLayout->addWidget(m_heroOrb, 0, Qt::AlignHCenter);

    m_heroStatusLabel = new QLabel();
    m_heroStatusLabel->setAlignment(Qt::AlignCenter);
    m_heroStatusLabel->setStyleSheet("color:#F4F6FA; font-size:22px; font-weight:700; letter-spacing:0.2px;");
    heroLayout->addWidget(m_heroStatusLabel);

    m_heroModePill = new QLabel();
    m_heroModePill->setAlignment(Qt::AlignCenter);
    m_heroModePill->setStyleSheet(
        "background-color:rgba(255,255,255,0.045); color:#94A3B8; "
        "border:1px solid rgba(255,255,255,0.07); border-radius:12px; "
        "padding:5px 14px; font-size:12px; font-weight:500;"
    );
    heroLayout->addWidget(m_heroModePill, 0, Qt::AlignHCenter);

    m_heroHintLabel = new QLabel();
    m_heroHintLabel->setAlignment(Qt::AlignCenter);
    m_heroHintLabel->setWordWrap(true);
    m_heroHintLabel->setMaximumWidth(560);
    m_heroHintLabel->setStyleSheet("color:#64748B; font-size:12px; margin-top:4px;");
    heroLayout->addWidget(m_heroHintLabel, 0, Qt::AlignHCenter);

    heroLayout->addStretch(1);

    simpleRoot->addWidget(buildCard("", heroInner), 1);

    /* 3 minimal live metric tiles */
    auto *miniRow = new QHBoxLayout();
    miniRow->setSpacing(12);
    miniRow->addWidget(buildMiniStat(&m_miniBytesLbl, &m_miniBytesVal, "0 B"), 1);
    miniRow->addWidget(buildMiniStat(&m_miniModLbl, &m_miniModVal, "0"), 1);
    miniRow->addWidget(buildMiniStat(&m_miniTgLbl, &m_miniTgVal, "—"), 1);
    simpleRoot->addLayout(miniRow);

    /* 2 clean pill action buttons */
    auto *actionRow = new QHBoxLayout();
    actionRow->setSpacing(12);

    m_quickAutoBtn = new QPushButton();
    m_quickAutoBtn->setMinimumHeight(46);
    m_quickAutoBtn->setCursor(Qt::PointingHandCursor);
    m_quickAutoBtn->setStyleSheet(
        "QPushButton { background-color:rgba(255,255,255,0.04); color:#CBD5E1; "
        "border:1px solid rgba(255,255,255,0.09); border-radius:13px; "
        "font-size:13px; font-weight:600; padding:10px 16px; }"
        "QPushButton:hover:enabled { background-color:rgba(255,255,255,0.08); "
        "border-color:rgba(255,255,255,0.18); color:#FFFFFF; }"
        "QPushButton:disabled { color:#475569; border-color:rgba(255,255,255,0.04); }"
    );
    connect(m_quickAutoBtn, &QPushButton::clicked, this, &DashboardPage::requestQuickAutoSetup);
    actionRow->addWidget(m_quickAutoBtn, 1);

    m_quickTgBtn = new QPushButton();
    m_quickTgBtn->setMinimumHeight(46);
    m_quickTgBtn->setCursor(Qt::PointingHandCursor);
    connect(m_quickTgBtn, &QPushButton::clicked, this, &DashboardPage::requestOpenTelegram);
    actionRow->addWidget(m_quickTgBtn, 1);

    simpleRoot->addLayout(actionRow);
    outer->addWidget(m_simpleContainer, 1);

    /* =====================================================================
     * PRO MODE: Compact control header + full Profile / Cmdline & Live Logs
     * ===================================================================== */
    m_proContainer = new QWidget();
    auto *proRoot = new QVBoxLayout(m_proContainer);
    proRoot->setContentsMargins(0, 0, 0, 0);
    proRoot->setSpacing(16);

    auto *proTopContent = new QWidget();
    auto *proTopLayout = new QHBoxLayout(proTopContent);
    proTopLayout->setContentsMargins(0, 0, 0, 0);
    proTopLayout->setSpacing(18);

    m_proOrb = new PowerOrbButton(nullptr, 68);
    connect(m_proOrb, &PowerOrbButton::clicked, this, &DashboardPage::onToggleClicked);
    proTopLayout->addWidget(m_proOrb, 0, Qt::AlignVCenter);

    auto *proStatusCol = new QVBoxLayout();
    proStatusCol->setSpacing(4);
    m_proStatusLabel = new QLabel();
    m_proStatusLabel->setStyleSheet("color:#F4F6FA; font-size:16px; font-weight:700;");
    proStatusCol->addWidget(m_proStatusLabel);

    m_toggleButton = new QPushButton();
    m_toggleButton->setObjectName("ToggleButton");
    m_toggleButton->setMinimumWidth(185);
    m_toggleButton->setFixedHeight(38);
    m_toggleButton->setCursor(Qt::PointingHandCursor);
    connect(m_toggleButton, &QPushButton::clicked, this, &DashboardPage::onToggleClicked);
    proStatusCol->addWidget(m_toggleButton, 0, Qt::AlignLeft);
    proTopLayout->addLayout(proStatusCol);

    proTopLayout->addStretch(1);

    auto makeProChip = [&](QLabel **titleOut, QLabel **valOut, const QString &init) -> QWidget* {
        auto *f = new QFrame();
        f->setObjectName("MiniStatCard");
        f->setMinimumWidth(115);
        auto *l = new QVBoxLayout(f);
        l->setContentsMargins(14, 10, 14, 10);
        l->setSpacing(2);
        auto *t = new QLabel();
        t->setStyleSheet("color:#64748B; font-size:10px; font-weight:700; letter-spacing:0.8px;");
        auto *v = new QLabel(init);
        v->setStyleSheet("color:#F4F6FA; font-size:15px; font-weight:700;");
        l->addWidget(t);
        l->addWidget(v);
        *titleOut = t;
        *valOut = v;
        return f;
    };

    proTopLayout->addWidget(makeProChip(&m_packetsTitleLabel, &m_packetsLabel, "0"));
    proTopLayout->addWidget(makeProChip(&m_modifiedTitleLabel, &m_modifiedLabel, "0"));
    proTopLayout->addWidget(makeProChip(&m_bytesTitleLabel, &m_bytesLabel, "0 B"));

    proRoot->addWidget(buildCard("", proTopContent));

    auto *bottomRow = new QHBoxLayout();
    bottomRow->setSpacing(16);

    auto *profileContent = new QWidget();
    auto *profileLayout = new QVBoxLayout(profileContent);
    profileLayout->setContentsMargins(0, 0, 0, 0);
    profileLayout->setSpacing(11);

    m_profileCombo = new QComboBox();
    for (const auto &p : StrategyCmdline::presets()) {
        m_profileCombo->addItem(p.name);
    }
    m_profileCombo->addItem("");
    m_profileCombo->setStyleSheet(
        "QComboBox { background-color:#0B0E14; color:#E2E8F0; border:1px solid rgba(255,255,255,0.08); "
        "border-radius:10px; padding:8px 12px; font-size:12px; }"
        "QComboBox:hover { border-color:rgba(255,255,255,0.18); }"
        "QComboBox QAbstractItemView { background-color:#131822; color:#E2E8F0; "
        "selection-background-color:rgba(52,211,153,0.18); border:1px solid rgba(255,255,255,0.1); }"
    );
    profileLayout->addWidget(m_profileCombo);

    m_allDomainsCheck = new QCheckBox();
    m_allDomainsCheck->setStyleSheet(
        "QCheckBox { color:#94A3B8; font-size:12px; spacing:8px; }"
        "QCheckBox::indicator { width:16px; height:16px; border-radius:4px; "
        "background:#0B0E14; border:1px solid rgba(255,255,255,0.16); }"
        "QCheckBox::indicator:checked { background:#10B981; border:1px solid #34D399; }"
    );
    profileLayout->addWidget(m_allDomainsCheck);

    auto *cmdRow = new QHBoxLayout();
    cmdRow->setSpacing(6);
    m_cmdlineEdit = new QLineEdit();
    m_cmdlineEdit->setPlaceholderText("--dpi-desync=fake,multidisorder ...");
    m_cmdlineEdit->setStyleSheet(
        "QLineEdit { background-color:#0B0E14; color:#93C5FD; border:1px solid rgba(255,255,255,0.08); "
        "border-radius:8px; padding:7px 10px; font-family:Consolas,monospace; font-size:11px; }"
        "QLineEdit:focus { border-color:rgba(52,211,153,0.45); }"
    );
    cmdRow->addWidget(m_cmdlineEdit, 1);

    auto makeSmallBtn = []() -> QPushButton* {
        auto *b = new QPushButton();
        b->setCursor(Qt::PointingHandCursor);
        b->setStyleSheet(
            "QPushButton { background-color:rgba(255,255,255,0.05); color:#CBD5E1; "
            "border:1px solid rgba(255,255,255,0.08); border-radius:8px; "
            "padding:7px 11px; font-size:11px; font-weight:600; }"
            "QPushButton:hover:enabled { background-color:rgba(255,255,255,0.10); color:#FFFFFF; }"
            "QPushButton:disabled { color:#475569; }"
        );
        return b;
    };

    m_applyCmdBtn = makeSmallBtn();
    connect(m_applyCmdBtn, &QPushButton::clicked, this, &DashboardPage::onApplyCmdlineClicked);
    cmdRow->addWidget(m_applyCmdBtn);

    m_copyCmdBtn = makeSmallBtn();
    connect(m_copyCmdBtn, &QPushButton::clicked, this, &DashboardPage::onCopyCmdlineClicked);
    cmdRow->addWidget(m_copyCmdBtn);
    profileLayout->addLayout(cmdRow);

    auto *ioRow = new QHBoxLayout();
    ioRow->setSpacing(8);
    m_importBtn = makeSmallBtn();
    m_exportBtn = makeSmallBtn();
    connect(m_importBtn, &QPushButton::clicked, this, &DashboardPage::onImportClicked);
    connect(m_exportBtn, &QPushButton::clicked, this, &DashboardPage::onExportClicked);
    ioRow->addWidget(m_importBtn, 1);
    ioRow->addWidget(m_exportBtn, 1);
    profileLayout->addLayout(ioRow);

    m_versionLabel = new QLabel();
    m_versionLabel->setStyleSheet("color:#64748B; font-size:11px;");
    profileLayout->addWidget(m_versionLabel);
    profileLayout->addStretch();
    bottomRow->addWidget(buildCard("PROFILE", profileContent, &m_profileCardTitle), 1);

    auto *logsContent = new QWidget();
    auto *logsLayout = new QVBoxLayout(logsContent);
    logsLayout->setContentsMargins(0, 0, 0, 0);

    m_logsView = new QPlainTextEdit();
    m_logsView->setReadOnly(true);
    m_logsView->setMaximumBlockCount(500);
    m_logsView->setStyleSheet(
        "QPlainTextEdit { background-color:#0A0D13; color:#94A3B8; "
        "border:1px solid rgba(255,255,255,0.05); border-radius:10px; padding:8px; "
        "font-family:Consolas,monospace; font-size:11.5px; }" + kLogScrollStyle
    );
    logsLayout->addWidget(m_logsView);
    bottomRow->addWidget(buildCard("LOGS", logsContent, &m_logsCardTitle), 2);

    proRoot->addLayout(bottomRow, 1);
    outer->addWidget(m_proContainer, 1);

    /* ---- Signals & saved settings ---- */
    connect(this, &DashboardPage::requestStart, m_worker, &EngineWorker::start);
    connect(this, &DashboardPage::requestStop, m_worker, &EngineWorker::stop);
    connect(this, &DashboardPage::requestSetStrategy, m_worker, &EngineWorker::setStrategy);
    connect(this, &DashboardPage::requestSetCustomCmdline, m_worker, &EngineWorker::setCustomCmdline);
    connect(this, &DashboardPage::requestSetAllDomains, m_worker, &EngineWorker::setAllDomains);
    connect(m_worker, &EngineWorker::statsUpdated, this, &DashboardPage::onStatsUpdated);
    connect(m_worker, &EngineWorker::stateChanged, this, &DashboardPage::onStateChanged);
    connect(m_worker, &EngineWorker::strategyChanged, this, &DashboardPage::onStrategyChanged);
    connect(m_worker, &EngineWorker::logMessage, this, &DashboardPage::onLogMessage);
    connect(&I18n::instance(), &I18n::languageChanged, this, &DashboardPage::retranslateUi);

    QSettings settings("BypassDPI", "BypassDPI");
    const int customIdx = StrategyCmdline::presets().size();
    int savedPreset = qBound(0, settings.value("activePreset", 8).toInt(), customIdx);
    QString savedCmd = settings.value("customCmdline", "").toString();
    bool savedAllDomains = settings.value("allDomains", false).toBool();

    {
        QSignalBlocker blocker(m_profileCombo);
        m_profileCombo->setCurrentIndex(savedPreset);
        QSignalBlocker chkBlocker(m_allDomainsCheck);
        m_allDomainsCheck->setChecked(savedAllDomains);
    }

    connect(m_allDomainsCheck, &QCheckBox::toggled, this, [this](bool checked) {
        QSettings s("BypassDPI", "BypassDPI");
        s.setValue("allDomains", checked);
        emit requestSetAllDomains(checked);
        emit strategyParamsSynced();
    });

    connect(m_profileCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int index) {
        QSettings s("BypassDPI", "BypassDPI");
        s.setValue("activePreset", index);
        const int cIdx = StrategyCmdline::presets().size();
        if (index >= cIdx) {
            QString cmd = m_cmdlineEdit->text().trimmed();
            if (!cmd.isEmpty()) {
                s.setValue("customCmdline", cmd);
                emit requestSetCustomCmdline(cmd);
            }
        } else {
            strategy_t p = StrategyCmdline::presetStrategy(index);
            s.setValue("fakeTtl", static_cast<int>(p.fake_ttl));
            s.setValue("autoTtlDelta", static_cast<int>(p.autottl_delta));
            s.setValue("splitPos", static_cast<int>(p.split_pos));
            s.setValue("repeats", static_cast<int>(p.repeats));
            s.setValue("fragmentCount", static_cast<int>(p.fragment_count));
            s.setValue("foolingMode", EngineWorker::foolingModeFromFlags(p.fooling));
            s.setValue("quicMode", static_cast<int>(p.quic_mode));
            s.setValue("syndataOnSyn", p.syndata_on_syn != 0);
            emit requestSetStrategy(index);
            emit strategyParamsSynced();
        }
    });

    setProMode(settings.value("proMode", false).toBool());
    retranslateUi();

    if (savedPreset >= customIdx && !savedCmd.isEmpty()) {
        m_cmdlineEdit->setText(savedCmd);
        emit requestSetCustomCmdline(savedCmd);
    } else {
        emit requestSetStrategy(savedPreset);
    }
}

QWidget* DashboardPage::buildMiniStat(QLabel **titleOut, QLabel **valueOut, const QString &initialValue) {
    auto *card = new QFrame();
    card->setObjectName("MiniStatCard");
    auto *layout = new QVBoxLayout(card);
    layout->setContentsMargins(16, 12, 16, 12);
    layout->setSpacing(4);

    auto *t = new QLabel();
    t->setStyleSheet("color:#64748B; font-size:10px; font-weight:700; letter-spacing:1.2px;");
    auto *v = new QLabel(initialValue);
    v->setStyleSheet("color:#F4F6FA; font-size:17px; font-weight:700;");
    layout->addWidget(t);
    layout->addWidget(v);

    *titleOut = t;
    *valueOut = v;
    return card;
}

void DashboardPage::setProMode(bool proMode) {
    m_proMode = proMode;
    if (m_simpleContainer) m_simpleContainer->setVisible(!proMode);
    if (m_proContainer) m_proContainer->setVisible(proMode);
    retranslateUi();
}

void DashboardPage::setTelegramRunning(bool running) {
    m_tgRunning = running;
    retranslateUi();
}

void DashboardPage::showQuickSetupBanner(bool success, const QString &strategyName) {
    m_hasQuickSetupBanner = true;
    m_quickBannerSuccess = success;
    m_quickBannerName = strategyName;
    retranslateUi();
}

QString DashboardPage::formatBytes(quint64 bytes) {
    if (bytes < 1024ULL) return QString("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024ULL) return QString("%1 KB").arg(QString::number(bytes / 1024.0, 'f', 1));
    if (bytes < 1024ULL * 1024ULL * 1024ULL) return QString("%1 MB").arg(QString::number(bytes / (1024.0 * 1024.0), 'f', 2));
    return QString("%1 GB").arg(QString::number(bytes / (1024.0 * 1024.0 * 1024.0), 'f', 2));
}

void DashboardPage::retranslateUi() {
    if (m_profileCardTitle) m_profileCardTitle->setText(L("ПРОФИЛЬ ОБХОДА", "BYPASS PROFILE"));
    if (m_logsCardTitle) m_logsCardTitle->setText(L("ЖИВОЙ ЖУРНАЛ", "LIVE LOGS"));

    if (m_packetsTitleLabel) m_packetsTitleLabel->setText(L("ПАКЕТЫ", "PACKETS"));
    if (m_modifiedTitleLabel) m_modifiedTitleLabel->setText(L("ОБОШЛИ DPI", "BYPASSED"));
    if (m_bytesTitleLabel) m_bytesTitleLabel->setText(L("ТРАФИК", "TRAFFIC"));

    if (m_miniBytesLbl) m_miniBytesLbl->setText(L("ТРАФИК", "TRAFFIC"));
    if (m_miniModLbl) m_miniModLbl->setText(L("ОБОШЛИ DPI", "BYPASSED"));
    if (m_miniTgLbl) m_miniTgLbl->setText(L("TELEGRAM", "TELEGRAM"));
    if (m_miniTgVal) {
        m_miniTgVal->setText(m_tgRunning ? L("Активен ✓", "Active ✓") : L("Отключён", "Off"));
        m_miniTgVal->setStyleSheet(m_tgRunning
            ? "color:#34D399; font-size:17px; font-weight:700;"
            : "color:#64748B; font-size:17px; font-weight:700;");
    }

    if (m_heroStatusLabel) {
        m_heroStatusLabel->setText(m_enabled ? L("Защита активна", "Protection active")
                                             : L("Защита отключена", "Protection off"));
        m_heroStatusLabel->setStyleSheet(m_enabled
            ? "color:#34D399; font-size:22px; font-weight:700; letter-spacing:0.2px;"
            : "color:#E2E8F0; font-size:22px; font-weight:700; letter-spacing:0.2px;");
    }
    if (m_proStatusLabel) {
        m_proStatusLabel->setText(m_enabled ? L("Защита активна", "Protection active")
                                            : L("Защита отключена", "Protection off"));
        m_proStatusLabel->setStyleSheet(m_enabled
            ? "color:#34D399; font-size:16px; font-weight:700;"
            : "color:#E2E8F0; font-size:16px; font-weight:700;");
    }

    if (m_toggleButton) {
        m_toggleButton->setText(m_enabled ? L("Выключить защиту", "Disable Protection")
                                          : L("Включить защиту", "Enable Protection"));
    }

    const int customIdx = StrategyCmdline::presets().size();
    if (m_profileCombo->count() > customIdx) {
        m_profileCombo->setItemText(customIdx, L("Свой профиль (cmdline)", "Custom (cmdline)"));
    }

    if (m_heroModePill) {
        const QString modeDisplay = m_currentModeName.isEmpty()
            ? m_profileCombo->currentText()
            : m_currentModeName;
        m_heroModePill->setText(modeDisplay);
    }

    if (m_heroHintLabel) {
        if (m_hasQuickSetupBanner) {
            if (m_quickBannerSuccess) {
                m_heroHintLabel->setStyleSheet("color:#34D399; font-size:12px; font-weight:600; margin-top:4px;");
                m_heroHintLabel->setText(L(
                    "Подобран и включён рабочий режим: %1",
                    "Best working strategy enabled: %1"
                ).arg(m_quickBannerName));
            } else {
                m_heroHintLabel->setStyleSheet("color:#FBBF24; font-size:12px; margin-top:4px;");
                m_heroHintLabel->setText(L(
                    "Автоподбор не пробил тестовые сайты — проверь «Диагностику» (DNS / IPv6).",
                    "Auto-Setup couldn't reach test sites — check Diagnostics (DNS / IPv6)."
                ));
            }
        } else {
            m_heroHintLabel->setStyleSheet("color:#64748B; font-size:12px; margin-top:4px;");
            m_heroHintLabel->setText(m_enabled
                ? L("Обход работает для YouTube, Discord и 215+ сервисов. Нажми на кнопку, чтобы отключить.",
                    "Bypass is running for YouTube, Discord and 215+ services. Click the orb to stop.")
                : L("Нажми на кнопку выше, чтобы включить обход. Для ручных флагов переключи режим «Pro» вверху.",
                    "Click the orb above to enable bypass. Switch to «Pro» in the top bar for manual flags."));
        }
    }

    if (m_quickAutoBtn) {
        m_quickAutoBtn->setText(L("Подобрать лучший режим", "Auto-find best mode"));
    }
    if (m_quickTgBtn) {
        m_quickTgBtn->setText(m_tgRunning
            ? L("Telegram без VPN: Активен ✓", "Telegram Bypass: Active ✓")
            : L("Настроить Telegram без VPN", "Setup Telegram (No VPN)"));
        m_quickTgBtn->setStyleSheet(m_tgRunning
            ? "QPushButton { background-color:rgba(16,185,129,0.12); color:#34D399; "
              "border:1px solid rgba(52,211,153,0.32); border-radius:13px; "
              "font-size:13px; font-weight:700; padding:10px 16px; }"
              "QPushButton:hover { background-color:rgba(16,185,129,0.20); color:#FFFFFF; }"
            : "QPushButton { background-color:rgba(14,165,233,0.12); color:#7DD3FC; "
              "border:1px solid rgba(56,189,248,0.28); border-radius:13px; "
              "font-size:13px; font-weight:600; padding:10px 16px; }"
              "QPushButton:hover { background-color:rgba(14,165,233,0.22); color:#FFFFFF; "
              "border-color:rgba(56,189,248,0.5); }");
    }

    m_allDomainsCheck->setText(L("Обходить все HTTPS-домены (для Discord Desktop)",
                                 "Bypass all HTTPS domains (helps with Discord Desktop)"));
    m_applyCmdBtn->setText(L("Применить", "Apply"));
    if (m_copyCmdBtn) m_copyCmdBtn->setText(L("Копировать", "Copy"));
    m_importBtn->setText(L("Импорт профиля...", "Import Profile..."));
    m_exportBtn->setText(L("Экспорт профиля...", "Export Profile..."));
    m_versionLabel->setText(L("BypassDPI 2.1.0  •  стиль zapret2 / ByeByeDPI",
                              "BypassDPI 2.1.0  •  zapret2 / ByeByeDPI style"));

    if (!m_hasLogs) {
        m_logsView->setPlainText(L("Ожидание событий...", "Waiting for events..."));
    }
}

QWidget* DashboardPage::buildCard(const QString &title, QWidget *content, QLabel **titleOut) {
    auto *card = new QFrame();
    card->setObjectName("Card");

    auto *shadow = new QGraphicsDropShadowEffect(card);
    shadow->setBlurRadius(24);
    shadow->setColor(QColor(0, 0, 0, 90));
    shadow->setOffset(0, 4);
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

void DashboardPage::setAutoTestRunning(bool running) {
    m_autoTestRunning = running;
    if (m_toggleButton) m_toggleButton->setEnabled(!running);
    if (m_heroOrb) m_heroOrb->setEnabled(!running);
    if (m_proOrb) m_proOrb->setEnabled(!running);
    if (m_quickAutoBtn) m_quickAutoBtn->setEnabled(!running);
}

void DashboardPage::onToggleClicked() {
    if (m_autoTestRunning) return;
    if (m_toggleButton) m_toggleButton->setEnabled(false);
    if (m_heroOrb) m_heroOrb->setEnabled(false);
    if (m_proOrb) m_proOrb->setEnabled(false);
    if (!m_enabled) {
        emit requestStart();
    } else {
        emit requestStop();
    }
}

void DashboardPage::onCopyCmdlineClicked() {
    if (QClipboard *cb = QApplication::clipboard()) {
        cb->setText(m_cmdlineEdit->text().trimmed());
    }
    if (m_copyCmdBtn) {
        m_copyCmdBtn->setText(L("Скопировано ✓", "Copied ✓"));
        QTimer::singleShot(1500, this, [this]() {
            if (m_copyCmdBtn) m_copyCmdBtn->setText(L("Копировать", "Copy"));
        });
    }
}

void DashboardPage::onApplyCmdlineClicked() {
    const QString cmd = m_cmdlineEdit->text().trimmed();
    strategy_t test;
    QString err;
    if (!StrategyCmdline::parse(cmd, &test, &err)) {
        QMessageBox::warning(this, L("Ошибка в строке параметров", "Invalid command line"), err);
        return;
    }

    QSettings s("BypassDPI", "BypassDPI");
    s.setValue("activePreset", StrategyCmdline::presets().size());
    s.setValue("customCmdline", StrategyCmdline::format(test));
    s.setValue("fakeTtl", static_cast<int>(test.fake_ttl));
    s.setValue("autoTtlDelta", static_cast<int>(test.autottl_delta));
    s.setValue("splitPos", static_cast<int>(test.split_pos));
    s.setValue("repeats", static_cast<int>(test.repeats));
    s.setValue("fragmentCount", static_cast<int>(test.fragment_count));
    s.setValue("foolingMode", EngineWorker::foolingModeFromFlags(test.fooling));
    s.setValue("quicMode", static_cast<int>(test.quic_mode));
    s.setValue("allDomains", test.all_domains != 0);
    s.setValue("syndataOnSyn", test.syndata_on_syn != 0);
    emit requestSetCustomCmdline(cmd);
    emit strategyParamsSynced();
}

void DashboardPage::onImportClicked() {
    QString path = QFileDialog::getOpenFileName(
        this, L("Импорт профиля обхода", "Import bypass profile"), "profiles",
        L("Профили (*.json *.txt);;Все файлы (*)", "Profiles (*.json *.txt);;All Files (*)")
    );
    if (path.isEmpty()) return;

    ProfileDocument doc;
    QString err;
    if (!StrategyCmdline::loadProfileFile(path, &doc, &err)) {
        QMessageBox::warning(this, L("Ошибка импорта", "Import error"), err);
        return;
    }

    strategy_t parsed;
    if (StrategyCmdline::parse(doc.cmdline, &parsed, nullptr)) {
        QSettings s("BypassDPI", "BypassDPI");
        s.setValue("activePreset", StrategyCmdline::presets().size());
        s.setValue("customCmdline", StrategyCmdline::format(parsed));
        s.setValue("fakeTtl", static_cast<int>(parsed.fake_ttl));
        s.setValue("autoTtlDelta", static_cast<int>(parsed.autottl_delta));
        s.setValue("splitPos", static_cast<int>(parsed.split_pos));
        s.setValue("repeats", static_cast<int>(parsed.repeats));
        s.setValue("fragmentCount", static_cast<int>(parsed.fragment_count));
        s.setValue("foolingMode", EngineWorker::foolingModeFromFlags(parsed.fooling));
        s.setValue("quicMode", static_cast<int>(parsed.quic_mode));
        s.setValue("allDomains", parsed.all_domains != 0);
        s.setValue("syndataOnSyn", parsed.syndata_on_syn != 0);
        if (!doc.hostlist.isEmpty()) s.setValue("hostlist", doc.hostlist);
        if (!doc.ipRanges.isEmpty()) s.setValue("ipRanges", doc.ipRanges);
    }

    emit requestSetCustomCmdline(doc.cmdline);
    emit profileImported();

    QMessageBox::information(this, L("Профиль загружен", "Profile imported"),
        L("Профиль \"%1\" применён.\nКоманда: %2", "Profile \"%1\" applied.\nCmdline: %2")
            .arg(doc.name, doc.cmdline));
}

void DashboardPage::onExportClicked() {
    QString path = QFileDialog::getSaveFileName(
        this, L("Экспорт профиля обхода", "Export bypass profile"), "profiles/my-profile.json",
        L("JSON профиль (*.json);;Текстовый cmdline (*.txt)", "JSON Profile (*.json);;Cmdline Text (*.txt)")
    );
    if (path.isEmpty()) return;

    QSettings s("BypassDPI", "BypassDPI");
    ProfileDocument doc;
    doc.name = "Exported Profile";
    doc.cmdline = m_cmdlineEdit->text().trimmed();
    doc.hostlist = s.value("hostlist", "").toString();
    doc.ipRanges = s.value("ipRanges", "").toString();

    QString err;
    if (!StrategyCmdline::saveProfileFile(path, doc, &err)) {
        QMessageBox::warning(this, L("Ошибка экспорта", "Export error"), err);
        return;
    }
    QMessageBox::information(this, L("Профиль сохранён", "Profile exported"),
                             L("Настройки успешно экспортированы.", "Settings exported successfully."));
}

void DashboardPage::onStatsUpdated(quint64 packetsProcessed, quint64 packetsModified, quint64 bytesProcessed) {
    const QString fmtBytes = formatBytes(bytesProcessed);
    if (m_packetsLabel) m_packetsLabel->setText(QString::number(packetsProcessed));
    if (m_modifiedLabel) m_modifiedLabel->setText(QString::number(packetsModified));
    if (m_bytesLabel) m_bytesLabel->setText(fmtBytes);
    if (m_miniBytesVal) m_miniBytesVal->setText(fmtBytes);
    if (m_miniModVal) m_miniModVal->setText(QString::number(packetsModified));
}

void DashboardPage::onStateChanged(bool running) {
    m_enabled = running;
    const bool canInteract = !m_autoTestRunning;
    if (m_toggleButton) m_toggleButton->setEnabled(canInteract);
    if (m_heroOrb) {
        m_heroOrb->setEnabled(canInteract);
        m_heroOrb->setActive(running);
    }
    if (m_proOrb) {
        m_proOrb->setEnabled(canInteract);
        m_proOrb->setActive(running);
    }

    if (m_profileCombo) m_profileCombo->setEnabled(!running);
    if (m_allDomainsCheck) m_allDomainsCheck->setEnabled(!running);
    if (m_cmdlineEdit) m_cmdlineEdit->setEnabled(!running);
    if (m_applyCmdBtn) m_applyCmdBtn->setEnabled(!running);
    if (m_importBtn) m_importBtn->setEnabled(!running);

    if (m_toggleButton) {
        m_toggleButton->setProperty("enabled_state", running ? "true" : "false");
        m_toggleButton->style()->unpolish(m_toggleButton);
        m_toggleButton->style()->polish(m_toggleButton);
    }
    retranslateUi();
}

void DashboardPage::onStrategyChanged(int presetIndex, QString cmdline) {
    if (presetIndex >= 0 && presetIndex < m_profileCombo->count()) {
        QSignalBlocker blocker(m_profileCombo);
        m_profileCombo->setCurrentIndex(presetIndex);
    }
    m_cmdlineEdit->setText(cmdline);
    m_cmdlineEdit->setCursorPosition(0);

    const auto presets = StrategyCmdline::presets();
    if (presetIndex >= 0 && presetIndex < presets.size()) {
        m_currentModeName = presets[presetIndex].name;
    } else {
        m_currentModeName = L("Подобранный / свой профиль", "Auto-selected / Custom profile");
    }
    if (m_heroModePill) {
        m_heroModePill->setText(m_currentModeName);
    }

    strategy_t parsed;
    if (StrategyCmdline::parse(cmdline, &parsed, nullptr)) {
        QSignalBlocker chkBlocker(m_allDomainsCheck);
        m_allDomainsCheck->setChecked(parsed.all_domains != 0);
    }

    QSettings s("BypassDPI", "BypassDPI");
    s.setValue("activePreset", presetIndex);
    if (presetIndex >= presets.size()) {
        s.setValue("customCmdline", cmdline);
    }
}

void DashboardPage::onLogMessage(int level, QString message) {
    if (!m_hasLogs) {
        m_logsView->clear();
        m_hasLogs = true;
    }

    QString color;
    QString prefix;
    switch (level) {
        case 0: color = "#64748B"; prefix = "DEBUG"; break;
        case 1: color = "#93C5FD"; prefix = "INFO"; break;
        case 2: color = "#34D399"; prefix = "OK"; break;
        case 3: color = "#FBBF24"; prefix = "WARN"; break;
        case 4: color = "#FB7185"; prefix = "ERROR"; break;
        default: color = "#94A3B8"; prefix = "LOG"; break;
    }

    QString timestamp = QDateTime::currentDateTime().toString("HH:mm:ss");
    QString line = QString("<span style='color:%1'>[%2] [%3] %4</span>")
                       .arg(color, timestamp, prefix, message.toHtmlEscaped());

    m_logsView->appendHtml(line);

    QScrollBar *bar = m_logsView->verticalScrollBar();
    bar->setValue(bar->maximum());
}
