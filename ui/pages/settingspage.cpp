#include "settingspage.h"
#include "../i18n.h"
#include "../worker.h"
#include "../widgets/langtoggle.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QSettings>
#include <QMessageBox>
#include <QTimer>
#include <QScrollArea>
#include <QToolButton>
#include <QSignalBlocker>

static const int kDefaultFakeTtl = 4;
static const int kDefaultAutoTtlDelta = 2;
static const int kDefaultSplitPos = 0;
static const int kDefaultRepeats = 3;
static const int kDefaultFragmentCount = 16;
static const int kDefaultFoolingMode = 0;
static const int kDefaultQuicMode = 1;
static const bool kDefaultAllDomains = false;
static const bool kDefaultSyndataOnSyn = true;

static const QString kDefaultHostlist =
    "youtube.com\nyoutu.be\ngooglevideo.com\nytimg.com\nggpht.com\n"
    "googleapis.com\nyoutube-nocookie.com\ngoogleusercontent.com\n"
    "gstatic.com\ngoogle.com\n"
    "discord.com\ndiscord.gg\ndiscordapp.com\ndiscordapp.net\n"
    "discordcdn.com\ndiscord.media\ndis.gd\ndiscord.co\ndiscord.dev\n"
    "discord.design\ndiscord.gift\ndiscord.gifts\ndiscord.new\n"
    "discord.store\ndiscordmerch.com\ndiscordstatus.com\n"
    "discord-activities.com\ndiscordpartygames.com\ndiscord.app\n"
    "watchanimeattheoffice.com\nsentry.io\n"
    "steampowered.com\nsteamcommunity.com\nsteamstatic.com\n"
    "rutracker.org\nrutracker-net.ru\n"
    "cloudflare.com\ngithub.com\ngithubusercontent.com\n"
    "twitch.tv\nttvnw.net\nvimeo.com";

static const QString kDefaultIpRanges =
    "162.159.128.0/17\n"
    "104.16.0.0/13\n"
    "172.64.0.0/13\n"
    "131.0.72.0/22";

static const QString kScrollbarStyle =
    "QScrollBar:vertical { background:transparent; width:10px; margin:0; }"
    "QScrollBar::handle:vertical { background:#2A3550; border-radius:5px; min-height:24px; }"
    "QScrollBar::handle:vertical:hover { background:#39496B; }"
    "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; border:none; }"
    "QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background:transparent; }";

SettingsPage::SettingsPage(QWidget *parent, EngineWorker *worker)
    : QWidget(parent), m_worker(worker)
{
    auto *pageLayout = new QVBoxLayout(this);
    pageLayout->setContentsMargins(0, 0, 0, 0);
    pageLayout->setSpacing(0);

    auto *scrollArea = new QScrollArea();
    scrollArea->setWidgetResizable(true);
    scrollArea->setFrameShape(QFrame::NoFrame);
    scrollArea->setStyleSheet(
        "QScrollArea { background: transparent; border: none; }" + kScrollbarStyle
    );
    pageLayout->addWidget(scrollArea);

    auto *scrollContent = new QWidget();
    scrollContent->setStyleSheet("background: transparent;");
    scrollArea->setWidget(scrollContent);

    auto *outer = new QVBoxLayout(scrollContent);
    outer->setContentsMargins(28, 24, 28, 24);
    outer->setSpacing(16);

    auto makeComboRow = [&](QVBoxLayout *parentLayout, QLabel **labelOut, const QStringList &items) -> QComboBox* {
        auto *row = new QHBoxLayout();
        auto *l = new QLabel();
        l->setObjectName("StatRowLabel");
        row->addWidget(l);
        row->addStretch();

        auto *combo = new QComboBox();
        combo->addItems(items);
        combo->setMinimumWidth(250);
        combo->setStyleSheet(
            "QComboBox { background-color:#1A2130; color:#E8ECF1; border:none; "
            "border-radius:8px; padding:7px 12px; font-size:12px; }"
            "QComboBox QAbstractItemView { background-color:#1A2130; color:#E8ECF1; "
            "selection-background-color:#212A3D; }"
        );
        row->addWidget(combo);
        parentLayout->addLayout(row);
        if (labelOut) *labelOut = l;
        return combo;
    };

    // Карточка выбора языка
    auto *langContent = new QWidget();
    auto *langLayout = new QHBoxLayout(langContent);
    langLayout->setContentsMargins(0, 0, 0, 0);
    m_langRowLabel = new QLabel();
    m_langRowLabel->setObjectName("StatRowLabel");
    langLayout->addWidget(m_langRowLabel);
    langLayout->addStretch();

    m_langToggle = new LangToggle();
    m_langToggle->setRussian(I18n::instance().isRussian(), false);
    connect(m_langToggle, &LangToggle::toggled, this, [](bool russian) {
        I18n::instance().setLanguage(russian ? AppLang::Russian : AppLang::English);
    });
    langLayout->addWidget(m_langToggle);
    outer->addWidget(buildCard("INTERFACE", langContent, &m_langCardTitle));

    auto *paramsContent = new QWidget();
    auto *paramsLayout = new QVBoxLayout(paramsContent);
    paramsLayout->setSpacing(14);

    auto makeSpinRow = [&](QLabel **labelOut, int min, int max) -> QSpinBox* {
        auto *row = new QHBoxLayout();
        auto *l = new QLabel();
        l->setObjectName("StatRowLabel");
        row->addWidget(l);
        row->addStretch();

        auto *stepperFrame = new QFrame();
        stepperFrame->setStyleSheet(
            "QFrame { background-color:#1A2130; border-radius:10px; }"
        );
        auto *stepperLayout = new QHBoxLayout(stepperFrame);
        stepperLayout->setContentsMargins(4, 4, 4, 4);
        stepperLayout->setSpacing(0);

        auto makeStepBtn = [](const QString &symbol) -> QToolButton* {
            auto *btn = new QToolButton();
            btn->setText(symbol);
            btn->setCursor(Qt::PointingHandCursor);
            btn->setFixedSize(28, 28);
            btn->setStyleSheet(
                "QToolButton { background:transparent; color:#8992A3; border:none; "
                "font-size:16px; font-weight:600; border-radius:6px; }"
                "QToolButton:hover { background-color:#2A3550; color:#FFFFFF; }"
                "QToolButton:pressed { background-color:#39FF88; color:#06120A; }"
            );
            return btn;
        };

        auto *minusBtn = makeStepBtn("−");
        auto *plusBtn = makeStepBtn("+");

        auto *spin = new QSpinBox();
        spin->setRange(min, max);
        spin->setButtonSymbols(QAbstractSpinBox::NoButtons);
        spin->setAlignment(Qt::AlignCenter);
        spin->setFixedWidth(52);
        spin->setStyleSheet(
            "QSpinBox { background:transparent; color:#E8ECF1; border:none; "
            "font-size:14px; font-weight:700; }"
        );

        connect(minusBtn, &QToolButton::clicked, spin, &QSpinBox::stepDown);
        connect(plusBtn, &QToolButton::clicked, spin, &QSpinBox::stepUp);

        stepperLayout->addWidget(minusBtn);
        stepperLayout->addWidget(spin);
        stepperLayout->addWidget(plusBtn);

        row->addWidget(stepperFrame);
        paramsLayout->addLayout(row);
        if (labelOut) *labelOut = l;
        return spin;
    };

    m_fakeTtlSpin = makeSpinRow(&m_fakeTtlLbl, 1, 255);
    m_autoTtlSpin = makeSpinRow(&m_autoTtlLbl, 0, 30);
    m_splitPosSpin = makeSpinRow(&m_splitPosLbl, 0, 512);
    m_repeatsSpin = makeSpinRow(&m_repeatsLbl, 1, 20);
    m_fragmentCountSpin = makeSpinRow(&m_fragsLbl, 2, 64);
    m_foolingCombo = makeComboRow(paramsLayout, &m_foolingLbl, { "", "", "", "", "", "", "" });
    m_quicCombo = makeComboRow(paramsLayout, &m_quicLbl, { "", "", "" });

    auto makeCheck = [&]() -> QCheckBox* {
        auto *chk = new QCheckBox();
        chk->setStyleSheet(
            "QCheckBox { color:#C7CEDA; font-size:12px; spacing:8px; }"
            "QCheckBox::indicator { width:16px; height:16px; border-radius:4px; "
            "background:#1A2130; border:1px solid #2D384F; }"
            "QCheckBox::indicator:checked { background:#39FF88; border:1px solid #39FF88; }"
        );
        paramsLayout->addWidget(chk);
        return chk;
    };

    m_allDomainsCheck = makeCheck();
    m_syndataCheck = makeCheck();

    m_paramsHint = new QLabel();
    m_paramsHint->setWordWrap(true);
    m_paramsHint->setStyleSheet("color:#6B7488; font-size:11px;");
    m_paramsHint->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Minimum);
    paramsLayout->addWidget(m_paramsHint);

    outer->addWidget(buildCard("PARAMETERS", paramsContent, &m_paramsCardTitle));

    auto *hostlistContent = new QWidget();
    auto *hostlistLayout = new QVBoxLayout(hostlistContent);
    hostlistLayout->setContentsMargins(0, 0, 0, 0);

    m_hostlistEdit = new QPlainTextEdit();
    m_hostlistEdit->setStyleSheet(
        "QPlainTextEdit { background-color:#0D111A; color:#C7CEDA; border:none; "
        "font-family:Consolas,monospace; font-size:12px; }" + kScrollbarStyle
    );
    m_hostlistEdit->setFixedHeight(190);
    hostlistLayout->addWidget(m_hostlistEdit);

    m_hostlistHint = new QLabel();
    m_hostlistHint->setWordWrap(true);
    m_hostlistHint->setStyleSheet("color:#6B7488; font-size:11px;");
    m_hostlistHint->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Minimum);
    hostlistLayout->addWidget(m_hostlistHint);

    outer->addWidget(buildCard("HOSTLIST", hostlistContent, &m_hostlistCardTitle));

    auto *ipRangesContent = new QWidget();
    auto *ipRangesLayout = new QVBoxLayout(ipRangesContent);
    ipRangesLayout->setContentsMargins(0, 0, 0, 0);

    m_ipRangesEdit = new QPlainTextEdit();
    m_ipRangesEdit->setStyleSheet(
        "QPlainTextEdit { background-color:#0D111A; color:#C7CEDA; border:none; "
        "font-family:Consolas,monospace; font-size:12px; }" + kScrollbarStyle
    );
    m_ipRangesEdit->setFixedHeight(110);
    ipRangesLayout->addWidget(m_ipRangesEdit);

    m_ipHint = new QLabel();
    m_ipHint->setWordWrap(true);
    m_ipHint->setStyleSheet("color:#6B7488; font-size:11px;");
    m_ipHint->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Minimum);
    ipRangesLayout->addWidget(m_ipHint);

    outer->addWidget(buildCard("IPSET", ipRangesContent, &m_ipCardTitle));

    auto *btnRow = new QHBoxLayout();
    btnRow->setSpacing(12);

    m_saveBtn = new QPushButton();
    m_saveBtn->setObjectName("ToggleButton");
    m_saveBtn->setMinimumHeight(44);
    m_saveBtn->setCursor(Qt::PointingHandCursor);
    connect(m_saveBtn, &QPushButton::clicked, this, &SettingsPage::onSaveClicked);
    btnRow->addWidget(m_saveBtn, 2);

    m_resetBtn = new QPushButton();
    m_resetBtn->setStyleSheet(
        "QPushButton { background-color:#2A1A1A; color:#FF8A8A; border:none; "
        "border-radius:12px; font-size:14px; font-weight:600; padding:12px; }"
        "QPushButton:hover { background-color:#3A2020; }"
    );
    m_resetBtn->setMinimumHeight(44);
    m_resetBtn->setCursor(Qt::PointingHandCursor);
    connect(m_resetBtn, &QPushButton::clicked, this, &SettingsPage::onResetClicked);
    btnRow->addWidget(m_resetBtn, 1);

    outer->addLayout(btnRow);

    m_statusLabel = new QLabel("");
    m_statusLabel->setStyleSheet("color:#39FF88; font-size:12px;");
    m_statusLabel->setAlignment(Qt::AlignCenter);
    outer->addWidget(m_statusLabel);

    connect(this, &SettingsPage::requestApplySettings, m_worker, &EngineWorker::applySettings);
    connect(&I18n::instance(), &I18n::languageChanged, this, &SettingsPage::retranslateUi);

    retranslateUi();
    loadFromQSettings();
}

void SettingsPage::retranslateUi() {
    if (m_langToggle) {
        m_langToggle->setRussian(I18n::instance().isRussian(), true);
    }

    if (m_langCardTitle) m_langCardTitle->setText(L("ИНТЕРФЕЙС", "INTERFACE"));
    if (m_langRowLabel) m_langRowLabel->setText(L("Язык приложения", "Application language"));

    if (m_paramsCardTitle) m_paramsCardTitle->setText(L("ПАРАМЕТРЫ СТРАТЕГИИ", "STRATEGY PARAMETERS"));
    if (m_fakeTtlLbl) m_fakeTtlLbl->setText(L("Fake TTL (резервный)", "Fake TTL (fallback)"));
    if (m_autoTtlLbl) m_autoTtlLbl->setText(L("AutoTTL дельта (0 = выкл, 2 = хопы-2)", "AutoTTL delta (0 = off, 2 = hops-2)"));
    if (m_splitPosLbl) m_splitPosLbl->setText(L("Позиция разреза (0 = середина SNI)", "Split position (0 = auto midsld)"));
    if (m_repeatsLbl) m_repeatsLbl->setText(L("Повторы фейк-пакетов", "Fake packet repeats"));
    if (m_fragsLbl) m_fragsLbl->setText(L("Фрагменты Multisplit / Multidisorder", "Multisplit / Multidisorder fragments"));
    if (m_foolingLbl) m_foolingLbl->setText(L("Метод обмана (fooling)", "Fake fooling method"));
    if (m_quicLbl) m_quicLbl->setText(L("Обработка QUIC / HTTP3", "QUIC / HTTP3 handling"));

    {
        QSignalBlocker b(m_foolingCombo);
        m_foolingCombo->setItemText(0, L("Авто (по пресету)", "Auto (by preset)"));
        m_foolingCombo->setItemText(1, "BadSeq + BadSum");
        m_foolingCombo->setItemText(2, L("Только BadSeq", "BadSeq only"));
        m_foolingCombo->setItemText(3, L("Только BadSum", "BadSum only"));
        m_foolingCombo->setItemText(4, "BadSum + DataNoAck");
        m_foolingCombo->setItemText(5, L("Только DataNoAck", "DataNoAck only"));
        m_foolingCombo->setItemText(6, L("Нет (только TTL)", "None (TTL only)"));
    }

    {
        QSignalBlocker b(m_quicCombo);
        m_quicCombo->setItemText(0, L("Фрагментировать IPv4 / Блок IPv6", "Fragment IPv4 / Block IPv6"));
        m_quicCombo->setItemText(1, L("Блокировать весь QUIC (переход на TCP)", "Block all QUIC (TCP fallback)"));
        m_quicCombo->setItemText(2, L("Пропускать (отключено)", "Passthrough (disabled)"));
    }

    m_allDomainsCheck->setText(L("Обходить все HTTPS-домены (игнорировать hostlist)", "Bypass all HTTPS domains (ignore hostlist)"));
    m_syndataCheck->setText(L("Включить Syndata на стадии SYN для ipset (помогает для Discord / Cloudflare)",
                              "Enable Syndata on SYN for ipset (helps with Discord / Cloudflare)"));

    m_paramsHint->setText(L(
        "AutoTTL автоматически измеряет дистанцию до сервера по входящему SYN-ACK. "
        "Опция «Обходить все HTTPS-домены» полезна для Discord Desktop и программ на "
        "Electron, если какой-то служебный домен не попал в hostlist.",
        "AutoTTL measures hop distance from incoming SYN-ACK packets automatically. "
        "«Bypass all HTTPS domains» helps with Discord Desktop and Electron apps "
        "when auxiliary subdomains are missing from hostlist."
    ));

    if (m_hostlistCardTitle) m_hostlistCardTitle->setText(L("ЦЕЛЕВЫЕ ДОМЕНЫ (HOSTLIST)", "TARGET DOMAINS (HOSTLIST)"));
    m_hostlistEdit->setPlaceholderText(L("Один домен на строку, например:\nrutracker.org\ndiscord.com",
                                         "One domain per line, e.g.:\nrutracker.org\ndiscord.com"));
    m_hostlistHint->setText(L(
        "Обход применяется только к доменам из этого списка (если не включён режим для всех доменов).",
        "Desync applies only to domains listed here (unless Bypass all HTTPS domains is enabled)."
    ));

    if (m_ipCardTitle) m_ipCardTitle->setText(L("ЦЕЛЕВЫЕ IP-ДИАПАЗОНЫ (IPSET)", "TARGET IP RANGES (IPSET)"));
    m_ipRangesEdit->setPlaceholderText(L("CIDR-диапазоны для Syndata, например:\n162.159.128.0/17",
                                         "CIDR ranges for Syndata, e.g.:\n162.159.128.0/17"));
    m_ipHint->setText(L(
        "Список IP/CIDR (аналог --ipset в zapret) для Syndata на стадии SYN и многосегментного ClientHello.",
        "IP/CIDR list (like --ipset in zapret) for Syndata on SYN and multi-segment ClientHello."
    ));

    m_saveBtn->setText(L("Сохранить", "Save"));
    m_resetBtn->setText(L("Сбросить по умолчанию", "Reset to defaults"));
}

QWidget* SettingsPage::buildCard(const QString &title, QWidget *content, QLabel **titleOut) {
    auto *card = new QFrame();
    card->setObjectName("Card");

    auto *shadow = new QGraphicsDropShadowEffect(card);
    shadow->setBlurRadius(18);
    shadow->setColor(QColor(0, 0, 0, 100));
    shadow->setOffset(0, 3);
    card->setGraphicsEffect(shadow);

    auto *layout = new QVBoxLayout(card);
    layout->setContentsMargins(20, 18, 20, 18);
    layout->setSpacing(14);

    if (!title.isEmpty()) {
        auto *titleLabel = new QLabel(title.toUpper());
        titleLabel->setObjectName("CardTitle");
        layout->addWidget(titleLabel);
        if (titleOut) *titleOut = titleLabel;
    }
    layout->addWidget(content);

    return card;
}

void SettingsPage::reloadFromQSettings() {
    loadFromQSettings();
}

void SettingsPage::loadFromQSettings() {
    QSettings settings("BypassDPI", "BypassDPI");

    m_fakeTtlSpin->setValue(settings.value("fakeTtl", kDefaultFakeTtl).toInt());
    m_autoTtlSpin->setValue(settings.value("autoTtlDelta", kDefaultAutoTtlDelta).toInt());
    m_splitPosSpin->setValue(settings.value("splitPos", kDefaultSplitPos).toInt());
    m_repeatsSpin->setValue(settings.value("repeats", kDefaultRepeats).toInt());
    m_fragmentCountSpin->setValue(settings.value("fragmentCount", kDefaultFragmentCount).toInt());
    m_foolingCombo->setCurrentIndex(qBound(0, settings.value("foolingMode", kDefaultFoolingMode).toInt(), 6));
    m_quicCombo->setCurrentIndex(qBound(0, settings.value("quicMode", kDefaultQuicMode).toInt(), 2));
    m_allDomainsCheck->setChecked(settings.value("allDomains", kDefaultAllDomains).toBool());
    m_syndataCheck->setChecked(settings.value("syndataOnSyn", kDefaultSyndataOnSyn).toBool());
    m_hostlistEdit->setPlainText(settings.value("hostlist", kDefaultHostlist).toString());
    m_ipRangesEdit->setPlainText(settings.value("ipRanges", kDefaultIpRanges).toString());

    emit requestApplySettings(m_fakeTtlSpin->value(), m_repeatsSpin->value(),
                              m_fragmentCountSpin->value(),
                              m_foolingCombo->currentIndex(),
                              m_quicCombo->currentIndex(),
                              m_autoTtlSpin->value(),
                              m_splitPosSpin->value(),
                              m_allDomainsCheck->isChecked(),
                              m_syndataCheck->isChecked(),
                              m_hostlistEdit->toPlainText(),
                              m_ipRangesEdit->toPlainText());
}

void SettingsPage::saveToQSettings() {
    QSettings settings("BypassDPI", "BypassDPI");
    settings.setValue("fakeTtl", m_fakeTtlSpin->value());
    settings.setValue("autoTtlDelta", m_autoTtlSpin->value());
    settings.setValue("splitPos", m_splitPosSpin->value());
    settings.setValue("repeats", m_repeatsSpin->value());
    settings.setValue("fragmentCount", m_fragmentCountSpin->value());
    settings.setValue("foolingMode", m_foolingCombo->currentIndex());
    settings.setValue("quicMode", m_quicCombo->currentIndex());
    settings.setValue("allDomains", m_allDomainsCheck->isChecked());
    settings.setValue("syndataOnSyn", m_syndataCheck->isChecked());
    settings.setValue("hostlist", m_hostlistEdit->toPlainText());
    settings.setValue("ipRanges", m_ipRangesEdit->toPlainText());
}

void SettingsPage::applyDefaults() {
    m_fakeTtlSpin->setValue(kDefaultFakeTtl);
    m_autoTtlSpin->setValue(kDefaultAutoTtlDelta);
    m_splitPosSpin->setValue(kDefaultSplitPos);
    m_repeatsSpin->setValue(kDefaultRepeats);
    m_fragmentCountSpin->setValue(kDefaultFragmentCount);
    m_foolingCombo->setCurrentIndex(kDefaultFoolingMode);
    m_quicCombo->setCurrentIndex(kDefaultQuicMode);
    m_allDomainsCheck->setChecked(kDefaultAllDomains);
    m_syndataCheck->setChecked(kDefaultSyndataOnSyn);
    m_hostlistEdit->setPlainText(kDefaultHostlist);
    m_ipRangesEdit->setPlainText(kDefaultIpRanges);
}

void SettingsPage::onSaveClicked() {
    saveToQSettings();
    emit requestApplySettings(m_fakeTtlSpin->value(), m_repeatsSpin->value(),
                              m_fragmentCountSpin->value(),
                              m_foolingCombo->currentIndex(),
                              m_quicCombo->currentIndex(),
                              m_autoTtlSpin->value(),
                              m_splitPosSpin->value(),
                              m_allDomainsCheck->isChecked(),
                              m_syndataCheck->isChecked(),
                              m_hostlistEdit->toPlainText(),
                              m_ipRangesEdit->toPlainText());

    m_statusLabel->setText(L("Настройки сохранены и применены", "Settings saved and applied"));
    QTimer::singleShot(3000, this, [this]() { m_statusLabel->setText(""); });
}

void SettingsPage::onResetClicked() {
    auto reply = QMessageBox::question(this,
        L("Сброс настроек", "Reset settings"),
        L("Сбросить все настройки к заводским значениям?", "Reset all settings to factory defaults?"),
        QMessageBox::Yes | QMessageBox::No);

    if (reply != QMessageBox::Yes) return;

    applyDefaults();
    saveToQSettings();
    emit requestApplySettings(m_fakeTtlSpin->value(), m_repeatsSpin->value(),
                              m_fragmentCountSpin->value(),
                              m_foolingCombo->currentIndex(),
                              m_quicCombo->currentIndex(),
                              m_autoTtlSpin->value(),
                              m_splitPosSpin->value(),
                              m_allDomainsCheck->isChecked(),
                              m_syndataCheck->isChecked(),
                              m_hostlistEdit->toPlainText(),
                              m_ipRangesEdit->toPlainText());

    m_statusLabel->setText(L("Сброшено к заводским настройкам", "Reset to defaults"));
    QTimer::singleShot(3000, this, [this]() { m_statusLabel->setText(""); });
}
