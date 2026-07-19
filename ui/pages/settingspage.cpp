#include "settingspage.h"
#include "../worker.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QSettings>
#include <QMessageBox>
#include <QTimer>
#include <QScrollArea>
#include <QToolButton>

static const int kDefaultFakeTtl = 4;
static const int kDefaultRepeats = 2;
static const int kDefaultFragmentCount = 16;
static const QString kDefaultHostlist =
    "youtube.com\nyoutu.be\ngooglevideo.com\nytimg.com\nggpht.com\n"
    "googleapis.com\nyoutube-nocookie.com\ngoogleusercontent.com\n"
    "gstatic.com\ngoogle.com\n"
    "discord.com\ndiscord.gg\ndiscordapp.com\ndiscordapp.net\n"
    "discordcdn.com\ndiscord.media\n"
    "steampowered.com\nsteamcommunity.com\nsteamstatic.com\n"
    "rutracker.org\nrutracker-net.ru\n"
    "cloudflare.com\ngithub.com\ngithubusercontent.com\n"
    "twitch.tv\nttvnw.net\nvimeo.com";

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

    auto *paramsContent = new QWidget();
    auto *paramsLayout = new QVBoxLayout(paramsContent);
    paramsLayout->setSpacing(14);

    // Кастомный степпер: убираем нативные стрелки QSpinBox (они капризно
    // рендерятся в Qt Widgets на Windows-стиле) и ставим свои "-"/"+"
    // кнопки — просто, предсказуемо, одинаково выглядит везде.
    auto makeSpinRow = [&](const QString &label, int min, int max) -> QSpinBox* {
        auto *row = new QHBoxLayout();
        auto *l = new QLabel(label);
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
        return spin;
    };

    m_fakeTtlSpin = makeSpinRow("Fake TTL", 1, 255);
    m_repeatsSpin = makeSpinRow("Fake packet repeats", 1, 20);
    m_fragmentCountSpin = makeSpinRow("Multisplit fragment count", 2, 64);

    auto *hintLabel = new QLabel(
        "Fake TTL: подбери так, чтобы фейковый пакет доходил только до DPI "
        "провайдера, но не до сервера (обычно 2-6). Repeats: сколько раз "
        "продублировать фейковый пакет. Fragment count: на сколько кусков "
        "резать TLS ClientHello в режиме Multisplit — больше не всегда лучше, "
        "каждый лишний фрагмент это оверхед сети."
    );
    hintLabel->setWordWrap(true);
    hintLabel->setStyleSheet("color:#6B7488; font-size:11px;");
    hintLabel->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Minimum);
    paramsLayout->addWidget(hintLabel);

    outer->addWidget(buildCard("Strategy Parameters", paramsContent));

    auto *hostlistContent = new QWidget();
    auto *hostlistLayout = new QVBoxLayout(hostlistContent);
    hostlistLayout->setContentsMargins(0, 0, 0, 0);

    m_hostlistEdit = new QPlainTextEdit();
    m_hostlistEdit->setStyleSheet(
        "QPlainTextEdit { background-color:#0D111A; color:#C7CEDA; border:none; "
        "font-family:Consolas,monospace; font-size:12px; }" + kScrollbarStyle
    );
    m_hostlistEdit->setPlaceholderText("Один домен на строку, например:\nrutracker.org\ndiscord.com");
    m_hostlistEdit->setFixedHeight(220);
    hostlistLayout->addWidget(m_hostlistEdit);

    auto *hostlistHint = new QLabel(
        "Обход применяется только к доменам из этого списка (и их поддоменам). "
        "Остальной трафик не трогается — это защищает скорость интернета."
    );
    hostlistHint->setWordWrap(true);
    hostlistHint->setStyleSheet("color:#6B7488; font-size:11px;");
    hostlistHint->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Minimum);
    hostlistLayout->addWidget(hostlistHint);

    outer->addWidget(buildCard("Target Domains (hostlist)", hostlistContent));

    auto *btnRow = new QHBoxLayout();
    btnRow->setSpacing(12);

    auto *saveBtn = new QPushButton("Save");
    saveBtn->setObjectName("ToggleButton");
    saveBtn->setMinimumHeight(44);
    saveBtn->setCursor(Qt::PointingHandCursor);
    connect(saveBtn, &QPushButton::clicked, this, &SettingsPage::onSaveClicked);
    btnRow->addWidget(saveBtn, 2);

    auto *resetBtn = new QPushButton("Reset to defaults");
    resetBtn->setStyleSheet(
        "QPushButton { background-color:#2A1A1A; color:#FF8A8A; border:none; "
        "border-radius:12px; font-size:14px; font-weight:600; padding:12px; }"
        "QPushButton:hover { background-color:#3A2020; }"
    );
    resetBtn->setMinimumHeight(44);
    resetBtn->setCursor(Qt::PointingHandCursor);
    connect(resetBtn, &QPushButton::clicked, this, &SettingsPage::onResetClicked);
    btnRow->addWidget(resetBtn, 1);

    outer->addLayout(btnRow);

    m_statusLabel = new QLabel("");
    m_statusLabel->setStyleSheet("color:#39FF88; font-size:12px;");
    m_statusLabel->setAlignment(Qt::AlignCenter);
    outer->addWidget(m_statusLabel);

    connect(this, &SettingsPage::requestApplySettings, m_worker, &EngineWorker::applySettings);

    loadFromQSettings();
}

QWidget* SettingsPage::buildCard(const QString &title, QWidget *content) {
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
    }
    layout->addWidget(content);

    return card;
}

void SettingsPage::loadFromQSettings() {
    QSettings settings("BypassDPI", "BypassDPI");

    m_fakeTtlSpin->setValue(settings.value("fakeTtl", kDefaultFakeTtl).toInt());
    m_repeatsSpin->setValue(settings.value("repeats", kDefaultRepeats).toInt());
    m_fragmentCountSpin->setValue(settings.value("fragmentCount", kDefaultFragmentCount).toInt());
    m_hostlistEdit->setPlainText(settings.value("hostlist", kDefaultHostlist).toString());

    emit requestApplySettings(m_fakeTtlSpin->value(), m_repeatsSpin->value(),
                               m_fragmentCountSpin->value(), m_hostlistEdit->toPlainText());
}

void SettingsPage::saveToQSettings() {
    QSettings settings("BypassDPI", "BypassDPI");
    settings.setValue("fakeTtl", m_fakeTtlSpin->value());
    settings.setValue("repeats", m_repeatsSpin->value());
    settings.setValue("fragmentCount", m_fragmentCountSpin->value());
    settings.setValue("hostlist", m_hostlistEdit->toPlainText());
}

void SettingsPage::applyDefaults() {
    m_fakeTtlSpin->setValue(kDefaultFakeTtl);
    m_repeatsSpin->setValue(kDefaultRepeats);
    m_fragmentCountSpin->setValue(kDefaultFragmentCount);
    m_hostlistEdit->setPlainText(kDefaultHostlist);
}

void SettingsPage::onSaveClicked() {
    saveToQSettings();
    emit requestApplySettings(m_fakeTtlSpin->value(), m_repeatsSpin->value(),
                               m_fragmentCountSpin->value(), m_hostlistEdit->toPlainText());

    m_statusLabel->setText("Настройки сохранены и применены");
    QTimer::singleShot(3000, this, [this]() { m_statusLabel->setText(""); });
}

void SettingsPage::onResetClicked() {
    auto reply = QMessageBox::question(this, "Сброс настроек",
        "Сбросить все настройки к заводским значениям?",
        QMessageBox::Yes | QMessageBox::No);

    if (reply != QMessageBox::Yes) return;

    applyDefaults();
    saveToQSettings();
    emit requestApplySettings(m_fakeTtlSpin->value(), m_repeatsSpin->value(),
                               m_fragmentCountSpin->value(), m_hostlistEdit->toPlainText());

    m_statusLabel->setText("Сброшено к заводским настройкам");
    QTimer::singleShot(3000, this, [this]() { m_statusLabel->setText(""); });
}
