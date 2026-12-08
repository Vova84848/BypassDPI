#include "telegrampage.h"
#include "../i18n.h"
#include "../widgets/powerorbbutton.h"
#include "../widgets/qrcodewidget.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QScrollArea>
#include <QSettings>
#include <QDesktopServices>
#include <QUrl>
#include <QUrlQuery>
#include <QApplication>
#include <QClipboard>
#include <QMessageBox>
#include <QStyle>
#include <QProcess>
#include <QRandomGenerator>
#include <QSignalBlocker>
#include <QMetaObject>
#ifdef Q_OS_WIN
#include <windows.h>
#endif

Q_DECLARE_METATYPE(DcProbeBatch)

static const QString kTgScrollStyle =
    "QScrollBar:vertical { background:transparent; width:10px; margin:0; }"
    "QScrollBar::handle:vertical { background:#2A3550; border-radius:5px; min-height:24px; }"
    "QScrollBar::handle:vertical:hover { background:#39496B; }"
    "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; border:none; }"
    "QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background:transparent; }";

TelegramPage::TelegramPage(QWidget *parent) : QWidget(parent) {
    qRegisterMetaType<DcProbeBatch>("DcProbeBatch");

    auto *pageLayout = new QVBoxLayout(this);
    pageLayout->setContentsMargins(0, 0, 0, 0);

    auto *scroll = new QScrollArea();
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setStyleSheet("QScrollArea { background:transparent; border:none; }" + kTgScrollStyle);
    pageLayout->addWidget(scroll);

    auto *content = new QWidget();
    content->setObjectName("TgScrollContent");
    content->setStyleSheet("#TgScrollContent { background:transparent; }");
    scroll->setWidget(content);

    auto *outer = new QVBoxLayout(content);
    outer->setContentsMargins(28, 24, 28, 24);
    outer->setSpacing(16);

    /* ---- Card 1: Status & 1-Click Connect ---- */
    auto *statusBox = new QWidget();
    auto *statusV = new QVBoxLayout(statusBox);
    statusV->setContentsMargins(0, 0, 0, 0);
    statusV->setSpacing(14);

    auto *topRow = new QHBoxLayout();
    topRow->setSpacing(16);

    auto *leftStatus = new QVBoxLayout();
    leftStatus->setSpacing(6);
    m_orbBtn = new PowerOrbButton(nullptr, 96);
    connect(m_orbBtn, &PowerOrbButton::clicked, this, &TelegramPage::onToggleClicked);
    leftStatus->addWidget(m_orbBtn, 0, Qt::AlignHCenter);
    m_statusLabel = new QLabel();
    m_statusLabel->setStyleSheet("color:#E2E8F0; font-size:13px; font-weight:600;");
    m_statusLabel->setAlignment(Qt::AlignCenter);
    leftStatus->addWidget(m_statusLabel);
    m_dcBadgeLabel = new QLabel();
    m_dcBadgeLabel->setAlignment(Qt::AlignCenter);
    m_dcBadgeLabel->setStyleSheet("color:#64748B; font-size:11px; font-weight:600;");
    leftStatus->addWidget(m_dcBadgeLabel);
    topRow->addLayout(leftStatus, 1);

    auto *rightStats = new QVBoxLayout();
    rightStats->setSpacing(10);
    auto makeRow = [&](QLabel **lbl, QLabel **val, const QString &init) {
        auto *f = new QFrame();
        f->setObjectName("MiniStatCard");
        auto *r = new QHBoxLayout(f);
        r->setContentsMargins(14, 10, 14, 10);
        *lbl = new QLabel();
        (*lbl)->setStyleSheet("color:#94A3B8; font-size:12px;");
        *val = new QLabel(init);
        (*val)->setStyleSheet("color:#F4F6FA; font-size:14px; font-weight:700;");
        r->addWidget(*lbl);
        r->addStretch();
        r->addWidget(*val);
        rightStats->addWidget(f);
    };
    makeRow(&m_activeLbl, &m_activeVal, "0");
    makeRow(&m_wsLbl, &m_wsVal, "0");
    makeRow(&m_trafficLbl, &m_trafficVal, "0 B / 0 B");
    rightStats->addStretch();
    topRow->addLayout(rightStats, 2);
    statusV->addLayout(topRow);

    m_toggleBtn = new QPushButton();
    m_toggleBtn->setObjectName("ToggleButton");
    m_toggleBtn->setMinimumHeight(46);
    m_toggleBtn->setCursor(Qt::PointingHandCursor);
    connect(m_toggleBtn, &QPushButton::clicked, this, &TelegramPage::onToggleClicked);
    statusV->addWidget(m_toggleBtn);

    auto *btnRow = new QHBoxLayout();
    btnRow->setSpacing(12);

    m_connectTgBtn = new QPushButton();
    m_connectTgBtn->setMinimumHeight(44);
    m_connectTgBtn->setCursor(Qt::PointingHandCursor);
    m_connectTgBtn->setStyleSheet(
        "QPushButton { background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, "
        "stop:0 #0284C7, stop:1 #38BDF8); color:#04131E; border:none; "
        "border-radius:12px; font-size:13px; font-weight:700; padding:10px 16px; }"
        "QPushButton:hover { background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, "
        "stop:0 #0EA5E9, stop:1 #7DD3FC); }"
    );
    connect(m_connectTgBtn, &QPushButton::clicked, this, &TelegramPage::openConnectLink);
    btnRow->addWidget(m_connectTgBtn, 3);

    m_copyLinkBtn = new QPushButton();
    m_copyLinkBtn->setMinimumHeight(44);
    m_copyLinkBtn->setCursor(Qt::PointingHandCursor);
    m_copyLinkBtn->setStyleSheet(
        "QPushButton { background-color:rgba(255,255,255,0.05); color:#CBD5E1; "
        "border:1px solid rgba(255,255,255,0.09); border-radius:12px; "
        "font-size:13px; font-weight:600; padding:10px 14px; }"
        "QPushButton:hover { background-color:rgba(255,255,255,0.10); color:#FFFFFF; }"
    );
    connect(m_copyLinkBtn, &QPushButton::clicked, this, &TelegramPage::onCopyLinkClicked);
    btnRow->addWidget(m_copyLinkBtn, 1);

    statusV->addLayout(btnRow);

    m_hintLabel = new QLabel();
    m_hintLabel->setWordWrap(true);
    m_hintLabel->setStyleSheet("color:#8992A3; font-size:12px;");
    statusV->addWidget(m_hintLabel);

    outer->addWidget(buildCard("TELEGRAM", statusBox, &m_statusCardTitle));

    /* ---- Card 2: Wi-Fi QR Code Sharing for Phone ---- */
    auto *lanBox = new QWidget();
    auto *lanV = new QVBoxLayout(lanBox);
    lanV->setContentsMargins(0, 0, 0, 0);
    lanV->setSpacing(12);

    m_lanCheck = new QCheckBox();
    m_lanCheck->setStyleSheet(
        "QCheckBox { color:#E8ECF1; font-size:13px; font-weight:600; spacing:8px; }"
        "QCheckBox::indicator { width:17px; height:17px; border-radius:4px; "
        "background:#1A2130; border:1px solid #2D384F; }"
        "QCheckBox::indicator:checked { background:#39FF88; border:1px solid #39FF88; }"
    );
    connect(m_lanCheck, &QCheckBox::toggled, this, &TelegramPage::onLanToggled);
    lanV->addWidget(m_lanCheck);

    m_lanBody = new QWidget();
    auto *lanRow = new QHBoxLayout(m_lanBody);
    lanRow->setContentsMargins(0, 4, 0, 0);
    lanRow->setSpacing(18);

    m_qrWidget = new QrCodeWidget();
    lanRow->addWidget(m_qrWidget, 0, Qt::AlignTop);

    auto *lanRight = new QVBoxLayout();
    lanRight->setSpacing(10);
    m_lanInfoLabel = new QLabel();
    m_lanInfoLabel->setWordWrap(true);
    m_lanInfoLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_lanInfoLabel->setStyleSheet("color:#C7CEDA; font-size:12px; line-height:1.45;");
    lanRight->addWidget(m_lanInfoLabel);

    m_copyLanBtn = new QPushButton();
    m_copyLanBtn->setCursor(Qt::PointingHandCursor);
    m_copyLanBtn->setFixedHeight(36);
    m_copyLanBtn->setStyleSheet(
        "QPushButton { background-color:#1A2130; color:#C7CEDA; border:none; "
        "border-radius:8px; font-size:12px; font-weight:600; padding:6px 14px; }"
        "QPushButton:hover { background-color:#253047; color:#FFFFFF; }"
    );
    connect(m_copyLanBtn, &QPushButton::clicked, this, [this]() {
        if (QClipboard *cb = QApplication::clipboard()) {
            cb->setText(buildLanTgUri());
        }
        m_copyLanBtn->setText(L("Ссылка скопирована ✓", "Link copied ✓"));
        QTimer::singleShot(1500, this, [this]() { retranslateUi(); });
    });
    lanRight->addWidget(m_copyLanBtn, 0, Qt::AlignLeft);
    lanRight->addStretch();
    lanRow->addLayout(lanRight, 1);

    lanV->addWidget(m_lanBody);
    outer->addWidget(buildCard("PHONE WI-FI QR", lanBox, &m_lanCardTitle));

    /* ---- Card 3: Pro Settings & DC1..DC5 Latency Benchmark ---- */
    auto *proBox = new QWidget();
    auto *proV = new QVBoxLayout(proBox);
    proV->setContentsMargins(0, 0, 0, 0);
    proV->setSpacing(12);

    auto *portRow = new QHBoxLayout();
    m_portLbl = new QLabel();
    m_portLbl->setStyleSheet("color:#C7CEDA; font-size:13px;");
    m_portSpin = new QSpinBox();
    m_portSpin->setRange(1024, 65535);
    m_portSpin->setFixedWidth(120);
    m_portSpin->setStyleSheet(
        "QSpinBox { background-color:#1A2130; color:#E8ECF1; border:none; "
        "border-radius:6px; padding:6px 10px; font-size:13px; }"
    );
    portRow->addWidget(m_portLbl);
    portRow->addStretch();
    portRow->addWidget(m_portSpin);
    proV->addLayout(portRow);

    auto *workerRow = new QHBoxLayout();
    workerRow->setSpacing(10);
    m_workerLbl = new QLabel();
    m_workerLbl->setStyleSheet("color:#C7CEDA; font-size:13px;");
    m_workerEdit = new QLineEdit();
    m_workerEdit->setStyleSheet(
        "QLineEdit { background-color:#0D111A; color:#E8ECF1; border:1px solid #1E2738; "
        "border-radius:6px; padding:6px 10px; font-family:Consolas,monospace; font-size:12px; }"
    );
    workerRow->addWidget(m_workerLbl);
    workerRow->addWidget(m_workerEdit, 1);
    proV->addLayout(workerRow);

    auto *proBtns = new QHBoxLayout();
    proBtns->setSpacing(10);
    m_applyProBtn = new QPushButton();
    m_applyProBtn->setCursor(Qt::PointingHandCursor);
    m_applyProBtn->setFixedHeight(38);
    m_applyProBtn->setStyleSheet(
        "QPushButton { background-color:#1D3557; color:#E8ECF1; border:none; "
        "border-radius:8px; font-size:12px; font-weight:600; padding:6px 14px; }"
        "QPushButton:hover { background-color:#264673; }"
    );
    connect(m_applyProBtn, &QPushButton::clicked, this, &TelegramPage::onApplyProClicked);
    proBtns->addWidget(m_applyProBtn, 1);

    m_testDcsBtn = new QPushButton();
    m_testDcsBtn->setCursor(Qt::PointingHandCursor);
    m_testDcsBtn->setFixedHeight(38);
    m_testDcsBtn->setStyleSheet(
        "QPushButton { background-color:#1A2130; color:#A8C5F0; border:1px solid #2A3956; "
        "border-radius:8px; font-size:12px; font-weight:600; padding:6px 14px; }"
        "QPushButton:hover:enabled { background-color:#22304A; color:#FFFFFF; }"
        "QPushButton:disabled { color:#4A5468; }"
    );
    connect(m_testDcsBtn, &QPushButton::clicked, this, &TelegramPage::onTestDcsClicked);
    proBtns->addWidget(m_testDcsBtn, 1);
    proV->addLayout(proBtns);

    auto *dcRow = new QHBoxLayout();
    dcRow->setSpacing(8);
    for (int i = 0; i < 5; ++i) {
        auto *pill = new QLabel(QString("DC%1: —").arg(i + 1));
        pill->setAlignment(Qt::AlignCenter);
        pill->setFixedHeight(32);
        pill->setStyleSheet(
            "QLabel { background-color:#0D111A; color:#6B7488; border:1px solid #1E2738; "
            "border-radius:8px; font-family:Consolas,monospace; font-size:11px; font-weight:700; }"
        );
        m_dcPills[i] = pill;
        dcRow->addWidget(pill, 1);
    }
    proV->addLayout(dcRow);

    m_proCard = buildCard("PRO — TELEGRAM WS ENGINE", proBox, &m_proCardTitle);
    outer->addWidget(m_proCard);
    outer->addStretch();

    m_pollTimer = new QTimer(this);
    m_pollTimer->setInterval(750);
    connect(m_pollTimer, &QTimer::timeout, this, &TelegramPage::pollStats);

    connect(&I18n::instance(), &I18n::languageChanged, this, &TelegramPage::retranslateUi);

    loadSettings();
    retranslateUi();
    updateQrAndLinks();
    updateButtonStyles();
}

TelegramPage::~TelegramPage() {
    m_alive->store(false);
    stopProxy();
}

QWidget* TelegramPage::buildCard(const QString &title, QWidget *content, QLabel **titleOut) {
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

QString TelegramPage::generatePassword() {
    static const char kChars[] = "abcdefghijkmnpqrstuvwxyz23456789";
    QString out;
    out.reserve(8);
    for (int i = 0; i < 8; ++i) {
        out.append(kChars[QRandomGenerator::global()->bounded(static_cast<int>(sizeof(kChars) - 1))]);
    }
    return out;
}

QString TelegramPage::formatBytes(quint64 bytes) {
    if (bytes < 1024ULL) return QString("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024ULL) return QString("%1 KB").arg(QString::number(bytes / 1024.0, 'f', 1));
    if (bytes < 1024ULL * 1024ULL * 1024ULL) return QString("%1 MB").arg(QString::number(bytes / (1024.0 * 1024.0), 'f', 2));
    return QString("%1 GB").arg(QString::number(bytes / (1024.0 * 1024.0 * 1024.0), 'f', 2));
}

void TelegramPage::loadSettings() {
    QSettings s("BypassDPI", "BypassDPI");
    m_port = qBound(1024, s.value("tgProxyPort", 1080).toInt(), 65535);
    m_allowLan = s.value("tgProxyAllowLan", false).toBool();
    m_lanPass = s.value("tgProxyLanPass", "").toString();
    if (m_lanPass.isEmpty()) {
        m_lanPass = generatePassword();
        s.setValue("tgProxyLanPass", m_lanPass);
    }
    m_customDomain = s.value("tgProxyCustomDomain", "").toString();

    QSignalBlocker b1(m_lanCheck);
    QSignalBlocker b2(m_portSpin);
    QSignalBlocker b3(m_workerEdit);
    m_lanCheck->setChecked(m_allowLan);
    m_portSpin->setValue(m_port);
    m_workerEdit->setText(m_customDomain);
    m_lanBody->setVisible(m_allowLan);
}

void TelegramPage::saveSettings() {
    QSettings s("BypassDPI", "BypassDPI");
    s.setValue("tgProxyPort", m_port);
    s.setValue("tgProxyAllowLan", m_allowLan);
    s.setValue("tgProxyLanPass", m_lanPass);
    s.setValue("tgProxyCustomDomain", m_customDomain);
}

void TelegramPage::setProMode(bool proMode) {
    m_proMode = proMode;
    if (m_proCard) m_proCard->setVisible(proMode);
}

void TelegramPage::autoStartIfSaved() {
    QSettings s("BypassDPI", "BypassDPI");
    if (s.value("tgProxyAutoStart", false).toBool() && !m_running) {
        startProxy();
    }
}

static void runHiddenNetsh(const QStringList &args) {
    QProcess proc;
#ifdef Q_OS_WIN
    proc.setCreateProcessArgumentsModifier([](QProcess::CreateProcessArguments *a) {
        a->flags |= CREATE_NO_WINDOW;
    });
#endif
    proc.start("netsh.exe", args);
    proc.waitForFinished(5000);
}

void TelegramPage::configureFirewallRule(bool enable, int port) {
    /* Выполняем без cmd.exe и без вспышки чёрного окна консоли (CREATE_NO_WINDOW) в фоновом потоке */
    QThread *th = QThread::create([enable, port]() {
        runHiddenNetsh({
            "advfirewall", "firewall", "delete", "rule",
            "name=BypassDPI Telegram Proxy"
        });
        if (enable) {
            runHiddenNetsh({
                "advfirewall", "firewall", "add", "rule",
                "name=BypassDPI Telegram Proxy",
                "dir=in", "action=allow", "protocol=TCP",
                QString("localport=%1").arg(port),
                "profile=private,domain"
            });
        }
    });
    connect(th, &QThread::finished, th, &QObject::deleteLater);
    th->start();
}

void TelegramPage::startProxy() {
    if (m_running) return;

    QByteArray userUtf8 = m_allowLan ? m_lanUser.toUtf8() : QByteArray();
    QByteArray passUtf8 = m_allowLan ? m_lanPass.toUtf8() : QByteArray();
    QByteArray customUtf8 = m_customDomain.trimmed().toUtf8();

    int rc = engine_tg_proxy_start(
        static_cast<uint16_t>(m_port),
        m_allowLan ? 1 : 0,
        m_allowLan ? userUtf8.constData() : nullptr,
        m_allowLan ? passUtf8.constData() : nullptr,
        customUtf8.isEmpty() ? nullptr : customUtf8.constData()
    );

    if (rc == 0 || rc == -1) {
        m_running = true;
        if (m_allowLan) {
            configureFirewallRule(true, m_port);
        }
        QSettings s("BypassDPI", "BypassDPI");
        s.setValue("tgProxyAutoStart", true);
        m_pollTimer->start();
        updateQrAndLinks();
        updateButtonStyles();
        emit tgStateChanged(true);
    } else if (rc == -2) {
        QMessageBox::warning(this, L("Порт занят", "Port in use"),
            L("Порт %1 уже занят другой программой. Включи режим «Pro» и выбери другой порт (например 1082).",
              "Port %1 is already in use. Switch to Pro mode and choose another port (e.g. 1082).").arg(m_port));
    } else {
        QMessageBox::warning(this, L("Ошибка запуска", "Start failed"),
            L("Не удалось запустить Telegram WS Proxy (код %1). Проверь наличие bypassdpi_fast.dll рядом с программой.",
              "Failed to start Telegram WS Proxy (code %1). Ensure bypassdpi_fast.dll is next to the executable.").arg(rc));
    }
}

void TelegramPage::stopProxy() {
    if (!m_running && !engine_tg_proxy_is_running()) return;
    engine_tg_proxy_stop();
    m_running = false;
    m_pollTimer->stop();
    updateButtonStyles();
    emit tgStateChanged(false);
}

void TelegramPage::setEnabledByUser(bool enabled) {
    if (enabled) {
        startProxy();
    } else {
        QSettings s("BypassDPI", "BypassDPI");
        s.setValue("tgProxyAutoStart", false);
        stopProxy();
    }
}

void TelegramPage::onToggleClicked() {
    setEnabledByUser(!m_running);
}

void TelegramPage::onLanToggled(bool checked) {
    m_allowLan = checked;
    m_lanBody->setVisible(checked);
    saveSettings();
    configureFirewallRule(checked, m_port);

    if (m_running) {
        stopProxy();
        startProxy();
    } else {
        updateQrAndLinks();
    }
}

QString TelegramPage::buildLocalTgUri() const {
    QUrl url("tg://socks");
    QUrlQuery q;
    q.addQueryItem("server", "127.0.0.1");
    q.addQueryItem("port", QString::number(m_port));
    if (m_allowLan) {
        q.addQueryItem("user", m_lanUser);
        q.addQueryItem("pass", m_lanPass);
    }
    url.setQuery(q);
    return url.toString();
}

QString TelegramPage::buildLanTgUri() const {
    const QString host = m_lanIp.isEmpty() ? "127.0.0.1" : m_lanIp;
    QUrl url("tg://socks");
    QUrlQuery q;
    q.addQueryItem("server", host);
    q.addQueryItem("port", QString::number(m_port));
    q.addQueryItem("user", m_lanUser);
    q.addQueryItem("pass", m_lanPass);
    url.setQuery(q);
    return url.toString();
}

void TelegramPage::updateQrAndLinks() {
    char ipBuf[64] = {0};
    if (engine_get_local_lan_ip(ipBuf, sizeof(ipBuf))) {
        m_lanIp = QString::fromLatin1(ipBuf);
    } else {
        m_lanIp.clear();
    }

    if (m_qrWidget) {
        m_qrWidget->setText(buildLanTgUri());
    }
    retranslateUi();
}

void TelegramPage::openConnectLink() {
    if (!m_running) {
        startProxy();
        if (!m_running) return;
    }
    QDesktopServices::openUrl(QUrl(buildLocalTgUri()));
}

void TelegramPage::onCopyLinkClicked() {
    if (QClipboard *cb = QApplication::clipboard()) {
        cb->setText(buildLocalTgUri());
    }
    m_copyLinkBtn->setText(L("Скопировано ✓", "Copied ✓"));
    QTimer::singleShot(1500, this, [this]() { retranslateUi(); });
}

void TelegramPage::onApplyProClicked() {
    m_port = m_portSpin->value();
    m_customDomain = m_workerEdit->text().trimmed();
    saveSettings();
    if (m_running) {
        stopProxy();
        startProxy();
    } else {
        updateQrAndLinks();
    }
}

void TelegramPage::onTestDcsClicked() {
    if (m_testingDcs) return;
    m_testingDcs = true;
    m_testDcsBtn->setEnabled(false);
    m_testDcsBtn->setText(L("Проверяем DC1–DC5...", "Probing DC1–DC5..."));

    for (int i = 0; i < 5; ++i) {
        m_dcPills[i]->setText(QString("DC%1: ...").arg(i + 1));
        m_dcPills[i]->setStyleSheet(
            "QLabel { background-color:#0D111A; color:#8DA9C4; border:1px solid #22304A; "
            "border-radius:8px; font-family:Consolas,monospace; font-size:11px; font-weight:700; }"
        );
    }

    const QString custom = m_workerEdit->text().trimmed();
    QPointer<TelegramPage> self(this);
    auto alive = m_alive;

    QThread *th = QThread::create([self, alive, custom]() {
        if (!alive->load()) return;
        DcProbeBatch batch;
        QByteArray customUtf8 = custom.toUtf8();
        batch.count = engine_tg_proxy_test_dcs(
            customUtf8.isEmpty() ? nullptr : customUtf8.constData(),
            5000,
            batch.probes.data(),
            5
        );
        if (!alive->load()) return;
        if (auto *target = self.data()) {
            QMetaObject::invokeMethod(target, [self, batch]() {
                if (self) self->onDcTestFinished(batch);
            }, Qt::QueuedConnection);
        }
    });
    connect(th, &QThread::finished, th, &QObject::deleteLater);
    th->start();
}

void TelegramPage::onDcTestFinished(DcProbeBatch batch) {
    m_testingDcs = false;
    m_lastBatch = batch;
    m_testDcsBtn->setEnabled(true);
    retranslateUi();

    for (int i = 0; i < batch.count && i < 5; ++i) {
        const auto &pr = batch.probes[i];
        if (pr.ok) {
            m_dcPills[i]->setText(QString("DC%1: %2ms ✓").arg(pr.dc).arg(pr.latency_ms));
            m_dcPills[i]->setStyleSheet(
                "QLabel { background-color:#0E2218; color:#39FF88; border:1px solid #1E5A3A; "
                "border-radius:8px; font-family:Consolas,monospace; font-size:11px; font-weight:700; }"
            );
            const QString via = (pr.used_fallback == 2) ? "Custom Worker"
                              : (pr.used_fallback == 1) ? QString("kws%1-1 / redirect").arg(pr.dc)
                              : QString("kws%1.web.telegram.org").arg(pr.dc);
            m_dcPills[i]->setToolTip(QString("WebSocket OK (%1 ms) via %2").arg(pr.latency_ms).arg(via));
        } else {
            m_dcPills[i]->setText(QString("DC%1: ✗").arg(pr.dc));
            m_dcPills[i]->setStyleSheet(
                "QLabel { background-color:#261316; color:#FF6B6B; border:1px solid #59252C; "
                "border-radius:8px; font-family:Consolas,monospace; font-size:11px; font-weight:700; }"
            );
            m_dcPills[i]->setToolTip(L(
                "Не удалось открыть WebSocket. Включи основной обход WinDivert на Главной или укажи свой Worker.",
                "WebSocket handshake failed. Enable main WinDivert bypass on Dashboard or configure a custom Worker."
            ));
        }
    }
}

void TelegramPage::pollStats() {
    tg_proxy_stats_t st{};
    engine_tg_proxy_get_stats(&st);

    if (!st.running && m_running) {
        m_running = false;
        m_pollTimer->stop();
        updateButtonStyles();
        emit tgStateChanged(false);
        return;
    }

    m_activeVal->setText(QString::number(st.active_conns));
    m_wsVal->setText(QString("%1  (%2 %3)")
                         .arg(st.ws_conns)
                         .arg(st.ws_pool_hits)
                         .arg(L("из пула", "pooled")));
    m_trafficVal->setText(QString("↑ %1  /  ↓ %2")
                              .arg(formatBytes(st.bytes_up), formatBytes(st.bytes_down)));

    if (st.last_dc != 0) {
        int dc = std::abs(static_cast<int>(st.last_dc));
        bool media = st.last_dc < 0;
        m_dcBadgeLabel->setStyleSheet("color:#39FF88; font-size:11px; font-weight:700;");
        m_dcBadgeLabel->setText(QString("DC%1%2 • WebSocket")
                                    .arg(dc)
                                    .arg(media ? " Media" : ""));
    }
}

void TelegramPage::updateButtonStyles() {
    if (m_orbBtn) m_orbBtn->setActive(m_running);
    if (m_toggleBtn) {
        m_toggleBtn->setStyleSheet(m_running
            ? "QPushButton { background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, "
              "stop:0 #059669, stop:1 #34D399); color:#04130D; border:none; "
              "border-radius:12px; font-size:14px; font-weight:700; padding:12px; }"
              "QPushButton:hover { background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, "
              "stop:0 #10B981, stop:1 #6EE7B7); }"
            : "QPushButton { background-color:rgba(255,255,255,0.05); color:#E2E8F0; "
              "border:1px solid rgba(255,255,255,0.10); border-radius:12px; "
              "font-size:14px; font-weight:600; padding:12px; }"
              "QPushButton:hover { background-color:rgba(255,255,255,0.10); color:#FFFFFF; }");
    }
    retranslateUi();
}

void TelegramPage::retranslateUi() {
    if (m_statusCardTitle) m_statusCardTitle->setText(L("ОБХОД TELEGRAM БЕЗ VPN (WS PROXY)", "TELEGRAM BYPASS WITHOUT VPN (WS PROXY)"));
    if (m_statusLabel) {
        m_statusLabel->setText(m_running
            ? L("АКТИВЕН (%1:%2)", "ACTIVE (%1:%2)").arg(m_allowLan ? "0.0.0.0" : "127.0.0.1").arg(m_port)
            : L("ОТКЛЮЧЁН", "DISABLED"));
    }
    if (m_dcBadgeLabel && !m_running) {
        m_dcBadgeLabel->setStyleSheet("color:#6B7488; font-size:11px; font-weight:600;");
        m_dcBadgeLabel->setText(L("kws*.web.telegram.org + WinDivert", "kws*.web.telegram.org + WinDivert"));
    }
    if (m_activeLbl) m_activeLbl->setText(L("Активных туннелей", "Active tunnels"));
    if (m_wsLbl) m_wsLbl->setText(L("WebSocket-сессий", "WebSocket sessions"));
    if (m_trafficLbl) m_trafficLbl->setText(L("Трафик Telegram", "Telegram traffic"));

    if (m_toggleBtn) {
        m_toggleBtn->setText(m_running ? L("Выключить обход Telegram", "Disable Telegram Bypass")
                                       : L("Включить обход Telegram", "Enable Telegram Bypass"));
    }
    if (m_connectTgBtn) m_connectTgBtn->setText(L("Подключить в Telegram (1 клик)", "Connect in Telegram (1-Click)"));
    if (m_copyLinkBtn) m_copyLinkBtn->setText(L("Копировать", "Copy"));
    if (m_hintLabel) {
        m_hintLabel->setText(L(
            "Работает с Telegram Desktop, AyuGram, 64Gram и Unigram. Трафик маскируется под браузерный WebSocket "
            "(wss://kws*.web.telegram.org/apiws), а при включённой основной защите WinDivert дополнительно прикрывает "
            "и само соединение, и голосовые звонки Telegram (UDP STUN).",
            "Works with Telegram Desktop, AyuGram, 64Gram and Unigram. Traffic is tunneled through official browser "
            "WebSockets (wss://kws*.web.telegram.org/apiws), and when main WinDivert protection is enabled it also "
            "shields the WebSocket TLS handshake and Telegram voice calls (UDP STUN)."
        ));
    }

    if (m_lanCardTitle) m_lanCardTitle->setText(L("РАЗДАЧА НА ТЕЛЕФОН ПО WI-FI (IPHONE / ANDROID)", "SHARE TO PHONE OVER WI-FI (IPHONE / ANDROID)"));
    if (m_lanCheck) {
        m_lanCheck->setText(L("Разрешить подключение по домашнему Wi-Fi (с логином/паролем и QR-кодом)",
                              "Allow connections from home Wi-Fi (with credentials & QR code)"));
    }
    if (m_lanInfoLabel) {
        if (m_lanIp.isEmpty()) {
            m_lanInfoLabel->setText(L(
                "Не удалось определить локальный Wi-Fi IP компьютера. Убедись, что ПК подключён к роутеру.",
                "Could not detect local Wi-Fi IP. Ensure this PC is connected to your router."
            ));
        } else {
            m_lanInfoLabel->setText(L(
                "1. Подключи телефон к тому же Wi-Fi, что и этот компьютер.\n"
                "2. Наведи камеру телефона на QR-код → открой в Telegram → нажми «Включить».\n\n"
                "Адрес: %1:%2\nЛогин: %3   •   Пароль: %4",
                "1. Connect your phone to the same Wi-Fi network as this PC.\n"
                "2. Scan the QR code with your phone camera → open in Telegram → tap Enable.\n\n"
                "Address: %1:%2\nUser: %3   •   Password: %4"
            ).arg(m_lanIp).arg(m_port).arg(m_lanUser, m_lanPass));
        }
    }
    if (m_copyLanBtn) m_copyLanBtn->setText(L("Копировать Wi-Fi ссылку", "Copy Wi-Fi link"));

    if (m_proCardTitle) m_proCardTitle->setText(L("PRO — ПАРАМЕТРЫ TELEGRAM WS PROXY", "PRO — TELEGRAM WS PROXY SETTINGS"));
    if (m_portLbl) m_portLbl->setText(L("Локальный порт SOCKS5", "Local SOCKS5 port"));
    if (m_workerLbl) m_workerLbl->setText(L("Свой Cloudflare Worker / домен (опц.)", "Custom Cloudflare Worker / domain (opt.)"));
    if (m_workerEdit) {
        m_workerEdit->setPlaceholderText(L("пусто = официальный kws*.web.telegram.org", "empty = official kws*.web.telegram.org"));
    }
    if (m_applyProBtn) m_applyProBtn->setText(L("Применить параметры", "Apply settings"));
    if (m_testDcsBtn && !m_testingDcs) {
        m_testDcsBtn->setText(L("Проверить DC1–DC5", "Probe DC1–DC5"));
    }
}
