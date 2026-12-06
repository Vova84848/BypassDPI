#include "dashboardpage.h"
#include "../i18n.h"
#include "../widgets/statusindicator.h"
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

DashboardPage::DashboardPage(QWidget *parent, EngineWorker *worker)
    : QWidget(parent), m_worker(worker)
{
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(28, 24, 28, 24);
    outer->setSpacing(16);

    auto *topRow = new QHBoxLayout();
    topRow->setSpacing(16);

    auto *statusContent = new QWidget();
    auto *statusLayout = new QVBoxLayout(statusContent);
    statusLayout->setSpacing(10);
    m_statusIndicator = new StatusIndicator(nullptr, 60);
    statusLayout->addWidget(m_statusIndicator, 0, Qt::AlignHCenter);
    m_statusLabel = new QLabel();
    m_statusLabel->setObjectName("StatRowLabel");
    m_statusLabel->setAlignment(Qt::AlignCenter);
    statusLayout->addWidget(m_statusLabel);
    topRow->addWidget(buildCard("STATUS", statusContent, &m_statusCardTitle), 1);

    auto *statsContent = new QWidget();
    auto *statsLayout = new QVBoxLayout(statsContent);
    statsLayout->setSpacing(12);

    auto makeStatRow = [&](const QString &initialValue, QLabel **titleOut) -> QLabel* {
        auto *row = new QHBoxLayout();
        auto *l = new QLabel();
        l->setObjectName("StatRowLabel");
        auto *v = new QLabel(initialValue);
        v->setObjectName("StatRowValue");
        row->addWidget(l);
        row->addStretch();
        row->addWidget(v);
        statsLayout->addLayout(row);
        *titleOut = l;
        return v;
    };

    m_packetsLabel = makeStatRow("0", &m_packetsTitleLabel);
    m_modifiedLabel = makeStatRow("0", &m_modifiedTitleLabel);
    m_bytesLabel = makeStatRow("0", &m_bytesTitleLabel);
    statsLayout->addStretch();
    topRow->addWidget(buildCard("LIVE STATISTICS", statsContent, &m_statsCardTitle), 2);

    outer->addLayout(topRow);

    m_toggleButton = new QPushButton();
    m_toggleButton->setObjectName("ToggleButton");
    m_toggleButton->setMinimumHeight(52);
    m_toggleButton->setCursor(Qt::PointingHandCursor);
    connect(m_toggleButton, &QPushButton::clicked, this, &DashboardPage::onToggleClicked);
    outer->addWidget(m_toggleButton);

    auto *bottomRow = new QHBoxLayout();
    bottomRow->setSpacing(16);

    auto *profileContent = new QWidget();
    auto *profileLayout = new QVBoxLayout(profileContent);
    profileLayout->setSpacing(10);

    m_profileCombo = new QComboBox();
    for (const auto &p : StrategyCmdline::presets()) {
        m_profileCombo->addItem(p.name);
    }
    m_profileCombo->addItem("");
    m_profileCombo->setStyleSheet(
        "QComboBox { background-color:#1A2130; color:#E8ECF1; border:none; "
        "border-radius:8px; padding:8px 10px; font-size:13px; }"
        "QComboBox QAbstractItemView { background-color:#1A2130; color:#E8ECF1; "
        "selection-background-color:#212A3D; }"
    );
    profileLayout->addWidget(m_profileCombo);

    m_allDomainsCheck = new QCheckBox();
    m_allDomainsCheck->setStyleSheet(
        "QCheckBox { color:#9FB4D4; font-size:11px; spacing:6px; }"
        "QCheckBox::indicator { width:15px; height:15px; border-radius:4px; "
        "background:#1A2130; border:1px solid #2D384F; }"
        "QCheckBox::indicator:checked { background:#39FF88; border:1px solid #39FF88; }"
    );
    profileLayout->addWidget(m_allDomainsCheck);

    auto *cmdRow = new QHBoxLayout();
    cmdRow->setSpacing(6);
    m_cmdlineEdit = new QLineEdit();
    m_cmdlineEdit->setPlaceholderText("--dpi-desync=fake,multidisorder ...");
    m_cmdlineEdit->setStyleSheet(
        "QLineEdit { background-color:#0D111A; color:#9FB4D4; border:1px solid #1E2738; "
        "border-radius:6px; padding:6px 8px; font-family:Consolas,monospace; font-size:11px; }"
    );
    cmdRow->addWidget(m_cmdlineEdit, 1);

    auto makeSmallBtn = []() -> QPushButton* {
        auto *b = new QPushButton();
        b->setCursor(Qt::PointingHandCursor);
        b->setStyleSheet(
            "QPushButton { background-color:#1A2130; color:#C7CEDA; border:none; "
            "border-radius:6px; padding:6px 10px; font-size:11px; font-weight:600; }"
            "QPushButton:hover:enabled { background-color:#253047; color:#FFFFFF; }"
            "QPushButton:disabled { color:#4A5468; }"
        );
        return b;
    };

    m_applyCmdBtn = makeSmallBtn();
    connect(m_applyCmdBtn, &QPushButton::clicked, this, &DashboardPage::onApplyCmdlineClicked);
    cmdRow->addWidget(m_applyCmdBtn);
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
    m_versionLabel->setStyleSheet("color:#6B7488; font-size:11px;");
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
        "QPlainTextEdit { background-color:#0D111A; color:#8992A3; border:none; "
        "font-family:Consolas,monospace; font-size:12px; }"
    );
    logsLayout->addWidget(m_logsView);
    bottomRow->addWidget(buildCard("LOGS", logsContent, &m_logsCardTitle), 2);

    outer->addLayout(bottomRow);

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
        emit profileImported();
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
            emit requestSetStrategy(index);
        }
    });

    retranslateUi();

    if (savedPreset >= customIdx && !savedCmd.isEmpty()) {
        m_cmdlineEdit->setText(savedCmd);
        emit requestSetCustomCmdline(savedCmd);
    } else {
        emit requestSetStrategy(savedPreset);
    }
}

void DashboardPage::retranslateUi() {
    if (m_statusCardTitle) m_statusCardTitle->setText(L("СТАТУС", "STATUS"));
    if (m_statsCardTitle) m_statsCardTitle->setText(L("ЖИВАЯ СТАТИСТИКА", "LIVE STATISTICS"));
    if (m_profileCardTitle) m_profileCardTitle->setText(L("ПРОФИЛЬ ОБХОДА", "PROFILE"));
    if (m_logsCardTitle) m_logsCardTitle->setText(L("ЛОГИ", "LOGS"));

    if (m_packetsTitleLabel) m_packetsTitleLabel->setText(L("Обработано пакетов", "Packets processed"));
    if (m_modifiedTitleLabel) m_modifiedTitleLabel->setText(L("Модифицировано пакетов", "Packets modified"));
    if (m_bytesTitleLabel) m_bytesTitleLabel->setText(L("Обработано байт", "Bytes processed"));

    m_statusLabel->setText(m_enabled ? L("ВКЛЮЧЕНО", "ENABLED") : L("ОТКЛЮЧЕНО", "DISABLED"));
    m_toggleButton->setText(m_enabled ? L("Выключить", "Disable") : L("Включить", "Enable"));

    const int customIdx = StrategyCmdline::presets().size();
    if (m_profileCombo->count() > customIdx) {
        m_profileCombo->setItemText(customIdx, L("Свой профиль (cmdline)", "Custom (cmdline)"));
    }

    m_allDomainsCheck->setText(L("Обходить все домены (для Discord Desktop)", "Bypass all domains (helps with Discord Desktop)"));
    m_applyCmdBtn->setText(L("Применить", "Apply"));
    m_importBtn->setText(L("Импорт профиля...", "Import Profile..."));
    m_exportBtn->setText(L("Экспорт профиля...", "Export Profile..."));
    m_versionLabel->setText(L("Версия: 2.0.0  •  стиль zapret2 / ByeByeDPI", "Version: 2.0.0  •  zapret2 / ByeByeDPI style"));

    if (!m_hasLogs) {
        m_logsView->setPlainText(L("Ожидание событий...", "Waiting for events..."));
    }
}

QWidget* DashboardPage::buildCard(const QString &title, QWidget *content, QLabel **titleOut) {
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

void DashboardPage::onToggleClicked() {
    m_toggleButton->setEnabled(false);
    if (!m_enabled) {
        emit requestStart();
    } else {
        emit requestStop();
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
    s.setValue("allDomains", test.all_domains != 0);
    emit requestSetCustomCmdline(cmd);
    emit profileImported();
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
    m_packetsLabel->setText(QString::number(packetsProcessed));
    m_modifiedLabel->setText(QString::number(packetsModified));
    m_bytesLabel->setText(QString::number(bytesProcessed));
}

void DashboardPage::onStateChanged(bool running) {
    m_enabled = running;
    m_toggleButton->setEnabled(true);
    m_statusIndicator->setEnabled(running);
    m_statusLabel->setText(running ? L("ВКЛЮЧЕНО", "ENABLED") : L("ОТКЛЮЧЕНО", "DISABLED"));
    m_toggleButton->setText(running ? L("Выключить", "Disable") : L("Включить", "Enable"));
    m_profileCombo->setEnabled(!running);
    m_allDomainsCheck->setEnabled(!running);
    m_cmdlineEdit->setEnabled(!running);
    m_applyCmdBtn->setEnabled(!running);
    m_importBtn->setEnabled(!running);

    m_toggleButton->setProperty("enabled_state", running ? "true" : "false");
    m_toggleButton->style()->unpolish(m_toggleButton);
    m_toggleButton->style()->polish(m_toggleButton);
}

void DashboardPage::onStrategyChanged(int presetIndex, QString cmdline) {
    if (presetIndex >= 0 && presetIndex < m_profileCombo->count()) {
        QSignalBlocker blocker(m_profileCombo);
        m_profileCombo->setCurrentIndex(presetIndex);
    }
    m_cmdlineEdit->setText(cmdline);
    m_cmdlineEdit->setCursorPosition(0);

    strategy_t parsed;
    if (StrategyCmdline::parse(cmdline, &parsed, nullptr)) {
        QSignalBlocker chkBlocker(m_allDomainsCheck);
        m_allDomainsCheck->setChecked(parsed.all_domains != 0);
    }

    QSettings s("BypassDPI", "BypassDPI");
    s.setValue("activePreset", presetIndex);
    if (presetIndex >= StrategyCmdline::presets().size()) {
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
        case 0: color = "#6B7488"; prefix = "DEBUG"; break;
        case 1: color = "#8DA9C4"; prefix = "INFO"; break;
        case 2: color = "#39FF88"; prefix = "OK"; break;
        case 3: color = "#FFD400"; prefix = "WARN"; break;
        case 4: color = "#FF5C5C"; prefix = "ERROR"; break;
        default: color = "#8992A3"; prefix = "LOG"; break;
    }

    QString timestamp = QDateTime::currentDateTime().toString("HH:mm:ss");
    QString line = QString("<span style='color:%1'>[%2] [%3] %4</span>")
                       .arg(color, timestamp, prefix, message.toHtmlEscaped());

    m_logsView->appendHtml(line);

    QScrollBar *bar = m_logsView->verticalScrollBar();
    bar->setValue(bar->maximum());
}
