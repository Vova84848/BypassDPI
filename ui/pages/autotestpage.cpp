#include "autotestpage.h"
#include "../i18n.h"
#include "../autotestworker.h"
#include "../worker.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QHeaderView>
#include <QSettings>
#include <QMessageBox>
#include <QRegularExpression>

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
    outer->setSpacing(14);

    m_introLabel = new QLabel();
    m_introLabel->setWordWrap(true);
    m_introLabel->setStyleSheet("color:#8992A3; font-size:12px;");
    outer->addWidget(m_introLabel);

    auto *hostsRow = new QHBoxLayout();
    hostsRow->setSpacing(10);
    m_hostsLbl = new QLabel();
    m_hostsLbl->setStyleSheet("color:#8992A3; font-size:12px; font-weight:600;");
    hostsRow->addWidget(m_hostsLbl);

    QSettings settings("BypassDPI", "BypassDPI");
    m_hostsInput = new QLineEdit(
        settings.value("autotestHosts", "youtube.com, discord.com, googlevideo.com, github.com").toString()
    );
    m_hostsInput->setStyleSheet(
        "QLineEdit { background-color:#131824; color:#E8ECF1; border:1px solid #222B3E; "
        "border-radius:8px; padding:7px 10px; font-family:Consolas,monospace; font-size:12px; }"
    );
    hostsRow->addWidget(m_hostsInput, 1);
    outer->addLayout(hostsRow);

    auto *tableContent = new QWidget();
    auto *tableLayout = new QVBoxLayout(tableContent);
    tableLayout->setContentsMargins(0, 0, 0, 0);

    m_table = new QTableWidget(m_candidateNames.size(), 1);
    m_table->verticalHeader()->setVisible(false);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->setStyleSheet(
        "QTableWidget { background-color:#0D111A; color:#C7CEDA; border:none; "
        "gridline-color:#1A2130; font-size:12px; }"
        "QTableWidget::item:selected { background-color:#1D273B; }"
        "QHeaderView::section { background-color:#131824; color:#8992A3; "
        "border:none; padding:8px; font-size:11px; font-weight:700; }"
    );
    m_table->setMinimumHeight(280);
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
    m_statusLabel->setStyleSheet("color:#8992A3; font-size:12px;");
    m_statusLabel->setAlignment(Qt::AlignCenter);
    outer->addWidget(m_statusLabel);

    m_testThread = new QThread(this);
    m_testWorker = new AutoTestWorker();
    m_testWorker->moveToThread(m_testThread);

    connect(this, &AutoTestPage::requestRunTest, m_testWorker, &AutoTestWorker::runFullTest);
    connect(m_testWorker, &AutoTestWorker::presetStarted, this, &AutoTestPage::onPresetStarted);
    connect(m_testWorker, &AutoTestWorker::hostTested, this, &AutoTestPage::onHostTested);
    connect(m_testWorker, &AutoTestWorker::presetFinished, this, &AutoTestPage::onPresetFinished);
    connect(m_testWorker, &AutoTestWorker::testCompleted, this, &AutoTestPage::onTestCompleted);
    connect(m_testWorker, &AutoTestWorker::testAborted, this, &AutoTestPage::onTestAborted);
    connect(this, &AutoTestPage::requestApplyCmdline, m_mainWorker, &EngineWorker::setCustomCmdline);
    connect(&I18n::instance(), &I18n::languageChanged, this, &AutoTestPage::retranslateUi);

    m_testThread->start();
    retranslateUi();
}

AutoTestPage::~AutoTestPage() {
    m_testWorker->requestCancel();
    m_testThread->quit();
    m_testThread->wait();
    delete m_testWorker;
}

void AutoTestPage::retranslateUi() {
    if (m_introLabel) {
        m_introLabel->setText(L(
            "Автоподбор по очереди проверяет стратегии в стиле zapret 2 / ByeByeDPI "
            "с AutoTTL, BadSum, DataNoAck и Multidisorder. Можно указать свои домены и "
            "двойным кликом применить любую строку.",
            "Strategy Finder sequentially tests zapret 2 / ByeByeDPI strategies with "
            "AutoTTL, BadSum, DataNoAck and Multidisorder. Customize target domains "
            "and double-click any row to apply it."
        ));
    }
    if (m_hostsLbl) m_hostsLbl->setText(L("Домены для проверки:", "Target domains:"));
    if (m_cardTitle) m_cardTitle->setText(L("РЕЗУЛЬТАТЫ АВТОПОДБОРА", "STRATEGY FINDER RESULTS"));

    m_runBtn->setText(L("Запустить автоподбор", "Run Strategy Finder"));
    m_stopBtn->setText(L("Стоп", "Stop"));
    m_applyBtn->setText(L("Применить лучшую", "Apply Best Strategy"));

    QStringList headers;
    headers << L("Стратегия", "Strategy");
    for (const QString &h : m_hosts) headers << h;
    headers << L("Успех", "Success") << L("Ср. задержка", "Avg latency");
    if (m_table->columnCount() == headers.size()) {
        m_table->setHorizontalHeaderLabels(headers);
    }
}

void AutoTestPage::rebuildTableHeaders() {
    static const QRegularExpression splitRe(QStringLiteral("[,\\s]+"));
    const QString raw = m_hostsInput->text().trimmed();
    m_hosts = raw.split(splitRe, Qt::SkipEmptyParts);
    if (m_hosts.isEmpty()) {
        m_hosts = { "youtube.com", "discord.com", "googlevideo.com", "github.com" };
    }

    QStringList headers;
    headers << L("Стратегия", "Strategy");
    for (const QString &h : m_hosts) headers << h;
    headers << L("Успех", "Success") << L("Ср. задержка", "Avg latency");

    m_table->clear();
    m_table->setRowCount(m_candidateNames.size());
    m_table->setColumnCount(headers.size());
    m_table->setHorizontalHeaderLabels(headers);
    m_table->setColumnWidth(0, 260);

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

void AutoTestPage::onRunClicked() {
    rebuildTableHeaders();

    QSettings settings("BypassDPI", "BypassDPI");
    settings.setValue("autotestHosts", m_hostsInput->text().trimmed());
    QString savedHostlist = settings.value("hostlist", "").toString();

    m_bestRowIndex = -1;
    m_bestSuccessRate = -1.0;
    m_bestLatency = 999999.0;
    m_applyBtn->setEnabled(false);
    m_runBtn->setEnabled(false);
    m_stopBtn->setEnabled(true);
    m_hostsInput->setEnabled(false);
    m_statusLabel->setText(L("Проверка базового соединения...", "Checking baseline connection..."));

    emit requestRunTest(m_hosts, savedHostlist);
}

void AutoTestPage::onStopClicked() {
    m_testWorker->requestCancel();
    m_stopBtn->setEnabled(false);
    m_statusLabel->setText(L("Останавливаем автоподбор после текущего домена...",
                             "Stopping after current domain..."));
}

void AutoTestPage::onPresetStarted(int rowIndex, QString presetName) {
    m_statusLabel->setText(L("Тестируем (%1/%2): %3...", "Testing (%1/%2): %3...")
                               .arg(rowIndex + 1)
                               .arg(m_candidateNames.size())
                               .arg(presetName));
    m_table->selectRow(rowIndex);
}

void AutoTestPage::onHostTested(int rowIndex, QString host, bool success, int latencyMs) {
    int col = 1 + m_hosts.indexOf(host);
    if (col < 1) return;

    auto *item = m_table->item(rowIndex, col);
    if (!item) return;

    if (success) {
        item->setText(QString("✓ %1ms").arg(latencyMs));
        item->setForeground(QColor("#39FF88"));
    } else {
        item->setText(L("✗ ошибка", "✗ failed"));
        item->setForeground(QColor("#FF5C5C"));
    }
}

void AutoTestPage::onPresetFinished(int rowIndex, QString cmdline, double successRate, double avgLatencyMs) {
    Q_UNUSED(cmdline);
    auto *rateItem = m_table->item(rowIndex, m_table->columnCount() - 2);
    auto *latencyItem = m_table->item(rowIndex, m_table->columnCount() - 1);

    rateItem->setText(QString("%1%").arg(QString::number(successRate, 'f', 0)));
    rateItem->setForeground(successRate >= 50 ? QColor("#39FF88") : QColor("#FF5C5C"));

    if (successRate > 0) {
        latencyItem->setText(QString("%1 ms").arg(QString::number(avgLatencyMs, 'f', 0)));
        latencyItem->setForeground(QColor("#E8ECF1"));
    } else {
        latencyItem->setText("—");
    }

    bool isBetter = successRate > m_bestSuccessRate ||
                    (successRate == m_bestSuccessRate && avgLatencyMs < m_bestLatency);

    if (successRate > 0 && isBetter) {
        m_bestRowIndex = rowIndex;
        m_bestSuccessRate = successRate;
        m_bestLatency = avgLatencyMs;
        m_applyBtn->setEnabled(true);
    }
}

void AutoTestPage::onTestCompleted(bool cancelled) {
    m_runBtn->setEnabled(true);
    m_stopBtn->setEnabled(false);
    m_hostsInput->setEnabled(true);

    if (m_bestRowIndex >= 0) {
        m_table->selectRow(m_bestRowIndex);
        m_statusLabel->setText(
            L("%1 Лучшая стратегия: %2 (%3% успеха, %4 ms)",
              "%1 Best strategy: %2 (%3% success, %4 ms)")
                .arg(cancelled ? L("Остановлено.", "Stopped.") : L("Готово.", "Done."))
                .arg(m_candidateNames[m_bestRowIndex])
                .arg(QString::number(m_bestSuccessRate, 'f', 0))
                .arg(QString::number(m_bestLatency, 'f', 0)));
        m_applyBtn->setEnabled(true);
    } else {
        m_statusLabel->setText(cancelled
            ? L("Автоподбор остановлен.", "Strategy finder stopped.")
            : L("Готово. Ни одна стратегия не пробила тестовые домены.",
                "Done. No strategy succeeded for the test domains."));
    }
}

void AutoTestPage::onTestAborted(QString reason) {
    m_runBtn->setEnabled(true);
    m_stopBtn->setEnabled(false);
    m_hostsInput->setEnabled(true);
    m_statusLabel->setText(reason);
    QMessageBox::warning(this, L("Автоподбор остановлен", "Auto Test stopped"), reason);
}

void AutoTestPage::applyCandidateRow(int row) {
    if (row < 0 || row >= m_candidateCmdlines.size()) return;

    const QString cmd = m_candidateCmdlines[row];
    emit requestApplyCmdline(cmd);

    QSettings settings("BypassDPI", "BypassDPI");
    settings.setValue("customCmdline", cmd);

    m_statusLabel->setText(
        L("Применено: \"%1\". Включи защиту на Главной.",
          "Applied: \"%1\". Enable protection on Dashboard.")
            .arg(m_candidateNames[row]));
}

void AutoTestPage::onApplyClicked() {
    applyCandidateRow(m_bestRowIndex);
}

void AutoTestPage::onRowDoubleClicked(int row, int col) {
    Q_UNUSED(col);
    if (!m_runBtn->isEnabled()) return;
    applyCandidateRow(row);
}
