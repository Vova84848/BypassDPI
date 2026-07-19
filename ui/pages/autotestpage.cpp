#include "autotestpage.h"
#include "../autotestworker.h"
#include "../worker.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QHeaderView>
#include <QSettings>
#include <QMessageBox>

AutoTestPage::AutoTestPage(QWidget *parent, EngineWorker *mainWorker)
    : QWidget(parent), m_mainWorker(mainWorker)
{
    m_hosts = { "youtube.com", "discord.com", "rutracker.org", "github.com" };
    m_presetNames = { "Split", "Fake + Split", "Disorder", "Multisplit" };

    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(28, 24, 28, 24);
    outer->setSpacing(16);

    auto *introLabel = new QLabel(
        "Автотест по очереди включает каждую стратегию обхода и делает "
        "реальный HTTPS-запрос к нескольким доменам, чтобы понять, что "
        "реально работает в твоей сети. Защита на Dashboard должна быть "
        "выключена во время теста."
    );
    introLabel->setWordWrap(true);
    introLabel->setStyleSheet("color:#8992A3; font-size:12px;");
    outer->addWidget(introLabel);

    auto *tableContent = new QWidget();
    auto *tableLayout = new QVBoxLayout(tableContent);
    tableLayout->setContentsMargins(0, 0, 0, 0);

    m_table = new QTableWidget(m_presetNames.size(), 1 + m_hosts.size() + 2);
    QStringList headers;
    headers << "Strategy";
    for (const QString &h : m_hosts) headers << h;
    headers << "Success" << "Avg latency";
    m_table->setHorizontalHeaderLabels(headers);
    m_table->verticalHeader()->setVisible(false);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionMode(QAbstractItemView::NoSelection);
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->setStyleSheet(
        "QTableWidget { background-color:#0D111A; color:#C7CEDA; border:none; "
        "gridline-color:#1A2130; font-size:12px; }"
        "QHeaderView::section { background-color:#131824; color:#8992A3; "
        "border:none; padding:8px; font-size:11px; font-weight:700; }"
    );
    m_table->setMinimumHeight(220);

    for (int row = 0; row < m_presetNames.size(); ++row) {
        auto *nameItem = new QTableWidgetItem(m_presetNames[row]);
        nameItem->setForeground(QColor("#E8ECF1"));
        m_table->setItem(row, 0, nameItem);

        for (int col = 1; col < headers.size(); ++col) {
            auto *item = new QTableWidgetItem("—");
            item->setForeground(QColor("#4A5468"));
            item->setTextAlignment(Qt::AlignCenter);
            m_table->setItem(row, col, item);
        }
    }

    tableLayout->addWidget(m_table);
    outer->addWidget(buildCard("Auto Test Results", tableContent), 1);

    auto *btnRow = new QHBoxLayout();
    btnRow->setSpacing(12);

    m_runBtn = new QPushButton("Run Auto Test");
    m_runBtn->setObjectName("ToggleButton");
    m_runBtn->setMinimumHeight(48);
    m_runBtn->setCursor(Qt::PointingHandCursor);
    connect(m_runBtn, &QPushButton::clicked, this, &AutoTestPage::onRunClicked);
    btnRow->addWidget(m_runBtn, 2);

    m_applyBtn = new QPushButton("Apply Best Strategy");
    m_applyBtn->setEnabled(false);
    m_applyBtn->setStyleSheet(
        "QPushButton { background-color:#1A2130; color:#C7CEDA; border:none; "
        "border-radius:12px; font-size:14px; font-weight:600; padding:12px; }"
        "QPushButton:hover:enabled { background-color:#212A3D; }"
        "QPushButton:disabled { color:#4A5468; }"
    );
    m_applyBtn->setMinimumHeight(48);
    m_applyBtn->setCursor(Qt::PointingHandCursor);
    connect(m_applyBtn, &QPushButton::clicked, this, &AutoTestPage::onApplyClicked);
    btnRow->addWidget(m_applyBtn, 1);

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
    connect(this, &AutoTestPage::requestApplyPreset, m_mainWorker, &EngineWorker::setStrategy);

    m_testThread->start();
}

AutoTestPage::~AutoTestPage() {
    m_testThread->quit();
    m_testThread->wait();
    delete m_testWorker;
}

QWidget* AutoTestPage::buildCard(const QString &title, QWidget *content) {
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

void AutoTestPage::onRunClicked() {
    for (int row = 0; row < m_table->rowCount(); ++row) {
        for (int col = 1; col < m_table->columnCount(); ++col) {
            m_table->item(row, col)->setText("—");
            m_table->item(row, col)->setForeground(QColor("#4A5468"));
        }
    }

    m_bestPresetIndex = -1;
    m_bestSuccessRate = -1.0;
    m_bestLatency = 999999.0;
    m_applyBtn->setEnabled(false);
    m_runBtn->setEnabled(false);
    m_statusLabel->setText("Запуск теста...");

    QSettings settings("BypassDPI", "BypassDPI");
    int fakeTtl = settings.value("fakeTtl", 4).toInt();
    int repeats = settings.value("repeats", 2).toInt();
    int fragmentCount = settings.value("fragmentCount", 16).toInt();

    emit requestRunTest(m_hosts, fakeTtl, repeats, fragmentCount);
}

void AutoTestPage::onPresetStarted(int presetIndex, QString presetName) {
    Q_UNUSED(presetIndex);
    m_statusLabel->setText(QString("Тестируем: %1...").arg(presetName));
}

void AutoTestPage::onHostTested(int presetIndex, QString host, bool success, int latencyMs) {
    int col = 1 + m_hosts.indexOf(host);
    if (col < 1) return;

    auto *item = m_table->item(presetIndex, col);
    if (!item) return;

    if (success) {
        item->setText(QString("✓ %1ms").arg(latencyMs));
        item->setForeground(QColor("#39FF88"));
    } else {
        item->setText("✗ failed");
        item->setForeground(QColor("#FF5C5C"));
    }
}

void AutoTestPage::onPresetFinished(int presetIndex, double successRate, double avgLatencyMs) {
    auto *rateItem = m_table->item(presetIndex, m_table->columnCount() - 2);
    auto *latencyItem = m_table->item(presetIndex, m_table->columnCount() - 1);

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
        m_bestPresetIndex = presetIndex;
        m_bestSuccessRate = successRate;
        m_bestLatency = avgLatencyMs;
    }
}

void AutoTestPage::onTestCompleted() {
    m_runBtn->setEnabled(true);

    if (m_bestPresetIndex >= 0) {
        m_statusLabel->setText(QString("Готово. Лучшая стратегия: %1 (%2% успеха)")
            .arg(m_presetNames[m_bestPresetIndex])
            .arg(QString::number(m_bestSuccessRate, 'f', 0)));
        m_applyBtn->setEnabled(true);
    } else {
        m_statusLabel->setText("Готово. Ни одна стратегия не пробила DPI для тестовых доменов.");
    }
}

void AutoTestPage::onTestAborted(QString reason) {
    m_runBtn->setEnabled(true);
    m_statusLabel->setText(reason);
    QMessageBox::warning(this, "Автотест остановлен", reason);
}

void AutoTestPage::onApplyClicked() {
    if (m_bestPresetIndex < 0) return;

    emit requestApplyPreset(m_bestPresetIndex);

    QSettings settings("BypassDPI", "BypassDPI");
    settings.setValue("activePreset", m_bestPresetIndex);

    m_statusLabel->setText(QString("Стратегия \"%1\" применена. Включи защиту на Dashboard.")
        .arg(m_presetNames[m_bestPresetIndex]));
}
