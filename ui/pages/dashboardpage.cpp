#include "dashboardpage.h"
#include "../widgets/statusindicator.h"
#include "../worker.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QStyle>
#include <QTextCursor>
#include <QTextCharFormat>
#include <QScrollBar>
#include <QDateTime>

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
    m_statusLabel = new QLabel("DISABLED");
    m_statusLabel->setObjectName("StatRowLabel");
    m_statusLabel->setAlignment(Qt::AlignCenter);
    statusLayout->addWidget(m_statusLabel);
    topRow->addWidget(buildCard("Status", statusContent), 1);

    auto *statsContent = new QWidget();
    auto *statsLayout = new QVBoxLayout(statsContent);
    statsLayout->setSpacing(14);

    auto makeStatRow = [&](const QString &label, const QString &initialValue) -> QLabel* {
        auto *row = new QHBoxLayout();
        auto *l = new QLabel(label);
        l->setObjectName("StatRowLabel");
        auto *v = new QLabel(initialValue);
        v->setObjectName("StatRowValue");
        row->addWidget(l);
        row->addStretch();
        row->addWidget(v);
        statsLayout->addLayout(row);
        return v;
    };

    m_packetsLabel = makeStatRow("Packets processed", "0");
    m_bytesLabel = makeStatRow("Bytes processed", "0");
    statsLayout->addStretch();
    topRow->addWidget(buildCard("Live Statistics", statsContent), 2);

    outer->addLayout(topRow);

    m_toggleButton = new QPushButton("Enable");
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
    m_profileCombo->addItem("Split");
    m_profileCombo->addItem("Fake + Split");
    m_profileCombo->addItem("Disorder");
    m_profileCombo->addItem("Multisplit");
    m_profileCombo->setStyleSheet(
        "QComboBox { background-color:#1A2130; color:#E8ECF1; border:none; "
        "border-radius:8px; padding:8px 10px; font-size:13px; }"
        "QComboBox QAbstractItemView { background-color:#1A2130; color:#E8ECF1; "
        "selection-background-color:#212A3D; }"
    );
    profileLayout->addWidget(m_profileCombo);

    auto *versionLabel = new QLabel("Version: 1.0.0");
    versionLabel->setStyleSheet("color:#B4BBC9; font-size:13px;");
    profileLayout->addWidget(versionLabel);
    profileLayout->addStretch();
    bottomRow->addWidget(buildCard("Profile", profileContent), 1);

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
    m_logsView->setPlainText("Waiting for events...");
    logsLayout->addWidget(m_logsView);
    bottomRow->addWidget(buildCard("Logs", logsContent), 2);

    outer->addLayout(bottomRow);

    connect(this, &DashboardPage::requestStart, m_worker, &EngineWorker::start);
    connect(this, &DashboardPage::requestStop, m_worker, &EngineWorker::stop);
    connect(this, &DashboardPage::requestSetStrategy, m_worker, &EngineWorker::setStrategy);
    connect(m_worker, &EngineWorker::statsUpdated, this, &DashboardPage::onStatsUpdated);
    connect(m_worker, &EngineWorker::stateChanged, this, &DashboardPage::onStateChanged);
    connect(m_worker, &EngineWorker::logMessage, this, &DashboardPage::onLogMessage);

    connect(m_profileCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int index) { emit requestSetStrategy(index); });

    emit requestSetStrategy(m_profileCombo->currentIndex());
}

QWidget* DashboardPage::buildCard(const QString &title, QWidget *content) {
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

void DashboardPage::onToggleClicked() {
    m_enabled = !m_enabled;
    if (m_enabled) {
        emit requestStart();
    } else {
        emit requestStop();
    }
}

void DashboardPage::onStatsUpdated(quint64 packetsProcessed, quint64 packetsModified, quint64 bytesProcessed) {
    Q_UNUSED(packetsModified);
    m_packetsLabel->setText(QString::number(packetsProcessed));
    m_bytesLabel->setText(QString::number(bytesProcessed));
}

void DashboardPage::onStateChanged(bool running) {
    m_statusIndicator->setEnabled(running);
    m_statusLabel->setText(running ? "ENABLED" : "DISABLED");
    m_toggleButton->setText(running ? "Disable" : "Enable");
    m_profileCombo->setEnabled(!running);

    m_toggleButton->setProperty("enabled_state", running ? "true" : "false");
    m_toggleButton->style()->unpolish(m_toggleButton);
    m_toggleButton->style()->polish(m_toggleButton);
}

void DashboardPage::onLogMessage(int level, QString message) {
    if (m_logsView->toPlainText() == "Waiting for events...") {
        m_logsView->clear();
    }

    QString color;
    QString prefix;
    switch (level) {
        case 0: color = "#6B7488"; prefix = "DEBUG"; break;   // LOG_DEBUG
        case 1: color = "#8DA9C4"; prefix = "INFO"; break;    // LOG_INFO
        case 2: color = "#39FF88"; prefix = "OK"; break;      // LOG_SUCCESS
        case 3: color = "#FFD400"; prefix = "WARN"; break;    // LOG_WARNING
        case 4: color = "#FF5C5C"; prefix = "ERROR"; break;   // LOG_ERROR
        default: color = "#8992A3"; prefix = "LOG"; break;
    }

    QString timestamp = QDateTime::currentDateTime().toString("HH:mm:ss");
    QString line = QString("<span style='color:%1'>[%2] [%3] %4</span>")
                       .arg(color, timestamp, prefix, message.toHtmlEscaped());

    m_logsView->appendHtml(line);

    QScrollBar *bar = m_logsView->verticalScrollBar();
    bar->setValue(bar->maximum());
}
