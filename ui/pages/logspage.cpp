#include "logspage.h"
#include "../i18n.h"
#include "../worker.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QPushButton>
#include <QLabel>
#include <QTime>
#include <QScrollBar>
#include <QTextDocument>

static const char *kLevelNames[]  = { "DEBUG", "INFO", "SUCCESS", "WARNING", "ERROR" };
static const char *kLevelColors[] = { "#6B7488", "#8FA3C7", "#39FF88", "#FFD400", "#FF5C5C" };

static const QString kScrollbarStyle =
    "QScrollBar:vertical { background:transparent; width:10px; margin:0; }"
    "QScrollBar::handle:vertical { background:#2A3550; border-radius:5px; min-height:24px; }"
    "QScrollBar::handle:vertical:hover { background:#39496B; }"
    "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; border:none; }"
    "QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background:transparent; }";

LogsPage::LogsPage(QWidget *parent, EngineWorker *worker) : QWidget(parent) {
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(28, 24, 28, 24);
    outer->setSpacing(16);

    auto *content = new QWidget();
    auto *contentLayout = new QVBoxLayout(content);
    contentLayout->setContentsMargins(0, 0, 0, 0);
    contentLayout->setSpacing(12);

    m_logView = new QTextEdit();
    m_logView->setReadOnly(true);
    m_logView->document()->setMaximumBlockCount(1000);
    m_logView->setStyleSheet(
        "QTextEdit { background-color:#0D111A; color:#C7CEDA; border:none; "
        "font-family:Consolas,monospace; font-size:12px; }" + kScrollbarStyle
    );
    m_logView->setMinimumHeight(420);
    contentLayout->addWidget(m_logView);

    auto *btnRow = new QHBoxLayout();
    m_clearBtn = new QPushButton();
    m_clearBtn->setStyleSheet(
        "QPushButton { background-color:#1A2130; color:#C7CEDA; border:none; "
        "border-radius:10px; font-size:13px; font-weight:600; padding:10px 20px; }"
        "QPushButton:hover { background-color:#212A3D; }"
    );
    m_clearBtn->setCursor(Qt::PointingHandCursor);
    connect(m_clearBtn, &QPushButton::clicked, this, &LogsPage::onClearClicked);
    btnRow->addStretch();
    btnRow->addWidget(m_clearBtn);
    contentLayout->addLayout(btnRow);

    outer->addWidget(buildCard("LOGS", content, &m_cardTitle), 1);

    connect(worker, &EngineWorker::logMessage, this, &LogsPage::onLogMessage);
    connect(&I18n::instance(), &I18n::languageChanged, this, &LogsPage::retranslateUi);

    retranslateUi();
    m_logView->append(
        QString("<span style='color:#6B7488;'>[%1] [INFO] %2</span>")
            .arg(QTime::currentTime().toString("HH:mm:ss"),
                 L("Журнал готов. Ожидание событий движка...", "Logs ready. Waiting for engine events..."))
    );
}

void LogsPage::retranslateUi() {
    if (m_cardTitle) m_cardTitle->setText(L("ЖИВЫЕ ЛОГИ", "LIVE LOGS"));
    if (m_clearBtn) m_clearBtn->setText(L("Очистить", "Clear"));
}

QWidget* LogsPage::buildCard(const QString &title, QWidget *content, QLabel **titleOut) {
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

void LogsPage::onLogMessage(int level, QString message) {
    if (level < 0 || level > 4) level = 1;

    QString timestamp = QTime::currentTime().toString("HH:mm:ss");
    QString escaped = message.toHtmlEscaped();

    QString line = QString(
        "<span style='color:#4A5468;'>[%1]</span> "
        "<span style='color:%2; font-weight:700;'>[%3]</span> "
        "<span style='color:#C7CEDA;'>%4</span>"
    ).arg(timestamp, kLevelColors[level], kLevelNames[level], escaped);

    m_logView->append(line);

    QScrollBar *bar = m_logView->verticalScrollBar();
    bar->setValue(bar->maximum());
}

void LogsPage::onClearClicked() {
    m_logView->clear();
}
