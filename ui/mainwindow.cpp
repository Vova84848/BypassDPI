#include "mainwindow.h"
#include "i18n.h"
#include "pages/dashboardpage.h"
#include "pages/telegrampage.h"
#include "pages/settingspage.h"
#include "pages/autotestpage.h"
#include "pages/logspage.h"
#include "pages/diagnosticspage.h"
#include "widgets/statusindicator.h"
#include "widgets/langtoggle.h"
#include "worker.h"
#include <QListWidget>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QLabel>
#include <QPushButton>
#include <QFont>
#include <QIcon>
#include <QMouseEvent>
#include <QCloseEvent>
#include <QEvent>
#include <QSettings>
#include <QSystemTrayIcon>
#include <QMenu>
#include <QAction>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QApplication>
#include <QCoreApplication>
#include <QProcess>
#include <QMessageBox>

#ifdef Q_OS_WIN
#include <windows.h>
#include <windowsx.h>
#endif

static const char *kStyleSheet = R"(
QMainWindow, QWidget#Root {
    background-color: #090B10;
}

QWidget#TitleBar {
    background-color: #0D1017;
    border-bottom: 1px solid rgba(255, 255, 255, 0.06);
}

QLabel#AppTitle {
    color: #F4F6FA;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.3px;
}

QLabel#AppVersionBadge {
    background-color: rgba(255, 255, 255, 0.06);
    color: #94A3B8;
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-radius: 10px;
    padding: 0px 8px;
    font-size: 10px;
    font-weight: 600;
}

QListWidget#Sidebar {
    background-color: #0D1017;
    border: none;
    border-right: 1px solid rgba(255, 255, 255, 0.05);
    outline: none;
    font-size: 13px;
    font-weight: 500;
    color: #64748B;
    padding: 14px 6px;
}

QListWidget#Sidebar::item {
    height: 40px;
    padding-left: 14px;
    margin: 2px 6px;
    border-radius: 10px;
}

QListWidget#Sidebar::item:hover {
    background-color: rgba(255, 255, 255, 0.04);
    color: #CBD5E1;
}

QListWidget#Sidebar::item:selected {
    background-color: rgba(52, 211, 153, 0.10);
    color: #F4F6FA;
    font-weight: 600;
    border: 1px solid rgba(52, 211, 153, 0.22);
}

QFrame#Card {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #141923, stop:1 #10141D);
    border: 1px solid rgba(255, 255, 255, 0.07);
    border-radius: 18px;
}

QFrame#Card:hover {
    border: 1px solid rgba(255, 255, 255, 0.13);
}

QFrame#MiniStatCard {
    background-color: rgba(255, 255, 255, 0.025);
    border: 1px solid rgba(255, 255, 255, 0.06);
    border-radius: 14px;
}

QFrame#MiniStatCard:hover {
    background-color: rgba(255, 255, 255, 0.04);
    border: 1px solid rgba(255, 255, 255, 0.11);
}

QLabel#CardTitle {
    color: #64748B;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1.6px;
}

QLabel#StatRowLabel {
    color: #94A3B8;
    font-size: 13px;
}

QLabel#StatRowValue {
    color: #F4F6FA;
    font-size: 16px;
    font-weight: 700;
}

QPushButton#ToggleButton {
    background-color: #182030;
    color: #E2E8F0;
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 12px;
    font-size: 14px;
    font-weight: 600;
    padding: 13px 18px;
}

QPushButton#ToggleButton:hover {
    background-color: #1F2A3F;
    border-color: rgba(255, 255, 255, 0.16);
    color: #FFFFFF;
}

QPushButton#ToggleButton[enabled_state="true"] {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #059669, stop:1 #34D399);
    color: #04130D;
    border: none;
    font-weight: 700;
}

QPushButton#ToggleButton[enabled_state="true"]:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #10B981, stop:1 #6EE7B7);
}

QMenu {
    background-color: #131822;
    color: #E2E8F0;
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-radius: 10px;
    padding: 6px;
}

QMenu::item {
    padding: 7px 18px;
    border-radius: 6px;
    font-size: 12px;
}

QMenu::item:selected {
    background-color: rgba(52, 211, 153, 0.15);
    color: #FFFFFF;
}

QMenu::separator {
    height: 1px;
    background: rgba(255, 255, 255, 0.08);
    margin: 5px 10px;
}

QToolTip {
    background-color: #161C28;
    color: #E2E8F0;
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 11px;
}
)";

class TitleBarButton : public QPushButton {
public:
    enum Kind { Tray, Minimize, Maximize, Close };

    TitleBarButton(Kind kind, QWidget *parent = nullptr)
        : QPushButton(parent), m_kind(kind) {
        setFixedSize(36, 28);
        setCursor(Qt::PointingHandCursor);
        setFlat(true);
        setFocusPolicy(Qt::NoFocus);
        setAttribute(Qt::WA_Hover, true);
    }

protected:
    void paintEvent(QPaintEvent *) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing, true);

        const bool hovered = underMouse();
        const bool pressed = isDown();

        if (hovered || pressed) {
            QColor bg;
            if (m_kind == Close) {
                bg = pressed ? QColor("#BE123C") : QColor("#E11D48");
            } else {
                bg = pressed ? QColor(255, 255, 255, 34) : QColor(255, 255, 255, 20);
            }
            p.setPen(Qt::NoPen);
            p.setBrush(bg);
            p.drawRoundedRect(rect().adjusted(1, 1, -1, -1), 7.0, 7.0);
        }

        const QColor fg = (hovered || pressed) ? QColor("#FFFFFF") : QColor("#94A3B8");
        const qreal cx = width() / 2.0;
        const qreal cy = height() / 2.0;

        QPen pen(fg, m_kind == Close ? 1.55 : 1.45, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
        p.setPen(pen);
        p.setBrush(Qt::NoBrush);

        switch (m_kind) {
        case Tray: {
            /* Стрелка вниз в «лоток» трея */
            p.drawLine(QPointF(cx, cy - 4.6), QPointF(cx, cy + 0.9));
            p.drawLine(QPointF(cx - 2.6, cy - 1.5), QPointF(cx, cy + 1.1));
            p.drawLine(QPointF(cx + 2.6, cy - 1.5), QPointF(cx, cy + 1.1));

            QPainterPath tray;
            tray.moveTo(cx - 4.6, cy + 2.1);
            tray.lineTo(cx - 4.6, cy + 4.3);
            tray.lineTo(cx + 4.6, cy + 4.3);
            tray.lineTo(cx + 4.6, cy + 2.1);
            p.drawPath(tray);
            break;
        }
        case Minimize: {
            p.drawLine(QPointF(cx - 4.6, cy + 0.5), QPointF(cx + 4.6, cy + 0.5));
            break;
        }
        case Maximize: {
            if (property("maximized").toBool()) {
                /* Два перекрывающихся квадратика (восстановить окно) */
                p.drawRoundedRect(QRectF(cx - 4.6, cy - 2.2, 7.0, 7.0), 1.3, 1.3);
                QPainterPath back;
                back.moveTo(cx - 2.2, cy - 2.2);
                back.lineTo(cx - 2.2, cy - 3.6);
                back.quadTo(cx - 2.2, cy - 4.6, cx - 1.2, cy - 4.6);
                back.lineTo(cx + 3.6, cy - 4.6);
                back.quadTo(cx + 4.6, cy - 4.6, cx + 4.6, cy - 3.6);
                back.lineTo(cx + 4.6, cy + 1.2);
                back.quadTo(cx + 4.6, cy + 2.2, cx + 3.6, cy + 2.2);
                back.lineTo(cx + 2.4, cy + 2.2);
                p.drawPath(back);
            } else {
                p.drawRoundedRect(QRectF(cx - 4.6, cy - 4.6, 9.2, 9.2), 1.6, 1.6);
            }
            break;
        }
        case Close: {
            p.drawLine(QPointF(cx - 4.3, cy - 4.3), QPointF(cx + 4.3, cy + 4.3));
            p.drawLine(QPointF(cx + 4.3, cy - 4.3), QPointF(cx - 4.3, cy + 4.3));
            break;
        }
        }
    }

private:
    Kind m_kind;
};

static QFrame* makeStyledCard(const QString &title, QWidget *content, QLabel **titleOut = nullptr) {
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

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    setWindowTitle("BypassDPI");
    resize(1100, 720);
    setStyleSheet(kStyleSheet);

    setWindowFlags(Qt::Window | Qt::FramelessWindowHint);
    setMinimumSize(720, 480);

    QFont appFont("Segoe UI", 10);
    setFont(appFont);

    m_workerThread = new QThread(this);
    m_worker = new EngineWorker();
    m_worker->moveToThread(m_workerThread);
    connect(m_worker, &EngineWorker::stateChanged, this, &MainWindow::onGlobalStateChanged);
    connect(m_worker, &EngineWorker::detailedStatsUpdated, this, &MainWindow::onDetailedStatsUpdated);
    m_workerThread->start();

    auto *root = new QWidget(this);
    root->setObjectName("Root");
    auto *rootOuterLayout = new QVBoxLayout(root);
    rootOuterLayout->setContentsMargins(0, 0, 0, 0);
    rootOuterLayout->setSpacing(0);

    rootOuterLayout->addWidget(buildTitleBar());

    auto *contentRow = new QHBoxLayout();
    contentRow->setContentsMargins(0, 0, 0, 0);
    contentRow->setSpacing(0);

    contentRow->addWidget(buildSidebar());

    m_pages = new QStackedWidget(root);
    m_dashPage = new DashboardPage(nullptr, m_worker);
    m_telegramPage = new TelegramPage(nullptr);
    m_autoTestPage = new AutoTestPage(nullptr, m_worker);
    auto *settingsPage = new SettingsPage(nullptr, m_worker);
    connect(m_dashPage, &DashboardPage::profileImported, settingsPage, &SettingsPage::reloadFromQSettings);
    connect(m_dashPage, &DashboardPage::strategyParamsSynced, settingsPage, &SettingsPage::syncControlsFromQSettings);
    connect(m_autoTestPage, &AutoTestPage::strategyApplied, settingsPage, &SettingsPage::syncControlsFromQSettings);
    connect(m_autoTestPage, &AutoTestPage::runningChanged, m_dashPage, &DashboardPage::setAutoTestRunning);
    connect(m_telegramPage, &TelegramPage::tgStateChanged, this, &MainWindow::onTelegramStateChanged);
    connect(m_dashPage, &DashboardPage::requestOpenTelegram, this, [this]() {
        if (m_sidebar) m_sidebar->setCurrentRow(1);
    });
    connect(m_dashPage, &DashboardPage::requestQuickAutoSetup, this, [this]() {
        if (m_sidebar) m_sidebar->setCurrentRow(2);
        if (m_autoTestPage) m_autoTestPage->startQuickAutoSetup();
    });
    connect(m_autoTestPage, &AutoTestPage::quickSetupFinished, this, [this](bool success, QString name) {
        if (m_sidebar) m_sidebar->setCurrentRow(0);
        if (m_dashPage) m_dashPage->showQuickSetupBanner(success, name);
    });

    m_pages->addWidget(m_dashPage);           /* 0: Главная */
    m_pages->addWidget(m_telegramPage);       /* 1: Telegram */
    m_pages->addWidget(m_autoTestPage);       /* 2: Автоподбор */
    m_pages->addWidget(buildStatisticsPage());/* 3: Статистика */
    m_pages->addWidget(new LogsPage(nullptr, m_worker)); /* 4: Логи */
    m_pages->addWidget(settingsPage);         /* 5: Настройки */
    m_pages->addWidget(new DiagnosticsPage());/* 6: Диагностика */
    m_pages->addWidget(buildAboutPage());     /* 7: О программе */

    contentRow->addWidget(m_pages, 1);
    rootOuterLayout->addLayout(contentRow, 1);

    setCentralWidget(root);

    QSettings uiSettings("BypassDPI", "BypassDPI");
    m_proMode = uiSettings.value("proMode", false).toBool();
    m_autoStartEnabled = uiSettings.value("windowsAutoStart", false).toBool();
    m_closeToTray = uiSettings.value("closeToTray", true).toBool();
    applyUiMode(m_proMode);
    setupTrayIcon();

    connect(&I18n::instance(), &I18n::languageChanged, this, &MainWindow::retranslateUi);
    retranslateUi();

    /* Если Telegram-обход был включён в прошлом сеансе — мягко поднимаем его обратно */
    m_telegramPage->autoStartIfSaved();
}

void MainWindow::startMinimizedToTray() {
    if (m_worker) {
        QMetaObject::invokeMethod(m_worker, &EngineWorker::start, Qt::QueuedConnection);
    }
    if (m_telegramPage) {
        m_telegramPage->autoStartIfSaved();
    }
    if (m_trayIcon && m_trayIcon->isVisible()) {
        hide();
    } else {
        showMinimized();
    }
}

MainWindow::~MainWindow() {
    if (m_trayIcon) {
        m_trayIcon->hide();
    }
    if (m_telegramPage) {
        m_telegramPage->stopProxy();
    }
    if (m_autoTestPage) {
        m_autoTestPage->shutdown();
    }
    if (m_worker && m_workerThread && m_workerThread->isRunning()) {
        QMetaObject::invokeMethod(m_worker, &EngineWorker::stop, Qt::BlockingQueuedConnection);
        m_worker->deleteLater();
        m_workerThread->quit();
        m_workerThread->wait();
        m_worker = nullptr;
    } else if (m_worker) {
        delete m_worker;
        m_worker = nullptr;
    }
}

QWidget* MainWindow::buildTitleBar() {
    m_titleBar = new QWidget();
    m_titleBar->setObjectName("TitleBar");
    m_titleBar->setFixedHeight(44);
    m_titleBar->installEventFilter(this);

    auto *layout = new QHBoxLayout(m_titleBar);
    layout->setContentsMargins(18, 0, 10, 0);
    layout->setSpacing(10);

    m_topBarIndicator = new StatusIndicator(nullptr, 12);
    layout->addWidget(m_topBarIndicator, 0, Qt::AlignVCenter);

    auto *titleLabel = new QLabel("BypassDPI");
    titleLabel->setObjectName("AppTitle");
    layout->addWidget(titleLabel, 0, Qt::AlignVCenter);

    auto *verBadge = new QLabel("v2.2");
    verBadge->setObjectName("AppVersionBadge");
    verBadge->setAlignment(Qt::AlignCenter);
    verBadge->setFixedHeight(20);
    verBadge->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    layout->addWidget(verBadge, 0, Qt::AlignVCenter);

    layout->addStretch();

    m_modeBtn = new QPushButton();
    m_modeBtn->setCursor(Qt::PointingHandCursor);
    m_modeBtn->setFixedHeight(26);
    connect(m_modeBtn, &QPushButton::clicked, this, &MainWindow::onModeToggled);
    layout->addWidget(m_modeBtn, 0, Qt::AlignVCenter);
    layout->addSpacing(6);

    m_langToggle = new LangToggle();
    m_langToggle->setRussian(I18n::instance().isRussian(), false);
    m_langToggle->setToolTip("Переключить язык / Switch language (EN / RU)");
    connect(m_langToggle, &LangToggle::toggled, this, [](bool russian) {
        I18n::instance().setLanguage(russian ? AppLang::Russian : AppLang::English);
    });
    layout->addWidget(m_langToggle, 0, Qt::AlignVCenter);
    layout->addSpacing(8);

    auto *winBtns = new QHBoxLayout();
    winBtns->setContentsMargins(0, 0, 0, 0);
    winBtns->setSpacing(4);

    m_trayBtn = new TitleBarButton(TitleBarButton::Tray);
    m_trayBtn->setObjectName("TrayBtn");
    connect(m_trayBtn, &QPushButton::clicked, this, &MainWindow::onTrayClicked);
    winBtns->addWidget(m_trayBtn);

    auto *minBtn = new TitleBarButton(TitleBarButton::Minimize);
    minBtn->setObjectName("MinBtn");
    connect(minBtn, &QPushButton::clicked, this, &QMainWindow::showMinimized);
    winBtns->addWidget(minBtn);

    m_maxRestoreBtn = new TitleBarButton(TitleBarButton::Maximize);
    m_maxRestoreBtn->setObjectName("MaxBtn");
    m_maxRestoreBtn->setProperty("maximized", false);
    connect(m_maxRestoreBtn, &QPushButton::clicked, this, &MainWindow::onMaxRestoreClicked);
    winBtns->addWidget(m_maxRestoreBtn);

    auto *closeBtn = new TitleBarButton(TitleBarButton::Close);
    closeBtn->setObjectName("CloseBtn");
    connect(closeBtn, &QPushButton::clicked, this, &QMainWindow::close);
    winBtns->addWidget(closeBtn);

    layout->addLayout(winBtns);

    return m_titleBar;
}

QWidget* MainWindow::buildStatisticsPage() {
    auto *page = new QWidget();
    auto *outer = new QVBoxLayout(page);
    outer->setContentsMargins(28, 24, 28, 24);
    outer->setSpacing(16);

    auto *content = new QWidget();
    auto *layout = new QVBoxLayout(content);
    layout->setSpacing(16);

    auto makeRow = [&](const QString &initial, QLabel **lblOut) -> QLabel* {
        auto *row = new QHBoxLayout();
        auto *l = new QLabel();
        l->setObjectName("StatRowLabel");
        auto *v = new QLabel(initial);
        v->setObjectName("StatRowValue");
        row->addWidget(l);
        row->addStretch();
        row->addWidget(v);
        layout->addLayout(row);
        *lblOut = l;
        return v;
    };

    m_statState = makeRow("DISABLED", &m_statStateLbl);
    m_statProcessed = makeRow("0", &m_statProcessedLbl);
    m_statModified = makeRow("0", &m_statModifiedLbl);
    m_statBytes = makeRow("0", &m_statBytesLbl);
    m_statQuicBlocked = makeRow("0", &m_statQuicLbl);
    layout->addStretch();

    outer->addWidget(makeStyledCard("STATISTICS", content, &m_statCardTitle), 1);
    return page;
}

QWidget* MainWindow::buildAboutPage() {
    auto *page = new QWidget();
    auto *outer = new QVBoxLayout(page);
    outer->setContentsMargins(28, 24, 28, 24);
    outer->setSpacing(16);

    auto *content = new QWidget();
    auto *layout = new QVBoxLayout(content);
    layout->setSpacing(12);

    auto *title = new QLabel("BypassDPI 2.2");
    title->setStyleSheet("color:#F2F5F8; font-size:20px; font-weight:700;");
    layout->addWidget(title);

    m_aboutDesc = new QLabel();
    m_aboutDesc->setWordWrap(true);
    m_aboutDesc->setStyleSheet("color:#8992A3; font-size:13px;");
    layout->addWidget(m_aboutDesc);

    m_aboutFeatures = new QLabel();
    m_aboutFeatures->setWordWrap(true);
    m_aboutFeatures->setStyleSheet("color:#C7CEDA; font-size:13px; line-height:1.5;");
    layout->addWidget(m_aboutFeatures);
    layout->addStretch();

    outer->addWidget(makeStyledCard("ABOUT", content, &m_aboutCardTitle), 1);
    return page;
}

void MainWindow::retranslateUi() {
    if (m_langToggle) {
        m_langToggle->setRussian(I18n::instance().isRussian(), true);
    }

    if (m_modeBtn) {
        m_modeBtn->setText(m_proMode ? L("Режим: Pro", "Mode: Pro")
                                     : L("Режим: Простой", "Mode: Simple"));
        m_modeBtn->setToolTip(L(
            "Переключить интерфейс: «Простой» (1 кнопка + автоподбор) или «Pro» (все флаги, логи, настройки)",
            "Switch UI mode: Simple (1-click + auto-setup) or Pro (all flags, live logs, full settings)"
        ));
        m_modeBtn->setStyleSheet(m_proMode
            ? "QPushButton { background-color:#1D3557; color:#93C5FD; border:1px solid #3B82F6; "
              "border-radius:13px; padding:0 12px; font-size:11px; font-weight:700; }"
              "QPushButton:hover { background-color:#264673; color:#FFFFFF; }"
            : "QPushButton { background-color:#162822; color:#6EE7B7; border:1px solid #2A5745; "
              "border-radius:13px; padding:0 12px; font-size:11px; font-weight:700; }"
              "QPushButton:hover { background-color:#1E3A30; color:#FFFFFF; }");
    }
    if (m_trayBtn) {
        m_trayBtn->setToolTip(L("Спрятать в трей", "Hide to system tray"));
    }
    if (m_titleBar) {
        if (auto *minBtn = m_titleBar->findChild<QPushButton*>("MinBtn")) {
            minBtn->setToolTip(L("Свернуть", "Minimize"));
        }
        if (auto *closeBtn = m_titleBar->findChild<QPushButton*>("CloseBtn")) {
            closeBtn->setToolTip(L("Закрыть", "Close"));
        }
    }
    if (m_maxRestoreBtn) {
        m_maxRestoreBtn->setToolTip(isMaximized()
            ? L("Восстановить размер", "Restore window")
            : L("На весь экран", "Maximize"));
    }
    updateTrayIcon();

    if (m_sidebar) {
        const QStringList labels = {
            L("Главная", "Dashboard"),
            L("Telegram", "Telegram"),
            L("Автоподбор", "Auto Test"),
            L("Статистика", "Statistics"),
            L("Логи", "Logs"),
            L("Настройки", "Settings"),
            L("Диагностика", "Diagnostics"),
            L("О программе", "About"),
        };
        for (int i = 0; i < m_sidebar->count() && i < labels.size(); ++i) {
            m_sidebar->item(i)->setText("  " + labels[i]);
        }
    }

    if (m_statCardTitle) m_statCardTitle->setText(L("СТАТИСТИКА ТРАФИКА И ДВИЖКА", "TRAFFIC & ENGINE STATISTICS"));
    if (m_statStateLbl) m_statStateLbl->setText(L("Состояние движка", "Engine state"));
    if (m_statProcessedLbl) m_statProcessedLbl->setText(L("Обработано пакетов", "Packets processed"));
    if (m_statModifiedLbl) m_statModifiedLbl->setText(L("Модифицировано пакетов (обход / фрагментация)", "Packets modified (desync / fragmented)"));
    if (m_statBytesLbl) m_statBytesLbl->setText(L("Обработано байт", "Bytes processed"));
    if (m_statQuicLbl) m_statQuicLbl->setText(L("Заблокировано QUIC-пакетов", "QUIC packets blocked"));
    if (m_statState) {
        m_statState->setText(m_engineRunning ? L("ВКЛЮЧЕНО", "ENABLED") : L("ОТКЛЮЧЕНО", "DISABLED"));
    }

    if (m_aboutCardTitle) m_aboutCardTitle->setText(L("О ПРОГРАММЕ BYPASSDPI", "ABOUT BYPASSDPI"));
    if (m_aboutDesc) {
        m_aboutDesc->setText(L(
            "Легковесное Windows-приложение на базе Qt 6 и нативного C-движка "
            "поверх драйвера WinDivert. Архитектура стратегий десинхронизации "
            "вдохновлена проектами zapret 2 и ByeByeDPI.",
            "Lightweight Windows application built on Qt 6 and a native C engine "
            "on top of WinDivert. Desynchronization strategies and auto-finder "
            "are inspired by zapret 2 and ByeByeDPI."
        ));
    }
    if (m_aboutFeatures) {
        m_aboutFeatures->setText(L(
            "Поддерживаемые возможности:\n"
            "• Split / Disorder — разрезание TLS ClientHello по SNI (или позиции)\n"
            "• Multisplit / Fake + Multidisorder — многофрагментное разбиение (в т.ч. в обратном порядке)\n"
            "• Fake + Split / Fake + Disorder — поддельный Chrome ClientHello с AutoTTL и fooling\n"
            "• Syndata — фейковые данные на стадии SYN по CIDR-диапазонам (ipset)\n"
            "• AutoTTL — автоматический расчёт TTL до DPI по входящему SYN-ACK\n"
            "• Fooling — BadSeq, BadSum, DataNoAck\n"
            "• Автоподбор — тестирование стратегий по списку доменов\n"
            "• Профили и cmdline — строка аргументов + Импорт / Экспорт (.json / .txt)\n\n"
            "GitHub: https://github.com/Vova84848/BypassDPI",
            "Supported features:\n"
            "• Split / Disorder — split TLS ClientHello at SNI or custom offset\n"
            "• Multisplit / Fake + Multidisorder — multi-fragment split (and reverse order)\n"
            "• Fake + Split / Fake + Disorder — fake Chrome ClientHello with AutoTTL and fooling\n"
            "• Syndata — fake payload on SYN packets for ipset CIDR ranges\n"
            "• AutoTTL — automatic DPI hop-distance detection via incoming SYN-ACK\n"
            "• Fooling — BadSeq, BadSum, DataNoAck\n"
            "• Strategy Finder — automatic strategy benchmarking over custom domains\n"
            "• Profiles & cmdline — command-line arguments + Import / Export (.json / .txt)\n\n"
            "GitHub: https://github.com/Vova84848/BypassDPI"
        ));
    }
}

void MainWindow::onMaxRestoreClicked() {
    if (isMaximized()) {
        showNormal();
        m_maxRestoreBtn->setProperty("maximized", false);
        m_maxRestoreBtn->setToolTip(L("На весь экран", "Maximize"));
    } else {
        showMaximized();
        m_maxRestoreBtn->setProperty("maximized", true);
        m_maxRestoreBtn->setToolTip(L("Восстановить размер", "Restore window"));
    }
    m_maxRestoreBtn->update();
}

bool MainWindow::eventFilter(QObject *watched, QEvent *event) {
    if (watched == m_titleBar) {
        if (event->type() == QEvent::MouseButtonPress) {
            auto *me = static_cast<QMouseEvent*>(event);
            if (me->button() == Qt::LeftButton) {
                m_dragging = true;
                m_dragStartPos = me->globalPosition().toPoint() - frameGeometry().topLeft();
                return true;
            }
        } else if (event->type() == QEvent::MouseMove) {
            auto *me = static_cast<QMouseEvent*>(event);
            if (m_dragging && (me->buttons() & Qt::LeftButton)) {
                if (isMaximized()) {
                    showNormal();
                    m_maxRestoreBtn->setProperty("maximized", false);
                    m_maxRestoreBtn->setToolTip(L("На весь экран", "Maximize"));
                    m_maxRestoreBtn->update();
                }
                move(me->globalPosition().toPoint() - m_dragStartPos);
                return true;
            }
        } else if (event->type() == QEvent::MouseButtonRelease) {
            m_dragging = false;
        } else if (event->type() == QEvent::MouseButtonDblClick) {
            onMaxRestoreClicked();
            return true;
        }
    }
    return QMainWindow::eventFilter(watched, event);
}

#ifdef Q_OS_WIN
bool MainWindow::nativeEvent(const QByteArray &eventType, void *message, qintptr *result) {
    MSG *msg = static_cast<MSG*>(message);

    if (msg->message == WM_NCHITTEST) {
        const int borderWidth = qMax(6, qRound(6.0 * devicePixelRatioF()));

        RECT winRect;
        GetWindowRect(reinterpret_cast<HWND>(winId()), &winRect);

        int x = GET_X_LPARAM(msg->lParam);
        int y = GET_Y_LPARAM(msg->lParam);

        bool left   = x < winRect.left + borderWidth;
        bool right  = x > winRect.right - borderWidth;
        bool top    = y < winRect.top + borderWidth;
        bool bottom = y > winRect.bottom - borderWidth;

        if (isMaximized()) {
            return QMainWindow::nativeEvent(eventType, message, result);
        }

        if (left && top)      { *result = HTTOPLEFT; return true; }
        if (right && top)     { *result = HTTOPRIGHT; return true; }
        if (left && bottom)   { *result = HTBOTTOMLEFT; return true; }
        if (right && bottom)  { *result = HTBOTTOMRIGHT; return true; }
        if (left)             { *result = HTLEFT; return true; }
        if (right)            { *result = HTRIGHT; return true; }
        if (top)              { *result = HTTOP; return true; }
        if (bottom)           { *result = HTBOTTOM; return true; }
    }

    return QMainWindow::nativeEvent(eventType, message, result);
}
#endif

QWidget* MainWindow::buildSidebar() {
    m_sidebar = new QListWidget();
    m_sidebar->setObjectName("Sidebar");
    m_sidebar->setFixedWidth(208);
    m_sidebar->setIconSize(QSize(17, 17));

    for (int i = 0; i < 8; ++i) {
        m_sidebar->addItem(new QListWidgetItem(""));
    }

    m_sidebar->setCurrentRow(0);
    updateSidebarIcons(0);

    connect(m_sidebar, &QListWidget::currentRowChanged, this, &MainWindow::onNavChanged);
    return m_sidebar;
}

void MainWindow::updateSidebarIcons(int activeRow) {
    if (!m_sidebar) return;

    static const char *kIconsGray[] = {
        ":/icons/dashboard.svg", ":/icons/profiles.svg", ":/icons/profiles.svg",
        ":/icons/statistics.svg", ":/icons/logs.svg", ":/icons/settings.svg",
        ":/icons/profiles.svg", ":/icons/about.svg"
    };
    static const char *kIconsActive[] = {
        ":/icons/dashboard-active.svg", ":/icons/profiles-active.svg", ":/icons/profiles-active.svg",
        ":/icons/statistics-active.svg", ":/icons/logs-active.svg", ":/icons/settings-active.svg",
        ":/icons/profiles-active.svg", ":/icons/about-active.svg"
    };

    for (int i = 0; i < m_sidebar->count() && i < 8; ++i) {
        m_sidebar->item(i)->setIcon(QIcon(i == activeRow ? kIconsActive[i] : kIconsGray[i]));
    }
}

void MainWindow::onNavChanged(int row) {
    m_pages->setCurrentIndex(row);
    updateSidebarIcons(row);
}

void MainWindow::onGlobalStateChanged(bool running) {
    m_engineRunning = running;
    m_topBarIndicator->setEnabled(running);
    if (m_statState) {
        m_statState->setText(running ? L("ВКЛЮЧЕНО", "ENABLED") : L("ОТКЛЮЧЕНО", "DISABLED"));
    }
    updateTrayIcon();
}

QString MainWindow::formatBytes(quint64 bytes) {
    if (bytes < 1024ULL) return QString("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024ULL) return QString("%1 KB").arg(QString::number(bytes / 1024.0, 'f', 1));
    if (bytes < 1024ULL * 1024ULL * 1024ULL) return QString("%1 MB").arg(QString::number(bytes / (1024.0 * 1024.0), 'f', 2));
    return QString("%1 GB").arg(QString::number(bytes / (1024.0 * 1024.0 * 1024.0), 'f', 2));
}

void MainWindow::onDetailedStatsUpdated(quint64 processed, quint64 modified,
                                        quint64 bytes, quint64 quicBlocked) {
    if (m_statProcessed) m_statProcessed->setText(QString::number(processed));
    if (m_statModified) m_statModified->setText(QString::number(modified));
    if (m_statBytes) m_statBytes->setText(QString("%1 (%2 B)").arg(formatBytes(bytes)).arg(bytes));
    if (m_statQuicBlocked) m_statQuicBlocked->setText(QString::number(quicBlocked));
}

void MainWindow::onModeToggled() {
    m_proMode = !m_proMode;
    QSettings s("BypassDPI", "BypassDPI");
    s.setValue("proMode", m_proMode);
    applyUiMode(m_proMode);
    retranslateUi();
}

void MainWindow::onTelegramStateChanged(bool running) {
    m_tgRunning = running;
    if (m_dashPage) {
        m_dashPage->setTelegramRunning(running);
    }
    updateTrayIcon();
}

void MainWindow::applyUiMode(bool proMode) {
    if (m_dashPage) {
        m_dashPage->setProMode(proMode);
    }
    if (m_telegramPage) {
        m_telegramPage->setProMode(proMode);
    }
    if (m_sidebar && m_sidebar->count() >= 8) {
        /* В Простом режиме скрываем технические вкладки (Статистика=3, Логи=4, Настройки=5),
         * оставляя Главную, Telegram, Автоподбор, Диагностику и О программе. */
        const bool hideAdvanced = !proMode;
        m_sidebar->item(3)->setHidden(hideAdvanced);
        m_sidebar->item(4)->setHidden(hideAdvanced);
        m_sidebar->item(5)->setHidden(hideAdvanced);

        int cur = m_sidebar->currentRow();
        if (hideAdvanced && (cur == 3 || cur == 4 || cur == 5)) {
            m_sidebar->setCurrentRow(0);
        }
    }
}

void MainWindow::closeEvent(QCloseEvent *event) {
    if (!m_quitting && m_closeToTray && (m_engineRunning || m_tgRunning) &&
        m_trayIcon && m_trayIcon->isVisible()) {
        event->ignore();
        hide();
        if (!m_trayHintShown) {
            m_trayHintShown = true;
            m_trayIcon->showMessage(
                "BypassDPI",
                L("Программа свёрнута в трей, чтобы YouTube / Discord / Telegram продолжали работать. "
                  "Для полного выхода нажми ПКМ по иконке в трее → «Выход».",
                  "Minimized to tray so YouTube / Discord / Telegram keep working. "
                  "Right-click the tray icon → Quit to exit completely."),
                QSystemTrayIcon::Information,
                3500
            );
        }
        return;
    }
    QMainWindow::closeEvent(event);
    QApplication::quit();
}

void MainWindow::onQuitRequested() {
    m_quitting = true;
    close();
}

bool MainWindow::setWindowsAutostart(bool enable) {
    const QString exePath = QCoreApplication::applicationFilePath().replace('/', '\\');
    QProcess proc;
#ifdef Q_OS_WIN
    proc.setCreateProcessArgumentsModifier([](QProcess::CreateProcessArguments *a) {
        a->flags |= CREATE_NO_WINDOW;
    });
#endif
    if (enable) {
        QStringList args = {
            "/Create", "/TN", "BypassDPI_AutoStart",
            "/SC", "ONLOGON", "/RL", "HIGHEST",
            "/TR", QString("\"%1\" --minimized").arg(exePath),
            "/F"
        };
        proc.start("schtasks.exe", args);
        return proc.waitForFinished(5000) && proc.exitCode() == 0;
    } else {
        QStringList args = { "/Delete", "/TN", "BypassDPI_AutoStart", "/F" };
        proc.start("schtasks.exe", args);
        proc.waitForFinished(5000);
        return true;
    }
}

void MainWindow::onAutoStartToggled(bool enabled) {
    if (!setWindowsAutostart(enabled)) {
        if (m_trayAutoStartAction) {
            m_trayAutoStartAction->setChecked(m_autoStartEnabled);
        }
        QMessageBox::warning(this, L("Автозапуск Windows", "Windows Autostart"),
            L("Не удалось обновить задачу автозапуска в Планировщике Windows (проверь права администратора).",
              "Failed to update Windows Task Scheduler autostart entry (check administrator privileges)."));
        return;
    }
    m_autoStartEnabled = enabled;
    QSettings s("BypassDPI", "BypassDPI");
    s.setValue("windowsAutoStart", enabled);
}

void MainWindow::onCloseToTrayToggled(bool enabled) {
    m_closeToTray = enabled;
    QSettings s("BypassDPI", "BypassDPI");
    s.setValue("closeToTray", enabled);
}

QIcon MainWindow::makeTrayStatusIcon(bool running) {
    QPixmap pm(32, 32);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing, true);

    p.setPen(QPen(running ? QColor("#39FF88") : QColor("#4E6280"), 2.5));
    p.setBrush(QColor("#0F1522"));
    p.drawEllipse(2, 2, 28, 28);

    p.setPen(Qt::NoPen);
    p.setBrush(running ? QColor("#39FF88") : QColor("#6B7488"));
    p.drawEllipse(9, 9, 14, 14);
    p.end();
    return QIcon(pm);
}

void MainWindow::setupTrayIcon() {
    if (!QSystemTrayIcon::isSystemTrayAvailable()) {
        if (m_trayBtn) m_trayBtn->setVisible(false);
        return;
    }

    m_trayIcon = new QSystemTrayIcon(makeTrayStatusIcon(false), this);
    auto *menu = new QMenu(this);
    m_trayShowAction = menu->addAction("");
    m_trayToggleAction = menu->addAction("");
    m_trayTgToggleAction = menu->addAction("");
    menu->addSeparator();
    m_trayAutoStartAction = menu->addAction("");
    m_trayAutoStartAction->setCheckable(true);
    m_trayAutoStartAction->setChecked(m_autoStartEnabled);
    m_trayCloseToTrayAction = menu->addAction("");
    m_trayCloseToTrayAction->setCheckable(true);
    m_trayCloseToTrayAction->setChecked(m_closeToTray);
    menu->addSeparator();
    m_trayQuitAction = menu->addAction("");

    connect(m_trayShowAction, &QAction::triggered, this, [this]() {
        if (isVisible() && !isMinimized()) {
            hide();
        } else {
            showNormal();
            activateWindow();
            raise();
        }
    });
    connect(m_trayToggleAction, &QAction::triggered, this, [this]() {
        if (!m_worker) return;
        if (m_engineRunning) {
            QMetaObject::invokeMethod(m_worker, &EngineWorker::stop, Qt::QueuedConnection);
        } else {
            QMetaObject::invokeMethod(m_worker, &EngineWorker::start, Qt::QueuedConnection);
        }
    });
    connect(m_trayTgToggleAction, &QAction::triggered, this, [this]() {
        if (!m_telegramPage) return;
        m_telegramPage->setEnabledByUser(!m_tgRunning);
    });
    connect(m_trayAutoStartAction, &QAction::toggled, this, &MainWindow::onAutoStartToggled);
    connect(m_trayCloseToTrayAction, &QAction::toggled, this, &MainWindow::onCloseToTrayToggled);
    connect(m_trayQuitAction, &QAction::triggered, this, &MainWindow::onQuitRequested);
    connect(m_trayIcon, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
        if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
            showNormal();
            activateWindow();
            raise();
        }
    });

    m_trayIcon->setContextMenu(menu);
    m_trayIcon->show();
    updateTrayIcon();
}

void MainWindow::updateTrayIcon() {
    if (!m_trayIcon) return;
    const bool anyActive = m_engineRunning || m_tgRunning;
    m_trayIcon->setIcon(makeTrayStatusIcon(anyActive));
    m_trayIcon->setToolTip(QString("BypassDPI — %1 | Telegram: %2")
        .arg(m_engineRunning ? L("Защита ВКЛ", "Bypass ON") : L("Защита ВЫКЛ", "Bypass OFF"))
        .arg(m_tgRunning ? L("ВКЛ", "ON") : L("ВЫКЛ", "OFF")));
    if (m_trayShowAction) {
        m_trayShowAction->setText(L("Показать / Скрыть окно", "Show / Hide window"));
    }
    if (m_trayToggleAction) {
        m_trayToggleAction->setText(m_engineRunning
            ? L("Выключить обход сайтов", "Disable site bypass")
            : L("Включить обход сайтов", "Enable site bypass"));
    }
    if (m_trayTgToggleAction) {
        m_trayTgToggleAction->setText(m_tgRunning
            ? L("Выключить обход Telegram", "Disable Telegram bypass")
            : L("Включить обход Telegram", "Enable Telegram bypass"));
    }
    if (m_trayAutoStartAction) {
        m_trayAutoStartAction->setText(L("Запускать с Windows (в трее)", "Start with Windows (in tray)"));
    }
    if (m_trayCloseToTrayAction) {
        m_trayCloseToTrayAction->setText(L("Сворачивать в трей при закрытии", "Minimize to tray on close"));
    }
    if (m_trayQuitAction) {
        m_trayQuitAction->setText(L("Выход", "Quit"));
    }
}

void MainWindow::onTrayClicked() {
    if (!m_trayIcon || !m_trayIcon->isVisible()) {
        showMinimized();
        return;
    }
    hide();
    m_trayIcon->showMessage(
        "BypassDPI",
        (m_engineRunning || m_tgRunning)
            ? L("Свёрнуто в трей — защита и Telegram продолжают работать в фоне.",
                "Minimized to tray — protection and Telegram bypass keep running in the background.")
            : L("Свёрнуто в трей. Нажми на иконку, чтобы вернуть окно.",
                "Minimized to tray. Click the tray icon to restore the window."),
        QSystemTrayIcon::Information,
        2500
    );
}
