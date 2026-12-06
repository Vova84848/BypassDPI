#include "mainwindow.h"
#include "i18n.h"
#include "pages/dashboardpage.h"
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
#include <QEvent>

#ifdef Q_OS_WIN
#include <windows.h>
#include <windowsx.h>
#endif

static const char *kStyleSheet = R"(
QMainWindow, QWidget#Root {
    background-color: #0A0D14;
}

QWidget#TitleBar {
    background-color: #0F131C;
    border-bottom: 1px solid rgba(255,255,255,0.06);
}

QLabel#AppTitle {
    color: #E8ECF1;
    font-size: 13px;
    font-weight: 600;
}

QPushButton#WinBtn {
    background: transparent;
    color: #8992A3;
    border: none;
    font-size: 14px;
    min-width: 44px;
    min-height: 32px;
}

QPushButton#WinBtn:hover {
    background-color: rgba(255,255,255,0.08);
    color: #FFFFFF;
}

QPushButton#CloseBtn {
    background: transparent;
    color: #8992A3;
    border: none;
    font-size: 14px;
    min-width: 44px;
    min-height: 32px;
}

QPushButton#CloseBtn:hover {
    background-color: #E81123;
    color: #FFFFFF;
}

QListWidget#Sidebar {
    background-color: #0F131C;
    border: none;
    outline: none;
    font-size: 13px;
    color: #6B7488;
    padding-top: 12px;
}

QListWidget#Sidebar::item {
    height: 42px;
    padding-left: 18px;
    margin: 2px 8px;
    border-radius: 8px;
}

QListWidget#Sidebar::item:hover {
    background-color: rgba(255,255,255,0.04);
    color: #C7CEDA;
}

QListWidget#Sidebar::item:selected {
    background-color: #1A2130;
    color: #FFFFFF;
}

QFrame#Card {
    background-color: #131824;
    border: 1px solid rgba(255, 255, 255, 0.05);
    border-radius: 14px;
}

QFrame#Card:hover {
    border: 1px solid rgba(59, 130, 246, 0.35);
}

QLabel#CardTitle {
    color: #6B7488;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 1.5px;
}

QLabel#StatRowLabel {
    color: #8992A3;
    font-size: 13px;
}

QLabel#StatRowValue {
    color: #F2F5F8;
    font-size: 17px;
    font-weight: 700;
}

QPushButton#ToggleButton {
    background-color: #1A2130;
    color: #C7CEDA;
    border: none;
    border-radius: 12px;
    font-size: 15px;
    font-weight: 600;
    padding: 15px;
}

QPushButton#ToggleButton:hover {
    background-color: #212A3D;
}

QPushButton#ToggleButton[enabled_state="true"] {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #00C266, stop:1 #39FF88);
    color: #06120A;
}

QPushButton#ToggleButton[enabled_state="true"]:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #14D677, stop:1 #4CFF96);
}
)";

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
    auto *dashPage = new DashboardPage(nullptr, m_worker);
    auto *autoTestPage = new AutoTestPage(nullptr, m_worker);
    auto *settingsPage = new SettingsPage(nullptr, m_worker);
    connect(dashPage, &DashboardPage::profileImported, settingsPage, &SettingsPage::reloadFromQSettings);

    m_pages->addWidget(dashPage);
    m_pages->addWidget(autoTestPage);
    m_pages->addWidget(buildStatisticsPage());
    m_pages->addWidget(new LogsPage(nullptr, m_worker));
    m_pages->addWidget(settingsPage);
    m_pages->addWidget(new DiagnosticsPage());
    m_pages->addWidget(buildAboutPage());

    contentRow->addWidget(m_pages, 1);
    rootOuterLayout->addLayout(contentRow, 1);

    setCentralWidget(root);

    connect(&I18n::instance(), &I18n::languageChanged, this, &MainWindow::retranslateUi);
    retranslateUi();
}

MainWindow::~MainWindow() {
    m_workerThread->quit();
    m_workerThread->wait();
    delete m_worker;
}

QWidget* MainWindow::buildTitleBar() {
    m_titleBar = new QWidget();
    m_titleBar->setObjectName("TitleBar");
    m_titleBar->setFixedHeight(40);
    m_titleBar->installEventFilter(this);

    auto *layout = new QHBoxLayout(m_titleBar);
    layout->setContentsMargins(16, 0, 0, 0);
    layout->setSpacing(10);

    auto *titleLabel = new QLabel("BypassDPI");
    titleLabel->setObjectName("AppTitle");
    layout->addWidget(titleLabel);

    m_topBarIndicator = new StatusIndicator(nullptr, 14);
    layout->addWidget(m_topBarIndicator);

    layout->addStretch();

    m_langToggle = new LangToggle();
    m_langToggle->setRussian(I18n::instance().isRussian(), false);
    m_langToggle->setToolTip("Переключить язык / Switch language (EN / RU)");
    connect(m_langToggle, &LangToggle::toggled, this, [](bool russian) {
        I18n::instance().setLanguage(russian ? AppLang::Russian : AppLang::English);
    });
    layout->addWidget(m_langToggle);
    layout->addSpacing(8);

    auto *minBtn = new QPushButton("—");
    minBtn->setObjectName("WinBtn");
    connect(minBtn, &QPushButton::clicked, this, &QMainWindow::showMinimized);
    layout->addWidget(minBtn);

    m_maxRestoreBtn = new QPushButton("▢");
    m_maxRestoreBtn->setObjectName("WinBtn");
    connect(m_maxRestoreBtn, &QPushButton::clicked, this, &MainWindow::onMaxRestoreClicked);
    layout->addWidget(m_maxRestoreBtn);

    auto *closeBtn = new QPushButton("✕");
    closeBtn->setObjectName("CloseBtn");
    connect(closeBtn, &QPushButton::clicked, this, &QMainWindow::close);
    layout->addWidget(closeBtn);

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

    auto *title = new QLabel("BypassDPI 2.0");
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

    if (m_sidebar) {
        const QStringList labels = {
            L("Главная", "Dashboard"),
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
        m_maxRestoreBtn->setText("▢");
    } else {
        showMaximized();
        m_maxRestoreBtn->setText("❐");
    }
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
                    m_maxRestoreBtn->setText("▢");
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
        const int borderWidth = 6;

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
    m_sidebar->setFixedWidth(220);
    m_sidebar->setIconSize(QSize(18, 18));

    for (int i = 0; i < 7; ++i) {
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
        ":/icons/dashboard.svg", ":/icons/profiles.svg", ":/icons/statistics.svg",
        ":/icons/logs.svg", ":/icons/settings.svg", ":/icons/profiles.svg", ":/icons/about.svg"
    };
    static const char *kIconsActive[] = {
        ":/icons/dashboard-active.svg", ":/icons/profiles-active.svg", ":/icons/statistics-active.svg",
        ":/icons/logs-active.svg", ":/icons/settings-active.svg", ":/icons/profiles-active.svg", ":/icons/about-active.svg"
    };

    for (int i = 0; i < m_sidebar->count(); ++i) {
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
}

void MainWindow::onDetailedStatsUpdated(quint64 processed, quint64 modified,
                                        quint64 bytes, quint64 quicBlocked) {
    if (m_statProcessed) m_statProcessed->setText(QString::number(processed));
    if (m_statModified) m_statModified->setText(QString::number(modified));
    if (m_statBytes) m_statBytes->setText(QString::number(bytes));
    if (m_statQuicBlocked) m_statQuicBlocked->setText(QString::number(quicBlocked));
}
