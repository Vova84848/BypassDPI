#include "mainwindow.h"
#include "pages/dashboardpage.h"
#include "pages/settingspage.h"
#include "pages/autotestpage.h"
#include "pages/autotestpage.h"
#include "pages/logspage.h"
#include "pages/diagnosticspage.h"
#include "widgets/statusindicator.h"
#include "worker.h"
#include <QListWidget>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QFont>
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

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    setWindowTitle("BypassDPI");
    resize(1100, 700);
    setStyleSheet(kStyleSheet);

    setWindowFlags(Qt::Window | Qt::FramelessWindowHint);
    setMinimumSize(720, 480);

    QFont appFont("Segoe UI", 10);
    setFont(appFont);

    m_workerThread = new QThread(this);
    m_worker = new EngineWorker();
    m_worker->moveToThread(m_workerThread);
    connect(m_worker, &EngineWorker::stateChanged, this, &MainWindow::onGlobalStateChanged);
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

    // Порядок ДОЛЖЕН совпадать с порядком addItem() в buildSidebar()
    m_pages = new QStackedWidget(root);
    m_pages->addWidget(new DashboardPage(nullptr, m_worker));
    m_pages->addWidget(new AutoTestPage(nullptr, m_worker));
    m_pages->addWidget(new QLabel("Statistics (скоро)"));
    m_pages->addWidget(new LogsPage(nullptr, m_worker));
    m_pages->addWidget(new SettingsPage(nullptr, m_worker));
    m_pages->addWidget(new DiagnosticsPage());
    m_pages->addWidget(new QLabel("About (скоро)"));

    contentRow->addWidget(m_pages, 1);
    rootOuterLayout->addLayout(contentRow, 1);

    setCentralWidget(root);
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
        if (left)              { *result = HTLEFT; return true; }
        if (right)             { *result = HTRIGHT; return true; }
        if (top)                { *result = HTTOP; return true; }
        if (bottom)             { *result = HTBOTTOM; return true; }
    }

    return QMainWindow::nativeEvent(eventType, message, result);
}
#endif

QWidget* MainWindow::buildSidebar() {
    auto *list = new QListWidget();
    list->setObjectName("Sidebar");
    list->setFixedWidth(220);
    list->addItem("  Dashboard");
    list->addItem("  Auto Test");
    list->addItem("  Statistics");
    list->addItem("  Logs");
    list->addItem("  Settings");
    list->addItem("  Diagnostics");
    list->addItem("  About");
    list->setCurrentRow(0);

    connect(list, &QListWidget::currentRowChanged, this, &MainWindow::onNavChanged);
    return list;
}

void MainWindow::onNavChanged(int row) {
    m_pages->setCurrentIndex(row);
}

void MainWindow::onGlobalStateChanged(bool running) {
    m_topBarIndicator->setEnabled(running);
}
