#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QStackedWidget>
#include <QThread>
#include <QPoint>

class StatusIndicator;
class LangToggle;
class EngineWorker;
class DashboardPage;
class TelegramPage;
class AutoTestPage;
class QPushButton;
class QListWidget;
class QLabel;
class QSystemTrayIcon;
class QAction;
class QCloseEvent;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

    void startMinimizedToTray();

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;
    void closeEvent(QCloseEvent *event) override;
#ifdef Q_OS_WIN
    bool nativeEvent(const QByteArray &eventType, void *message, qintptr *result) override;
#endif

private slots:
    void onNavChanged(int row);
    void onMaxRestoreClicked();
    void onModeToggled();
    void onTrayClicked();
    void onAutoStartToggled(bool enabled);
    void onCloseToTrayToggled(bool enabled);
    void onQuitRequested();
    void onGlobalStateChanged(bool running);
    void onTelegramStateChanged(bool running);
    void onDetailedStatsUpdated(quint64 processed, quint64 modified,
                                quint64 bytes, quint64 quicBlocked);
    void retranslateUi();

private:
    QWidget* buildSidebar();
    QWidget* buildTitleBar();
    QWidget* buildStatisticsPage();
    QWidget* buildAboutPage();
    void setupTrayIcon();
    void updateTrayIcon();
    void applyUiMode(bool proMode);
    void updateSidebarIcons(int activeRow);
    static bool setWindowsAutostart(bool enable);
    static QIcon makeTrayStatusIcon(bool running);
    static QString formatBytes(quint64 bytes);

    QStackedWidget *m_pages;
    QListWidget *m_sidebar = nullptr;
    StatusIndicator *m_topBarIndicator;
    QWidget *m_titleBar;
    LangToggle *m_langToggle = nullptr;
    QPushButton *m_modeBtn = nullptr;
    QPushButton *m_trayBtn = nullptr;
    QPushButton *m_maxRestoreBtn;
    QSystemTrayIcon *m_trayIcon = nullptr;
    QAction *m_trayShowAction = nullptr;
    QAction *m_trayToggleAction = nullptr;
    QAction *m_trayTgToggleAction = nullptr;
    QAction *m_trayAutoStartAction = nullptr;
    QAction *m_trayCloseToTrayAction = nullptr;
    QAction *m_trayQuitAction = nullptr;
    QPoint m_dragStartPos;
    bool m_dragging = false;
    bool m_engineRunning = false;
    bool m_tgRunning = false;
    bool m_proMode = false;
    bool m_autoStartEnabled = false;
    bool m_closeToTray = true;
    bool m_trayHintShown = false;
    bool m_quitting = false;

    QLabel *m_statCardTitle = nullptr;
    QLabel *m_statStateLbl = nullptr;
    QLabel *m_statProcessedLbl = nullptr;
    QLabel *m_statModifiedLbl = nullptr;
    QLabel *m_statBytesLbl = nullptr;
    QLabel *m_statQuicLbl = nullptr;

    QLabel *m_statState = nullptr;
    QLabel *m_statProcessed = nullptr;
    QLabel *m_statModified = nullptr;
    QLabel *m_statBytes = nullptr;
    QLabel *m_statQuicBlocked = nullptr;

    QLabel *m_aboutCardTitle = nullptr;
    QLabel *m_aboutDesc = nullptr;
    QLabel *m_aboutFeatures = nullptr;

    DashboardPage *m_dashPage = nullptr;
    TelegramPage *m_telegramPage = nullptr;
    AutoTestPage *m_autoTestPage = nullptr;
    QThread *m_workerThread;
    EngineWorker *m_worker;
};

#endif // MAINWINDOW_H
