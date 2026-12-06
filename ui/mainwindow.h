#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QStackedWidget>
#include <QThread>
#include <QPoint>

class StatusIndicator;
class LangToggle;
class EngineWorker;
class QPushButton;
class QListWidget;
class QLabel;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;
#ifdef Q_OS_WIN
    bool nativeEvent(const QByteArray &eventType, void *message, qintptr *result) override;
#endif

private slots:
    void onNavChanged(int row);
    void onMaxRestoreClicked();
    void onGlobalStateChanged(bool running);
    void onDetailedStatsUpdated(quint64 processed, quint64 modified,
                                quint64 bytes, quint64 quicBlocked);
    void retranslateUi();

private:
    QWidget* buildSidebar();
    QWidget* buildTitleBar();
    QWidget* buildStatisticsPage();
    QWidget* buildAboutPage();
    void updateSidebarIcons(int activeRow);

    QStackedWidget *m_pages;
    QListWidget *m_sidebar = nullptr;
    StatusIndicator *m_topBarIndicator;
    QWidget *m_titleBar;
    LangToggle *m_langToggle = nullptr;
    QPushButton *m_maxRestoreBtn;
    QPoint m_dragStartPos;
    bool m_dragging = false;
    bool m_engineRunning = false;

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

    QThread *m_workerThread;
    EngineWorker *m_worker;
};

#endif // MAINWINDOW_H
