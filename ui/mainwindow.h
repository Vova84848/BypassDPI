#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QStackedWidget>
#include <QThread>
#include <QPoint>

class StatusIndicator;
class EngineWorker;
class QPushButton;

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

private:
    QWidget* buildSidebar();
    QWidget* buildTitleBar();

    QStackedWidget *m_pages;
    StatusIndicator *m_topBarIndicator;
    QWidget *m_titleBar;
    QPushButton *m_maxRestoreBtn;
    QPoint m_dragStartPos;
    bool m_dragging = false;

    QThread *m_workerThread;
    EngineWorker *m_worker;
};

#endif // MAINWINDOW_H
