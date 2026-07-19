#ifndef LOGSPAGE_H
#define LOGSPAGE_H

#include <QWidget>
#include <QTextEdit>

class EngineWorker;

class LogsPage : public QWidget {
    Q_OBJECT

public:
    explicit LogsPage(QWidget *parent, EngineWorker *worker);

private slots:
    void onLogMessage(int level, QString message);
    void onClearClicked();

private:
    QWidget* buildCard(const QString &title, QWidget *content);

    QTextEdit *m_logView;
};

#endif // LOGSPAGE_H
