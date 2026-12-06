#ifndef LOGSPAGE_H
#define LOGSPAGE_H

#include <QWidget>
#include <QTextEdit>
#include <QPushButton>
#include <QLabel>

class EngineWorker;

class LogsPage : public QWidget {
    Q_OBJECT

public:
    explicit LogsPage(QWidget *parent, EngineWorker *worker);

private slots:
    void onLogMessage(int level, QString message);
    void onClearClicked();
    void retranslateUi();

private:
    QWidget* buildCard(const QString &title, QWidget *content, QLabel **titleOut = nullptr);

    QLabel *m_cardTitle = nullptr;
    QPushButton *m_clearBtn = nullptr;
    QTextEdit *m_logView;
};

#endif // LOGSPAGE_H
