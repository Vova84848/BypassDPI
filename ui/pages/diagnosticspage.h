#ifndef DIAGNOSTICSPAGE_H
#define DIAGNOSTICSPAGE_H

#include <QWidget>
#include <QLabel>

class DiagnosticsPage : public QWidget {
    Q_OBJECT

public:
    explicit DiagnosticsPage(QWidget *parent = nullptr);

private slots:
    void runChecks();

private:
    QWidget* buildCard(const QString &title, QWidget *content);
    QWidget* buildCheckRow(const QString &label, QLabel **statusOut, QLabel **detailOut);

    QLabel *m_adminStatus;
    QLabel *m_adminDetail;
    QLabel *m_windivertStatus;
    QLabel *m_windivertDetail;
};

#endif // DIAGNOSTICSPAGE_H
