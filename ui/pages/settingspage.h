#ifndef SETTINGSPAGE_H
#define SETTINGSPAGE_H

#include <QWidget>
#include <QSpinBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QLabel>

class EngineWorker;

class SettingsPage : public QWidget {
    Q_OBJECT

public:
    explicit SettingsPage(QWidget *parent, EngineWorker *worker);

signals:
    void requestApplySettings(int fakeTtl, int repeats, int fragmentCount, QString hostlist);

private slots:
    void onSaveClicked();
    void onResetClicked();

private:
    QWidget* buildCard(const QString &title, QWidget *content);
    void loadFromQSettings();
    void saveToQSettings();
    void applyDefaults();

    QSpinBox *m_fakeTtlSpin;
    QSpinBox *m_repeatsSpin;
    QSpinBox *m_fragmentCountSpin;
    QPlainTextEdit *m_hostlistEdit;
    QLabel *m_statusLabel;

    EngineWorker *m_worker;
};

#endif // SETTINGSPAGE_H
