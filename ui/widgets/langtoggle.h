#ifndef LANGTOGGLE_H
#define LANGTOGGLE_H

#include <QWidget>
#include <QPropertyAnimation>

class LangToggle : public QWidget {
    Q_OBJECT
    Q_PROPERTY(qreal knobPos READ knobPos WRITE setKnobPos)

public:
    explicit LangToggle(QWidget *parent = nullptr);

    qreal knobPos() const { return m_knobPos; }
    void setKnobPos(qreal pos);

    void setRussian(bool russian, bool animate = true);
    bool isRussian() const { return m_russian; }

signals:
    void toggled(bool russian);

protected:
    void paintEvent(QPaintEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;

private:
    bool m_russian = true;
    qreal m_knobPos = 1.0; // 0.0 = EN (слева), 1.0 = RU (справа)
    QPropertyAnimation *m_anim = nullptr;
};

#endif // LANGTOGGLE_H
