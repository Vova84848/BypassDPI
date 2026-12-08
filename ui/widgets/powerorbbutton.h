#ifndef POWERORBBUTTON_H
#define POWERORBBUTTON_H

#include <QAbstractButton>
#include <QColor>
#include <QPropertyAnimation>

class PowerOrbButton : public QAbstractButton {
    Q_OBJECT
    Q_PROPERTY(qreal progress READ progress WRITE setProgress)
    Q_PROPERTY(qreal pulse READ pulse WRITE setPulse)
    Q_PROPERTY(qreal hover READ hover WRITE setHover)

public:
    explicit PowerOrbButton(QWidget *parent = nullptr, int diameter = 152);

    void setActive(bool active);
    bool isActive() const { return m_active; }

    qreal progress() const { return m_progress; }
    void setProgress(qreal v);

    qreal pulse() const { return m_pulse; }
    void setPulse(qreal v);

    qreal hover() const { return m_hover; }
    void setHover(qreal v);

protected:
    void paintEvent(QPaintEvent *event) override;
    void enterEvent(QEnterEvent *event) override;
    void leaveEvent(QEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;

private:
    int m_diameter = 152;
    bool m_active = false;
    bool m_pressed = false;
    qreal m_progress = 0.0;
    qreal m_pulse = 0.0;
    qreal m_hover = 0.0;

    QPropertyAnimation *m_stateAnim = nullptr;
    QPropertyAnimation *m_pulseAnim = nullptr;
    QPropertyAnimation *m_hoverAnim = nullptr;
};

#endif // POWERORBBUTTON_H
