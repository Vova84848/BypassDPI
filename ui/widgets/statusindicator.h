#ifndef STATUSINDICATOR_H
#define STATUSINDICATOR_H

#include <QWidget>
#include <QColor>
#include <QPropertyAnimation>

class StatusIndicator : public QWidget {
    Q_OBJECT
    Q_PROPERTY(QColor color READ color WRITE setColor)
    Q_PROPERTY(qreal glowOpacity READ glowOpacity WRITE setGlowOpacity)

public:
    explicit StatusIndicator(QWidget *parent = nullptr, int diameter = 60);

    void setEnabled(bool enabled);

    QColor color() const { return m_color; }
    void setColor(const QColor &c);

    qreal glowOpacity() const { return m_glowOpacity; }
    void setGlowOpacity(qreal v);

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    QColor m_color;
    qreal m_glowOpacity = 1.0;
    bool m_targetEnabled = false;
    int m_diameter;
    QPropertyAnimation *m_colorAnim;
    QPropertyAnimation *m_pulseAnim;
};

#endif // STATUSINDICATOR_H
