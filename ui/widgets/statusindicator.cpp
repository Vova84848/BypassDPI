#include "statusindicator.h"
#include <QPainter>
#include <QRadialGradient>

StatusIndicator::StatusIndicator(QWidget *parent, int diameter)
    : QWidget(parent), m_color(QColor("#FF3B30")), m_diameter(diameter)
{
    setFixedSize(m_diameter, m_diameter);

    m_colorAnim = new QPropertyAnimation(this, "color", this);
    m_colorAnim->setDuration(350);

    m_pulseAnim = new QPropertyAnimation(this, "glowOpacity", this);
    m_pulseAnim->setDuration(1400);
    m_pulseAnim->setStartValue(1.0);
    m_pulseAnim->setKeyValueAt(0.5, 0.8);
    m_pulseAnim->setEndValue(1.0);
    m_pulseAnim->setLoopCount(-1);

    connect(m_colorAnim, &QPropertyAnimation::finished, this, [this]() {
        if (m_targetEnabled) {
            m_pulseAnim->start();
        }
    });
}

void StatusIndicator::setEnabled(bool enabled) {
    m_targetEnabled = enabled;
    m_colorAnim->stop();
    m_pulseAnim->stop();

    if (enabled) {
        m_colorAnim->setKeyValues({
            {0.0, QColor("#FF3B30")},
            {0.5, QColor("#FFD400")},
            {1.0, QColor("#39FF88")}
        });
        m_colorAnim->start();
    } else {
        m_colorAnim->setStartValue(m_color);
        m_colorAnim->setEndValue(QColor("#FF3B30"));
        m_colorAnim->start();
        setGlowOpacity(1.0);
    }
}

void StatusIndicator::setColor(const QColor &c) {
    m_color = c;
    update();
}

void StatusIndicator::setGlowOpacity(qreal v) {
    m_glowOpacity = v;
    update();
}

void StatusIndicator::paintEvent(QPaintEvent *) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    QPointF center(width() / 2.0, height() / 2.0);
    qreal radius = (m_diameter / 2.0) * 0.55;
    qreal glowRadius = radius + (m_diameter * 0.13);

    QColor glowColor = m_color;
    glowColor.setAlphaF(0.35 * m_glowOpacity);
    QRadialGradient glow(center, glowRadius);
    glow.setColorAt(0.0, glowColor);
    glow.setColorAt(1.0, Qt::transparent);
    p.setBrush(glow);
    p.setPen(Qt::NoPen);
    p.drawEllipse(center, glowRadius, glowRadius);

    p.setBrush(m_color);
    p.drawEllipse(center, radius, radius);
}
