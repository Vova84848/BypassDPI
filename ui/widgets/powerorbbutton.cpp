#include "powerorbbutton.h"
#include <QPainter>
#include <QPainterPath>
#include <QRadialGradient>
#include <QLinearGradient>
#include <QMouseEvent>
#include <QEnterEvent>
#include <algorithm>

static QColor lerpColor(const QColor &a, const QColor &b, qreal t) {
    t = std::clamp(t, 0.0, 1.0);
    return QColor::fromRgbF(
        a.redF()   + (b.redF()   - a.redF())   * t,
        a.greenF() + (b.greenF() - a.greenF()) * t,
        a.blueF()  + (b.blueF()  - a.blueF())  * t,
        a.alphaF() + (b.alphaF() - a.alphaF()) * t
    );
}

PowerOrbButton::PowerOrbButton(QWidget *parent, int diameter)
    : QAbstractButton(parent), m_diameter(diameter)
{
    setFixedSize(m_diameter, m_diameter);
    setCursor(Qt::PointingHandCursor);
    setFocusPolicy(Qt::NoFocus);

    m_stateAnim = new QPropertyAnimation(this, "progress", this);
    m_stateAnim->setDuration(320);
    m_stateAnim->setEasingCurve(QEasingCurve::OutCubic);

    m_pulseAnim = new QPropertyAnimation(this, "pulse", this);
    m_pulseAnim->setDuration(2400);
    m_pulseAnim->setStartValue(0.0);
    m_pulseAnim->setKeyValueAt(0.5, 1.0);
    m_pulseAnim->setEndValue(0.0);
    m_pulseAnim->setEasingCurve(QEasingCurve::InOutSine);
    m_pulseAnim->setLoopCount(-1);

    m_hoverAnim = new QPropertyAnimation(this, "hover", this);
    m_hoverAnim->setDuration(180);
    m_hoverAnim->setEasingCurve(QEasingCurve::OutCubic);
}

void PowerOrbButton::setActive(bool active) {
    if (m_active == active) return;
    m_active = active;

    m_stateAnim->stop();
    m_stateAnim->setStartValue(m_progress);
    m_stateAnim->setEndValue(active ? 1.0 : 0.0);
    m_stateAnim->start();

    if (active) {
        if (m_pulseAnim->state() != QAbstractAnimation::Running) {
            m_pulseAnim->start();
        }
    } else {
        m_pulseAnim->stop();
        m_pulse = 0.0;
    }
    update();
}

void PowerOrbButton::setProgress(qreal v) {
    m_progress = v;
    update();
}

void PowerOrbButton::setPulse(qreal v) {
    m_pulse = v;
    update();
}

void PowerOrbButton::setHover(qreal v) {
    m_hover = v;
    update();
}

void PowerOrbButton::enterEvent(QEnterEvent *event) {
    QAbstractButton::enterEvent(event);
    m_hoverAnim->stop();
    m_hoverAnim->setStartValue(m_hover);
    m_hoverAnim->setEndValue(1.0);
    m_hoverAnim->start();
}

void PowerOrbButton::leaveEvent(QEvent *event) {
    QAbstractButton::leaveEvent(event);
    m_hoverAnim->stop();
    m_hoverAnim->setStartValue(m_hover);
    m_hoverAnim->setEndValue(0.0);
    m_hoverAnim->start();
}

void PowerOrbButton::mousePressEvent(QMouseEvent *event) {
    m_pressed = true;
    update();
    QAbstractButton::mousePressEvent(event);
}

void PowerOrbButton::mouseReleaseEvent(QMouseEvent *event) {
    m_pressed = false;
    update();
    QAbstractButton::mouseReleaseEvent(event);
}

void PowerOrbButton::paintEvent(QPaintEvent *) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);

    const QPointF c(width() / 2.0, height() / 2.0);
    const qreal scale = m_pressed ? 0.96 : 1.0;
    const qreal outerR = (m_diameter / 2.0) * 0.96;
    const qreal bodyR  = (m_diameter / 2.0) * 0.68 * scale;

    /* 1. Soft breathing outer aura */
    if (m_progress > 0.01 || m_hover > 0.01) {
        const qreal auraAlpha = 0.28 * m_progress * (0.75 + 0.25 * m_pulse)
                              + 0.08 * m_hover * (1.0 - m_progress);
        const qreal auraR = outerR * (0.94 + 0.06 * m_pulse);
        QColor auraColor = lerpColor(QColor(148, 163, 184), QColor(16, 185, 129), m_progress);
        auraColor.setAlphaF(std::clamp(auraAlpha, 0.0, 0.45));

        QRadialGradient aura(c, auraR);
        aura.setColorAt(0.35, auraColor);
        aura.setColorAt(1.0, Qt::transparent);
        p.setPen(Qt::NoPen);
        p.setBrush(aura);
        p.drawEllipse(c, auraR, auraR);
    }

    /* 2. Delicate outer glass halo ring */
    {
        const qreal haloR = bodyR + (m_diameter * 0.085);
        QColor ringColor = lerpColor(QColor(255, 255, 255, 18), QColor(52, 211, 153, 85), m_progress);
        p.setPen(QPen(ringColor, 1.25));
        p.setBrush(Qt::NoBrush);
        p.drawEllipse(c, haloR, haloR);
    }

    /* 3. Main circular glass orb */
    {
        QColor topOff(30, 37, 52);
        QColor botOff(19, 24, 35);
        QColor topHover(38, 47, 66);
        QColor botHover(24, 31, 45);
        QColor topOn(14, 62, 49);
        QColor botOn(9, 36, 30);

        QColor topIdle = lerpColor(topOff, topHover, m_hover);
        QColor botIdle = lerpColor(botOff, botHover, m_hover);
        QColor topCol = lerpColor(topIdle, topOn, m_progress);
        QColor botCol = lerpColor(botIdle, botOn, m_progress);

        QLinearGradient bodyGrad(c.x(), c.y() - bodyR, c.x(), c.y() + bodyR);
        bodyGrad.setColorAt(0.0, topCol);
        bodyGrad.setColorAt(1.0, botCol);

        QColor borderCol = lerpColor(
            lerpColor(QColor(255, 255, 255, 28), QColor(255, 255, 255, 58), m_hover),
            QColor(52, 211, 153, 220),
            m_progress
        );

        p.setPen(QPen(borderCol, 2.0));
        p.setBrush(bodyGrad);
        p.drawEllipse(c, bodyR, bodyR);
    }

    /* 4. Subtle top inner specular highlight */
    {
        QLinearGradient spec(c.x(), c.y() - bodyR, c.x(), c.y());
        spec.setColorAt(0.0, QColor(255, 255, 255, m_active ? 32 : 20));
        spec.setColorAt(1.0, Qt::transparent);
        p.setPen(Qt::NoPen);
        p.setBrush(spec);
        p.drawEllipse(QPointF(c.x(), c.y() - bodyR * 0.25), bodyR * 0.72, bodyR * 0.52);
    }

    /* 5. Crisp geometric Power symbol */
    {
        const qreal iconR = bodyR * 0.36;
        const qreal strokeW = std::max(2.6, m_diameter * 0.028);
        QColor iconCol = lerpColor(
            lerpColor(QColor("#94A3B8"), QColor("#F1F5F9"), m_hover),
            QColor("#34D399"),
            m_progress
        );
        if (!isEnabled()) {
            iconCol.setAlphaF(0.45);
        }

        QPen pen(iconCol, strokeW, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
        p.setPen(pen);
        p.setBrush(Qt::NoBrush);

        /* 270-degree open circle at top (gap from 50 deg to 130 deg) */
        QRectF arcRect(c.x() - iconR, c.y() - iconR, iconR * 2.0, iconR * 2.0);
        p.drawArc(arcRect, 130 * 16, 280 * 16);

        /* Vertical power stem */
        p.drawLine(QPointF(c.x(), c.y() - iconR * 1.18),
                   QPointF(c.x(), c.y() - iconR * 0.12));
    }
}
