#include "langtoggle.h"
#include <QPainter>
#include <QMouseEvent>
#include <QFont>

LangToggle::LangToggle(QWidget *parent) : QWidget(parent) {
    setFixedSize(76, 26);
    setCursor(Qt::PointingHandCursor);

    m_anim = new QPropertyAnimation(this, "knobPos", this);
    m_anim->setDuration(180);
    m_anim->setEasingCurve(QEasingCurve::OutCubic);
}

void LangToggle::setKnobPos(qreal pos) {
    m_knobPos = pos;
    update();
}

void LangToggle::setRussian(bool russian, bool animate) {
    if (m_russian == russian) return;
    m_russian = russian;

    qreal target = russian ? 1.0 : 0.0;
    m_anim->stop();
    if (animate && isVisible()) {
        m_anim->setStartValue(m_knobPos);
        m_anim->setEndValue(target);
        m_anim->start();
    } else {
        m_knobPos = target;
        update();
    }
}

void LangToggle::mousePressEvent(QMouseEvent *event) {
    if (event->button() == Qt::LeftButton) {
        bool nextRussian = (event->position().x() >= width() / 2.0);
        if (nextRussian == m_russian) {
            nextRussian = !m_russian;
        }
        setRussian(nextRussian, true);
        emit toggled(m_russian);
        event->accept();
        return;
    }
    QWidget::mousePressEvent(event);
}

void LangToggle::paintEvent(QPaintEvent *) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    const QRectF outerRect(0.5, 0.5, width() - 1.0, height() - 1.0);
    const qreal outerRadius = outerRect.height() / 2.0;

    // Внешняя тёмная капсула с тонкой рамкой как на референсе
    p.setBrush(QColor("#11141B"));
    p.setPen(QPen(QColor("#282D37"), 1.0));
    p.drawRoundedRect(outerRect, outerRadius, outerRadius);

    // Скользящая таблетка активного языка
    const qreal pad = 2.5;
    const qreal knobW = (width() - pad * 2.0) / 2.0;
    const qreal knobH = height() - pad * 2.0;
    const qreal knobX = pad + m_knobPos * knobW;
    const QRectF knobRect(knobX, pad, knobW, knobH);

    p.setPen(Qt::NoPen);
    p.setBrush(QColor("#2A2E37"));
    p.drawRoundedRect(knobRect, knobH / 2.0, knobH / 2.0);

    // Текст EN слева и RU справа
    QFont f = font();
    f.setFamily("Segoe UI");
    f.setPixelSize(11);
    f.setWeight(QFont::Bold);
    p.setFont(f);

    const QRectF leftRect(pad, 0.0, knobW, height());
    const QRectF rightRect(pad + knobW, 0.0, knobW, height());

    p.setPen(m_russian ? QColor("#6E7687") : QColor("#FFFFFF"));
    p.drawText(leftRect, Qt::AlignCenter, "EN");

    p.setPen(m_russian ? QColor("#FFFFFF") : QColor("#6E7687"));
    p.drawText(rightRect, Qt::AlignCenter, "RU");
}
