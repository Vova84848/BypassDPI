#include "diagnosticspage.h"
#include "engine.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QPushButton>

DiagnosticsPage::DiagnosticsPage(QWidget *parent) : QWidget(parent) {
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(28, 24, 28, 24);
    outer->setSpacing(16);

    auto *checksContent = new QWidget();
    auto *checksLayout = new QVBoxLayout(checksContent);
    checksLayout->setSpacing(18);

    checksLayout->addWidget(buildCheckRow("Administrator Rights", &m_adminStatus, &m_adminDetail));
    checksLayout->addWidget(buildCheckRow("WinDivert Driver", &m_windivertStatus, &m_windivertDetail));
    checksLayout->addStretch();

    outer->addWidget(buildCard("System Diagnostics", checksContent), 1);

    auto *rerunBtn = new QPushButton("Re-run Diagnostics");
    rerunBtn->setObjectName("ToggleButton");
    rerunBtn->setMinimumHeight(48);
    rerunBtn->setCursor(Qt::PointingHandCursor);
    connect(rerunBtn, &QPushButton::clicked, this, &DiagnosticsPage::runChecks);
    outer->addWidget(rerunBtn);

    runChecks();
}

QWidget* DiagnosticsPage::buildCheckRow(const QString &label, QLabel **statusOut, QLabel **detailOut) {
    auto *frame = new QFrame();
    frame->setStyleSheet(
        "QFrame { background-color:#0D111A; border-radius:10px; }"
    );

    auto *layout = new QVBoxLayout(frame);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(6);

    auto *topRow = new QHBoxLayout();
    auto *nameLabel = new QLabel(label);
    nameLabel->setStyleSheet("color:#E8ECF1; font-size:14px; font-weight:600;");
    topRow->addWidget(nameLabel);
    topRow->addStretch();

    auto *statusLabel = new QLabel("Checking...");
    statusLabel->setStyleSheet("color:#8992A3; font-size:13px; font-weight:700;");
    topRow->addWidget(statusLabel);
    layout->addLayout(topRow);

    auto *detailLabel = new QLabel("");
    detailLabel->setWordWrap(true);
    detailLabel->setStyleSheet("color:#6B7488; font-size:11px;");
    layout->addWidget(detailLabel);

    *statusOut = statusLabel;
    *detailOut = detailLabel;

    return frame;
}

QWidget* DiagnosticsPage::buildCard(const QString &title, QWidget *content) {
    auto *card = new QFrame();
    card->setObjectName("Card");

    auto *shadow = new QGraphicsDropShadowEffect(card);
    shadow->setBlurRadius(18);
    shadow->setColor(QColor(0, 0, 0, 100));
    shadow->setOffset(0, 3);
    card->setGraphicsEffect(shadow);

    auto *layout = new QVBoxLayout(card);
    layout->setContentsMargins(20, 18, 20, 18);
    layout->setSpacing(14);

    if (!title.isEmpty()) {
        auto *titleLabel = new QLabel(title.toUpper());
        titleLabel->setObjectName("CardTitle");
        layout->addWidget(titleLabel);
    }
    layout->addWidget(content);

    return card;
}

void DiagnosticsPage::runChecks() {
    diagnostics_result_t result;
    engine_run_diagnostics(&result);

    if (result.is_admin) {
        m_adminStatus->setText("OK");
        m_adminStatus->setStyleSheet("color:#39FF88; font-size:13px; font-weight:700;");
        m_adminDetail->setText("Программа запущена с правами администратора.");
    } else {
        m_adminStatus->setText("FAILED");
        m_adminStatus->setStyleSheet("color:#FF5C5C; font-size:13px; font-weight:700;");
        m_adminDetail->setText(
            "Нет прав администратора. WinDivert требует их для перехвата "
            "трафика — запусти BypassDPI.exe от имени администратора."
        );
    }

    if (result.windivert_ok) {
        m_windivertStatus->setText("OK");
        m_windivertStatus->setStyleSheet("color:#39FF88; font-size:13px; font-weight:700;");
        m_windivertDetail->setText("Драйвер WinDivert доступен и может быть открыт.");
    } else {
        m_windivertStatus->setText("FAILED");
        m_windivertStatus->setStyleSheet("color:#FF5C5C; font-size:13px; font-weight:700;");

        QString hint;
        switch (result.windivert_error_code) {
            case 5:   hint = "Отказано в доступе — проверь права администратора."; break;
            case 740: hint = "Требуется повышение прав (запусти от администратора)."; break;
            case 577: hint = "Проблема с цифровой подписью драйвера WinDivert64.sys."; break;
            case 2:   hint = "Файл драйвера не найден рядом с exe."; break;
            default:  hint = QString("Код ошибки Windows: %1").arg(result.windivert_error_code); break;
        }
        m_windivertDetail->setText(hint);
    }
}
