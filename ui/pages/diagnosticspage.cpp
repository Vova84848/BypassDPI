#include "diagnosticspage.h"
#include "../i18n.h"
#include "engine.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QPushButton>
#include <QMetaObject>
#include <QFile>
#include <QTextStream>

Q_DECLARE_METATYPE(DiagnosticsSnapshot)

DiagnosticsPage::DiagnosticsPage(QWidget *parent) : QWidget(parent) {
    qRegisterMetaType<DiagnosticsSnapshot>("DiagnosticsSnapshot");

    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(28, 24, 28, 24);
    outer->setSpacing(16);

    auto *checksContent = new QWidget();
    auto *checksLayout = new QVBoxLayout(checksContent);
    checksLayout->setSpacing(18);

    checksLayout->addWidget(buildCheckRow(&m_adminName, &m_adminStatus, &m_adminDetail));
    checksLayout->addWidget(buildCheckRow(&m_windivertName, &m_windivertStatus, &m_windivertDetail));
    checksLayout->addWidget(buildCheckRow(&m_dnsName, &m_dnsStatus, &m_dnsDetail));
    checksLayout->addWidget(buildCheckRow(&m_hostsName, &m_hostsStatus, &m_hostsDetail));
    checksLayout->addStretch();

    outer->addWidget(buildCard("DIAGNOSTICS", checksContent, &m_cardTitle), 1);

    m_rerunBtn = new QPushButton();
    m_rerunBtn->setObjectName("ToggleButton");
    m_rerunBtn->setMinimumHeight(48);
    m_rerunBtn->setCursor(Qt::PointingHandCursor);
    connect(m_rerunBtn, &QPushButton::clicked, this, &DiagnosticsPage::runChecks);
    outer->addWidget(m_rerunBtn);

    connect(&I18n::instance(), &I18n::languageChanged, this, &DiagnosticsPage::retranslateUi);

    retranslateUi();
    runChecks();
}

DiagnosticsPage::~DiagnosticsPage() {
    /* Не блокируем GUI-поток на 10–40с во время DNS-таймаутов: поток сам завершится и освободит себя */
    m_alive->store(false);
}

void DiagnosticsPage::retranslateUi() {
    if (m_cardTitle) m_cardTitle->setText(L("СИСТЕМНАЯ ДИАГНОСТИКА", "SYSTEM DIAGNOSTICS"));
    if (m_adminName) m_adminName->setText(L("Права администратора", "Administrator Rights"));
    if (m_windivertName) m_windivertName->setText(L("Драйвер WinDivert", "WinDivert Driver"));
    if (m_dnsName) m_dnsName->setText(L("Системный DNS (Discord Desktop / YouTube)", "System DNS (Discord Desktop / YouTube)"));
    if (m_hostsName) m_hostsName->setText(L("Файл hosts (конфликты YouTube / Discord)", "Windows hosts file (YouTube / Discord conflicts)"));
    if (m_rerunBtn) m_rerunBtn->setText(L("Повторить проверку", "Re-run Diagnostics"));
    renderSnapshot();
}

QWidget* DiagnosticsPage::buildCheckRow(QLabel **nameOut, QLabel **statusOut, QLabel **detailOut) {
    auto *frame = new QFrame();
    frame->setStyleSheet(
        "QFrame { background-color:#0D111A; border-radius:10px; }"
    );

    auto *layout = new QVBoxLayout(frame);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(6);

    auto *topRow = new QHBoxLayout();
    auto *nameLabel = new QLabel();
    nameLabel->setStyleSheet("color:#E8ECF1; font-size:14px; font-weight:600;");
    topRow->addWidget(nameLabel);
    topRow->addStretch();

    auto *statusLabel = new QLabel("...");
    statusLabel->setStyleSheet("color:#8992A3; font-size:13px; font-weight:700;");
    topRow->addWidget(statusLabel);
    layout->addLayout(topRow);

    auto *detailLabel = new QLabel("");
    detailLabel->setWordWrap(true);
    detailLabel->setStyleSheet("color:#6B7488; font-size:11px;");
    layout->addWidget(detailLabel);

    *nameOut = nameLabel;
    *statusOut = statusLabel;
    *detailOut = detailLabel;

    return frame;
}

QWidget* DiagnosticsPage::buildCard(const QString &title, QWidget *content, QLabel **titleOut) {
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
        if (titleOut) *titleOut = titleLabel;
    }
    layout->addWidget(content);

    return card;
}

void DiagnosticsPage::runChecks() {
    if (m_checking) return;

    m_checking = true;
    m_rerunBtn->setEnabled(false);

    const QString checkingText = L("Проверка...", "Checking...");
    m_adminStatus->setText(checkingText);
    m_adminStatus->setStyleSheet("color:#8992A3; font-size:13px; font-weight:700;");
    m_windivertStatus->setText(checkingText);
    m_windivertStatus->setStyleSheet("color:#8992A3; font-size:13px; font-weight:700;");
    m_dnsStatus->setText(checkingText);
    m_dnsStatus->setStyleSheet("color:#8992A3; font-size:13px; font-weight:700;");
    m_dnsDetail->setText(L("Выполняется проверка системного DNS...", "Checking system DNS..."));
    if (m_hostsStatus) {
        m_hostsStatus->setText(checkingText);
        m_hostsStatus->setStyleSheet("color:#8992A3; font-size:13px; font-weight:700;");
    }
    if (m_hostsDetail) {
        m_hostsDetail->setText(L("Проверка C:\\Windows\\System32\\drivers\\etc\\hosts...", "Checking Windows hosts file..."));
    }

    QPointer<DiagnosticsPage> self(this);
    auto alive = m_alive;

    QThread *thread = QThread::create([self, alive]() {
        if (!alive->load()) return;

        DiagnosticsSnapshot snap;
        snap.hasData = true;

        diagnostics_result_t result;
        engine_run_diagnostics(&result);
        snap.isAdmin = result.is_admin;
        snap.windivertOk = result.windivert_ok;
        snap.windivertErrorCode = result.windivert_error_code;

        const char *hosts[] = { "discord.com", "gateway.discord.gg", "updates.discord.com", "www.youtube.com" };
        QStringList lines;
        for (const char *h : hosts) {
            if (!alive->load()) return;
            char ip[64] = {0};
            if (engine_resolve_host_ipv4(h, ip, sizeof(ip))) {
                QString ipStr = QString::fromLatin1(ip);
                bool fakeLocal = (ipStr == "0.0.0.0" || ipStr.startsWith("127.") ||
                                  ipStr.startsWith("10.") || ipStr.startsWith("192.168.") ||
                                  ipStr.startsWith("198.18.") || ipStr.startsWith("198.19."));
                if (!fakeLocal && ipStr.startsWith("172.")) {
                    const QStringList octs = ipStr.split('.');
                    if (octs.size() == 4) {
                        int second = octs[1].toInt();
                        if (second >= 16 && second <= 31) fakeLocal = true;
                    }
                }
                if (fakeLocal) snap.dnsSuspicious = true;
                lines << QString("%1 -> %2").arg(h, ipStr);
            } else {
                snap.dnsSuspicious = true;
                lines << QString("%1 -> FAILED").arg(h);
            }
        }
        snap.dnsSummary = lines.join("  |  ");

        /* Проверка C:\Windows\System32\drivers\etc\hosts на старые конфликтующие записи */
        QFile hostsFile("C:/Windows/System32/drivers/etc/hosts");
        if (hostsFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
            static const QStringList watched = {
                "youtube.com", "googlevideo.com", "ytimg.com", "discord.com", "discordapp.com"
            };
            QTextStream in(&hostsFile);
            while (!in.atEnd()) {
                QString line = in.readLine().trimmed();
                if (line.isEmpty() || line.startsWith('#')) continue;
                int hash = line.indexOf('#');
                if (hash >= 0) line = line.left(hash).trimmed();
                const QString lower = line.toLower();
                for (const QString &w : watched) {
                    if (lower.contains(w)) {
                        snap.hostsSuspicious = true;
                        if (snap.hostsConflicts.size() < 5) {
                            snap.hostsConflicts << line;
                        }
                        break;
                    }
                }
            }
        }

        if (!alive->load()) return;
        if (auto *target = self.data()) {
            QMetaObject::invokeMethod(target, [self, snap]() {
                if (self) {
                    self->onChecksFinished(snap);
                }
            }, Qt::QueuedConnection);
        }
    });
    connect(thread, &QThread::finished, thread, &QObject::deleteLater);
    m_workerThread = thread;
    thread->start();
}

void DiagnosticsPage::onChecksFinished(DiagnosticsSnapshot snapshot) {
    m_snapshot = snapshot;
    m_checking = false;
    m_rerunBtn->setEnabled(true);
    renderSnapshot();
}

void DiagnosticsPage::renderSnapshot() {
    if (!m_snapshot.hasData || m_checking) return;

    if (m_snapshot.isAdmin) {
        m_adminStatus->setText("OK");
        m_adminStatus->setStyleSheet("color:#39FF88; font-size:13px; font-weight:700;");
        m_adminDetail->setText(L("Программа запущена с правами администратора.",
                                 "Running with administrator privileges."));
    } else {
        m_adminStatus->setText(L("ОШИБКА", "FAILED"));
        m_adminStatus->setStyleSheet("color:#FF5C5C; font-size:13px; font-weight:700;");
        m_adminDetail->setText(L(
            "Нет прав администратора. WinDivert требует их для перехвата трафика — запусти BypassDPI.exe от имени администратора.",
            "Missing administrator rights. WinDivert requires elevation — run BypassDPI.exe as Administrator."
        ));
    }

    if (m_snapshot.windivertOk) {
        m_windivertStatus->setText("OK");
        m_windivertStatus->setStyleSheet("color:#39FF88; font-size:13px; font-weight:700;");
        m_windivertDetail->setText(L("Драйвер WinDivert доступен и может быть открыт.",
                                     "WinDivert driver is available and can be opened."));
    } else {
        m_windivertStatus->setText(L("ОШИБКА", "FAILED"));
        m_windivertStatus->setStyleSheet("color:#FF5C5C; font-size:13px; font-weight:700;");

        QString hint;
        switch (m_snapshot.windivertErrorCode) {
            case 5:   hint = L("Отказано в доступе — проверь права администратора.", "Access denied — check administrator rights."); break;
            case 740: hint = L("Требуется повышение прав (запусти от администратора).", "Elevation required (run as Administrator)."); break;
            case 577: hint = L("Проблема с цифровой подписью драйвера WinDivert64.sys.", "Driver signature issue with WinDivert64.sys."); break;
            case 2:   hint = L("Файл драйвера не найден рядом с exe.", "Driver file not found next to the executable."); break;
            default:  hint = L("Код ошибки Windows: %1", "Windows error code: %1").arg(m_snapshot.windivertErrorCode); break;
        }
        m_windivertDetail->setText(hint);
    }

    if (!m_snapshot.dnsSuspicious) {
        m_dnsStatus->setText("OK");
        m_dnsStatus->setStyleSheet("color:#39FF88; font-size:13px; font-weight:700;");
        m_dnsDetail->setText(
            m_snapshot.dnsSummary + "\n" + L(
                "Если Discord Web работает, а Discord Desktop висит на логотипе — проверь, что в Windows "
                "включён DoH (1.1.1.1 / 8.8.8.8), и попробуй включить «Обходить все домены» на Главной.",
                "If Discord Web works while Discord Desktop hangs on loading, make sure DoH (1.1.1.1 / 8.8.8.8) "
                "is enabled in Windows and try enabling «Bypass all domains» on Dashboard."
            )
        );
    } else {
        m_dnsStatus->setText(L("ВНИМАНИЕ", "WARNING"));
        m_dnsStatus->setStyleSheet("color:#FFD400; font-size:13px; font-weight:700;");
        m_dnsDetail->setText(
            m_snapshot.dnsSummary + "\n" + L(
                "Системный DNS вернул ошибку или локальную заглушку! Включи DNS поверх HTTPS (1.1.1.1 или 8.8.8.8) "
                "в браузере и параметрах сети Windows. При раздаче с телефона также попробуй отключить IPv6 в свойствах Wi-Fi.",
                "System DNS returned an error or sinkhole IP! Enable DNS-over-HTTPS (1.1.1.1 / 8.8.8.8) in browser "
                "and Windows network settings. On mobile hotspot, try disabling IPv6 on the Wi-Fi adapter as well."
            )
        );
    }

    if (m_hostsStatus && m_hostsDetail) {
        if (!m_snapshot.hostsSuspicious) {
            m_hostsStatus->setText("OK");
            m_hostsStatus->setStyleSheet("color:#39FF88; font-size:13px; font-weight:700;");
            m_hostsDetail->setText(L(
                "Конфликтующих записей для YouTube / Discord в файле hosts не найдено.",
                "No conflicting YouTube / Discord entries found in the Windows hosts file."
            ));
        } else {
            m_hostsStatus->setText(L("ВНИМАНИЕ", "WARNING"));
            m_hostsStatus->setStyleSheet("color:#FFD400; font-size:13px; font-weight:700;");
            m_hostsDetail->setText(
                L("Найдены записи в C:\\Windows\\System32\\drivers\\etc\\hosts, которые могут ломать YouTube/Discord:\n",
                  "Found entries in C:\\Windows\\System32\\drivers\\etc\\hosts that may break YouTube/Discord:\n")
                + m_snapshot.hostsConflicts.join("\n")
            );
        }
    }
}
