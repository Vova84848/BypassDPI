#ifndef QRCODEWIDGET_H
#define QRCODEWIDGET_H

#include <QWidget>
#include <QString>
#include <vector>
#include <cstdint>

class QrCodeWidget : public QWidget {
    Q_OBJECT

public:
    explicit QrCodeWidget(QWidget *parent = nullptr);

    void setText(const QString &text);
    int moduleCount() const { return m_size; }

    /* Pure ISO/IEC 18004 Byte-mode ECC-L encoder (Versions 1..10, up to 271 bytes) */
    static bool encodeQr(const QByteArray &data, int &outSize, std::vector<uint8_t> &outModules);

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    int m_size = 0;
    std::vector<uint8_t> m_modules;
};

#endif // QRCODEWIDGET_H
