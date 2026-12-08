#include "qrcodewidget.h"
#include <QPainter>
#include <algorithm>
#include <array>

namespace {

struct QrVersionSpec {
    int version;
    int totalCodewords;
    int eccPerBlock;
    int numBlocks;
    std::array<int, 3> alignCenters;
    int alignCount;
};

static const QrVersionSpec kSpecs[] = {
    { 1,  26,  7, 1, {  0,  0,  0 }, 0 },
    { 2,  44, 10, 1, {  6, 18,  0 }, 2 },
    { 3,  70, 15, 1, {  6, 22,  0 }, 2 },
    { 4, 100, 20, 1, {  6, 26,  0 }, 2 },
    { 5, 134, 26, 1, {  6, 30,  0 }, 2 },
    { 6, 172, 18, 2, {  6, 34,  0 }, 2 },
    { 7, 196, 20, 2, {  6, 22, 38 }, 3 },
    { 8, 242, 24, 2, {  6, 24, 42 }, 3 },
    { 9, 292, 30, 2, {  6, 26, 46 }, 3 },
    { 10, 346, 18, 4, { 6, 28, 50 }, 3 },
};

static uint8_t gfMul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) r ^= a;
        bool hi = (a & 0x80u) != 0;
        a <<= 1;
        if (hi) a ^= 0x1Du; /* x^8 + x^4 + x^3 + x^2 + 1 */
        b >>= 1;
    }
    return r;
}

static std::vector<uint8_t> rsGeneratorPoly(int degree) {
    std::vector<uint8_t> poly(degree, 0);
    poly[degree - 1] = 1;
    uint8_t root = 1;
    for (int i = 0; i < degree; ++i) {
        for (int j = 0; j < degree; ++j) {
            poly[j] = gfMul(poly[j], root);
            if (j + 1 < degree) {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gfMul(root, 0x02u);
    }
    return poly;
}

static std::vector<uint8_t> rsComputeRemainder(const std::vector<uint8_t> &data,
                                               const std::vector<uint8_t> &gen) {
    std::vector<uint8_t> rem(gen.size(), 0);
    for (uint8_t b : data) {
        uint8_t factor = b ^ rem[0];
        std::rotate(rem.begin(), rem.begin() + 1, rem.end());
        rem.back() = 0;
        for (size_t j = 0; j < gen.size(); ++j) {
            rem[j] ^= gfMul(gen[j], factor);
        }
    }
    return rem;
}

static void appendBits(std::vector<uint8_t> &bits, uint32_t val, int len) {
    for (int i = len - 1; i >= 0; --i) {
        bits.push_back(static_cast<uint8_t>((val >> i) & 1u));
    }
}

struct QrMatrix {
    int size;
    std::vector<uint8_t> mods;
    std::vector<uint8_t> isFunc;

    explicit QrMatrix(int n) : size(n), mods(n * n, 0), isFunc(n * n, 0) {}

    void setFunc(int x, int y, bool dark) {
        if (x < 0 || y < 0 || x >= size || y >= size) return;
        mods[y * size + x] = dark ? 1 : 0;
        isFunc[y * size + x] = 1;
    }

    bool get(int x, int y) const { return mods[y * size + x] != 0; }
    bool func(int x, int y) const { return isFunc[y * size + x] != 0; }

    void drawFinder(int cx, int cy) {
        for (int dy = -4; dy <= 4; ++dy) {
            for (int dx = -4; dx <= 4; ++dx) {
                int x = cx + dx, y = cy + dy;
                if (x < 0 || y < 0 || x >= size || y >= size) continue;
                int dist = std::max(std::abs(dx), std::abs(dy));
                bool dark = (dist != 2 && dist != 4);
                setFunc(x, y, dark);
            }
        }
    }

    void drawAlignment(int cx, int cy) {
        for (int dy = -2; dy <= 2; ++dy) {
            for (int dx = -2; dx <= 2; ++dx) {
                int dist = std::max(std::abs(dx), std::abs(dy));
                setFunc(cx + dx, cy + dy, dist != 1);
            }
        }
    }

    void drawFormatBits(int mask) {
        /* ECC Level L = 01 */
        int data = (1 << 3) | (mask & 7);
        int rem = data;
        for (int i = 0; i < 10; ++i) {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        int bits = ((data << 10) | rem) ^ 0x5412;

        for (int i = 0; i <= 5; ++i) setFunc(8, i, ((bits >> i) & 1) != 0);
        setFunc(8, 7, ((bits >> 6) & 1) != 0);
        setFunc(8, 8, ((bits >> 7) & 1) != 0);
        setFunc(7, 8, ((bits >> 8) & 1) != 0);
        for (int i = 9; i < 15; ++i) setFunc(14 - i, 8, ((bits >> i) & 1) != 0);

        for (int i = 0; i < 8; ++i) setFunc(size - 1 - i, 8, ((bits >> i) & 1) != 0);
        for (int i = 8; i < 15; ++i) setFunc(8, size - 15 + i, ((bits >> i) & 1) != 0);
        setFunc(8, size - 8, true); /* Dark module */
    }

    void drawVersionBits(int version) {
        if (version < 7) return;
        int rem = version;
        for (int i = 0; i < 12; ++i) {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        }
        int bits = (version << 12) | rem;
        for (int i = 0; i < 18; ++i) {
            bool bit = ((bits >> i) & 1) != 0;
            int a = size - 11 + (i % 3);
            int b = i / 3;
            setFunc(a, b, bit);
            setFunc(b, a, bit);
        }
    }

    void applyMask(int mask) {
        for (int y = 0; y < size; ++y) {
            for (int x = 0; x < size; ++x) {
                if (func(x, y)) continue;
                bool invert = false;
                switch (mask) {
                    case 0: invert = ((x + y) % 2) == 0; break;
                    case 1: invert = (y % 2) == 0; break;
                    case 2: invert = (x % 3) == 0; break;
                    case 3: invert = ((x + y) % 3) == 0; break;
                    case 4: invert = ((x / 3 + y / 2) % 2) == 0; break;
                    case 5: invert = ((x * y) % 2 + (x * y) % 3) == 0; break;
                    case 6: invert = (((x * y) % 2 + (x * y) % 3) % 2) == 0; break;
                    case 7: invert = (((x + y) % 2 + (x * y) % 3) % 2) == 0; break;
                    default: break;
                }
                if (invert) {
                    mods[y * size + x] ^= 1u;
                }
            }
        }
    }

    int penaltyScore() const {
        int score = 0;
        /* Adjacent same-color runs in rows & columns */
        for (int y = 0; y < size; ++y) {
            int runLen = 1;
            for (int x = 1; x < size; ++x) {
                if (get(x, y) == get(x - 1, y)) {
                    runLen++;
                    if (runLen == 5) score += 3;
                    else if (runLen > 5) score += 1;
                } else {
                    runLen = 1;
                }
            }
        }
        for (int x = 0; x < size; ++x) {
            int runLen = 1;
            for (int y = 1; y < size; ++y) {
                if (get(x, y) == get(x, y - 1)) {
                    runLen++;
                    if (runLen == 5) score += 3;
                    else if (runLen > 5) score += 1;
                } else {
                    runLen = 1;
                }
            }
        }
        /* 2x2 blocks */
        for (int y = 0; y < size - 1; ++y) {
            for (int x = 0; x < size - 1; ++x) {
                bool c = get(x, y);
                if (c == get(x + 1, y) && c == get(x, y + 1) && c == get(x + 1, y + 1)) {
                    score += 3;
                }
            }
        }
        return score;
    }
};

} // namespace

QrCodeWidget::QrCodeWidget(QWidget *parent) : QWidget(parent) {
    setMinimumSize(176, 176);
    setFixedSize(192, 192);
}

void QrCodeWidget::setText(const QString &text) {
    m_size = 0;
    m_modules.clear();
    if (!text.isEmpty()) {
        encodeQr(text.toUtf8(), m_size, m_modules);
    }
    update();
}

bool QrCodeWidget::encodeQr(const QByteArray &data, int &outSize, std::vector<uint8_t> &outModules) {
    outSize = 0;
    outModules.clear();
    if (data.isEmpty()) return false;

    const QrVersionSpec *chosen = nullptr;
    int dataCapBytes = 0;
    for (const auto &sp : kSpecs) {
        int cap = sp.totalCodewords - sp.eccPerBlock * sp.numBlocks;
        int lenBits = (sp.version <= 9) ? 8 : 16;
        int neededBits = 4 + lenBits + data.size() * 8;
        if (neededBits <= cap * 8) {
            chosen = &sp;
            dataCapBytes = cap;
            break;
        }
    }
    if (!chosen) return false;

    /* 1. Build Byte-mode bit stream + padding */
    std::vector<uint8_t> bits;
    bits.reserve(static_cast<size_t>(dataCapBytes * 8));
    appendBits(bits, 0x4u, 4); /* Byte mode */
    appendBits(bits, static_cast<uint32_t>(data.size()), chosen->version <= 9 ? 8 : 16);
    for (char c : data) {
        appendBits(bits, static_cast<uint8_t>(c), 8);
    }

    int capBits = dataCapBytes * 8;
    int terminator = std::min(4, capBits - static_cast<int>(bits.size()));
    appendBits(bits, 0, terminator);
    while ((bits.size() % 8) != 0) bits.push_back(0);

    std::vector<uint8_t> dataBytes;
    dataBytes.reserve(static_cast<size_t>(dataCapBytes));
    for (size_t i = 0; i < bits.size(); i += 8) {
        uint8_t b = 0;
        for (int j = 0; j < 8; ++j) b = static_cast<uint8_t>((b << 1) | bits[i + j]);
        dataBytes.push_back(b);
    }
    uint8_t pad = 0xECu;
    while (static_cast<int>(dataBytes.size()) < dataCapBytes) {
        dataBytes.push_back(pad);
        pad = (pad == 0xECu) ? 0x11u : 0xECu;
    }

    /* 2. Split into RS blocks & compute ECC + interleave */
    int numBlocks = chosen->numBlocks;
    int eccLen = chosen->eccPerBlock;
    int numShort = numBlocks - (chosen->totalCodewords % numBlocks);
    int shortBlockLen = chosen->totalCodewords / numBlocks;
    int shortDataLen = shortBlockLen - eccLen;

    std::vector<uint8_t> gen = rsGeneratorPoly(eccLen);
    std::vector<std::vector<uint8_t>> dataBlocks;
    std::vector<std::vector<uint8_t>> eccBlocks;
    size_t offset = 0;
    for (int i = 0; i < numBlocks; ++i) {
        int dlen = shortDataLen + (i < numShort ? 0 : 1);
        std::vector<uint8_t> blk(dataBytes.begin() + static_cast<ptrdiff_t>(offset),
                                 dataBytes.begin() + static_cast<ptrdiff_t>(offset + dlen));
        offset += static_cast<size_t>(dlen);
        eccBlocks.push_back(rsComputeRemainder(blk, gen));
        dataBlocks.push_back(std::move(blk));
    }

    std::vector<uint8_t> finalBytes;
    finalBytes.reserve(static_cast<size_t>(chosen->totalCodewords));
    for (int i = 0; i <= shortDataLen; ++i) {
        for (int b = 0; b < numBlocks; ++b) {
            if (i < static_cast<int>(dataBlocks[b].size())) {
                finalBytes.push_back(dataBlocks[b][i]);
            }
        }
    }
    for (int i = 0; i < eccLen; ++i) {
        for (int b = 0; b < numBlocks; ++b) {
            finalBytes.push_back(eccBlocks[b][i]);
        }
    }

    /* 3. Draw function patterns */
    int size = chosen->version * 4 + 17;
    QrMatrix base(size);

    for (int i = 0; i < size; ++i) {
        base.setFunc(6, i, (i % 2) == 0);
        base.setFunc(i, 6, (i % 2) == 0);
    }
    base.drawFinder(3, 3);
    base.drawFinder(size - 4, 3);
    base.drawFinder(3, size - 4);

    for (int i = 0; i < chosen->alignCount; ++i) {
        for (int j = 0; j < chosen->alignCount; ++j) {
            if ((i == 0 && j == 0) ||
                (i == 0 && j == chosen->alignCount - 1) ||
                (i == chosen->alignCount - 1 && j == 0)) {
                continue;
            }
            base.drawAlignment(chosen->alignCenters[i], chosen->alignCenters[j]);
        }
    }
    base.drawFormatBits(0);
    base.drawVersionBits(chosen->version);

    /* 4. Place data codewords in standard zigzag */
    size_t bitIdx = 0;
    size_t totalBits = finalBytes.size() * 8;
    for (int right = size - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        for (int vert = 0; vert < size; ++vert) {
            for (int j = 0; j < 2; ++j) {
                int x = right - j;
                bool upward = (((right + 1) & 2) == 0);
                int y = upward ? (size - 1 - vert) : vert;
                if (!base.func(x, y) && bitIdx < totalBits) {
                    bool dark = ((finalBytes[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1u) != 0;
                    base.mods[y * size + x] = dark ? 1 : 0;
                    bitIdx++;
                }
            }
        }
    }

    /* 5. Pick lowest-penalty mask (0..7) */
    int bestMask = 0;
    int bestPenalty = 0x7FFFFFFF;
    QrMatrix bestMat = base;
    for (int m = 0; m < 8; ++m) {
        QrMatrix cand = base;
        cand.applyMask(m);
        cand.drawFormatBits(m);
        int pen = cand.penaltyScore();
        if (pen < bestPenalty) {
            bestPenalty = pen;
            bestMask = m;
            bestMat = std::move(cand);
        }
    }
    (void)bestMask;

    outSize = size;
    outModules = std::move(bestMat.mods);
    return true;
}

void QrCodeWidget::paintEvent(QPaintEvent *event) {
    Q_UNUSED(event);
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);

    const int side = std::min(width(), height());
    const int x0 = (width() - side) / 2;
    const int y0 = (height() - side) / 2;

    p.setPen(Qt::NoPen);
    p.setBrush(QColor("#FFFFFF"));
    p.drawRoundedRect(x0, y0, side, side, 12, 12);

    if (m_size <= 0 || m_modules.size() != static_cast<size_t>(m_size * m_size)) {
        p.setPen(QColor("#4A5468"));
        p.drawText(rect(), Qt::AlignCenter, "QR");
        return;
    }

    const int quiet = 4; /* ISO/IEC 18004 minimum 4-module quiet zone */
    const int totalCells = m_size + quiet * 2;
    const double cell = static_cast<double>(side) / static_cast<double>(totalCells);

    p.setRenderHint(QPainter::Antialiasing, false);
    p.setBrush(QColor("#0B0F18"));
    for (int y = 0; y < m_size; ++y) {
        for (int x = 0; x < m_size; ++x) {
            if (m_modules[y * m_size + x]) {
                int rx = x0 + static_cast<int>((x + quiet) * cell);
                int ry = y0 + static_cast<int>((y + quiet) * cell);
                int rx2 = x0 + static_cast<int>((x + quiet + 1) * cell);
                int ry2 = y0 + static_cast<int>((y + quiet + 1) * cell);
                p.drawRect(rx, ry, std::max(1, rx2 - rx), std::max(1, ry2 - ry));
            }
        }
    }
}
