#include "strategycmdline.h"
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QStringList>

QList<PresetDefinition> StrategyCmdline::presets() {
    return {
        { 0, "Split (midsld)",
          "--dpi-desync=split --dpi-desync-split-pos=midsld --quic=block" },
        { 1, "Fake + Split (AutoTTL)",
          "--dpi-desync=fake,split --dpi-desync-split-pos=1 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq --dpi-desync-repeats=2 --quic=block" },
        { 2, "Disorder (midsld)",
          "--dpi-desync=disorder --dpi-desync-split-pos=midsld --quic=block" },
        { 3, "Multisplit (16 frags)",
          "--dpi-desync=multisplit --dpi-desync-fragments=16 --quic=block" },
        { 4, "Fake (AutoTTL + BadSum)",
          "--dpi-desync=fake --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --quic=block" },
        { 5, "Syndata (ipset)",
          "--dpi-desync=syndata --dpi-desync-ttl=6 --dpi-desync-fooling=badsum --dpi-desync-repeats=2 --quic=block" },
        { 6, "Fake + Disorder (AutoTTL + BadSum)",
          "--dpi-desync=fake,disorder --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --quic=block" },
        { 7, "Fake + Multisplit (AutoTTL + BadSum)",
          "--dpi-desync=fake,multisplit --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --quic=block" },
        { 8, "Fake + Multidisorder + Syndata (Discord/YT)",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=4 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --syndata --quic=block" },
    };
}

strategy_t StrategyCmdline::presetStrategy(int presetIndex) {
    switch (presetIndex) {
        case 0: return strategy_preset_split();
        case 1: return strategy_preset_fake_split();
        case 2: return strategy_preset_disorder();
        case 3: return strategy_preset_multisplit();
        case 4: return strategy_preset_fake();
        case 5: return strategy_preset_syndata();
        case 6: return strategy_preset_fake_disorder();
        case 7: return strategy_preset_fake_multisplit();
        case 8: return strategy_preset_fake_multidisorder();
        default: return strategy_preset_fake_multidisorder();
    }
}

QString StrategyCmdline::presetCmdline(int presetIndex) {
    const auto list = presets();
    if (presetIndex >= 0 && presetIndex < list.size()) {
        return list[presetIndex].cmdline;
    }
    return list.last().cmdline;
}

static QStringList tokenizeCmdline(const QString &cmdline) {
    QStringList tokens;
    QString cur;
    bool inQuotes = false;
    QChar quoteChar;

    for (int i = 0; i < cmdline.size(); ++i) {
        QChar ch = cmdline[i];
        if (inQuotes) {
            if (ch == quoteChar) {
                inQuotes = false;
            } else {
                cur.append(ch);
            }
        } else if (ch == '"' || ch == '\'') {
            inQuotes = true;
            quoteChar = ch;
        } else if (ch.isSpace()) {
            if (!cur.isEmpty()) {
                tokens.append(cur);
                cur.clear();
            }
        } else {
            cur.append(ch);
        }
    }
    if (!cur.isEmpty()) {
        tokens.append(cur);
    }
    return tokens;
}

bool StrategyCmdline::parse(const QString &cmdline, strategy_t *outStrategy, QString *outError) {
    if (!outStrategy) return false;

    const QString trimmed = cmdline.trimmed();
    if (trimmed.isEmpty()) {
        if (outError) *outError = "Пустая строка параметров.";
        return false;
    }

    strategy_t s = strategy_preset_split();
    s.fake_ttl = 4;
    s.repeats = 2;
    s.fragment_count = 16;
    s.split_pos = 0;
    s.fooling = FOOL_NONE;
    s.autottl_delta = 0;
    s.autottl_min = 3;
    s.autottl_max = 20;
    s.quic_mode = QUIC_BLOCK;
    s.all_domains = 0;
    s.syndata_on_syn = 0;

    bool hasDesync = false;
    bool hasFake = false;
    bool hasSplit = false;
    bool hasDisorder = false;
    bool hasMulti = false;
    bool hasSyndata = false;

    const QStringList tokens = tokenizeCmdline(trimmed);
    for (int i = 0; i < tokens.size(); ++i) {
        QString tok = tokens[i];
        QString key = tok;
        QString val;

        int eq = tok.indexOf('=');
        if (eq > 0) {
            key = tok.left(eq);
            val = tok.mid(eq + 1);
        } else if ((tok == "-t" || tok == "--ttl" || tok == "-r" || tok == "--repeats" ||
                    tok == "-s" || tok == "--split" || tok == "-d" || tok == "--disorder" ||
                    tok == "-f" || tok == "--fake" || tok == "--dpi-desync" ||
                    tok == "--dpi-desync-ttl" || tok == "--dpi-desync-autottl" ||
                    tok == "--dpi-desync-fooling" || tok == "--dpi-desync-split-pos" ||
                    tok == "--dpi-desync-repeats" || tok == "--dpi-desync-fragments" ||
                    tok == "--quic") &&
                   i + 1 < tokens.size() && !tokens[i + 1].startsWith('-')) {
            val = tokens[++i];
        }

        key = key.toLower();
        val = val.trimmed();

        if (key == "--dpi-desync") {
            hasDesync = true;
            const QStringList parts = val.toLower().split(',', Qt::SkipEmptyParts);
            for (const QString &p : parts) {
                if (p == "fake" || p == "fakedsplit") hasFake = true;
                else if (p == "split" || p == "split2") hasSplit = true;
                else if (p == "disorder" || p == "disorder2") hasDisorder = true;
                else if (p == "multisplit") { hasSplit = true; hasMulti = true; }
                else if (p == "multidisorder") { hasDisorder = true; hasMulti = true; }
                else if (p == "syndata") { hasSyndata = true; s.syndata_on_syn = 1; }
                else if (p == "none") {
                    s.method = DESYNC_NONE;
                } else {
                    if (outError) *outError = QString("Неизвестный метод desync: %1").arg(p);
                    return false;
                }
            }
        } else if (key == "--syndata") {
            s.syndata_on_syn = 1;
        } else if (key == "--all-domains" || key == "--all") {
            s.all_domains = 1;
        } else if (key == "-s" || key == "--split") {
            hasDesync = true;
            hasSplit = true;
            if (!val.isEmpty()) {
                bool ok = false;
                int pos = val.toInt(&ok);
                if (ok && pos >= 0) s.split_pos = static_cast<uint32_t>(pos);
            }
        } else if (key == "-d" || key == "--disorder") {
            hasDesync = true;
            hasDisorder = true;
            if (!val.isEmpty()) {
                bool ok = false;
                int pos = val.toInt(&ok);
                if (ok && pos >= 0) s.split_pos = static_cast<uint32_t>(pos);
            }
        } else if (key == "-f" || key == "--fake") {
            hasDesync = true;
            hasFake = true;
        } else if (key == "--dpi-desync-ttl" || key == "-t" || key == "--ttl") {
            bool ok = false;
            int ttl = val.toInt(&ok);
            if (!ok || ttl < 0 || ttl > 255) {
                if (outError) *outError = QString("Некорректный TTL: %1").arg(val);
                return false;
            }
            s.fake_ttl = static_cast<uint8_t>(ttl);
        } else if (key == "--dpi-desync-autottl") {
            if (val == "0" || val == "off" || val == "none") {
                s.autottl_delta = 0;
            } else {
                static const QRegularExpression re(QStringLiteral(R"(^-?(\d+)(?:[:,](\d+)-(\d+))?$)"));
                auto m = re.match(val);
                if (!m.hasMatch()) {
                    if (outError) *outError = QString("Некорректный autottl: %1 (пример: 2:3-20)").arg(val);
                    return false;
                }
                s.autottl_delta = static_cast<uint8_t>(qBound(1, m.captured(1).toInt(), 30));
                if (!m.captured(2).isEmpty()) {
                    s.autottl_min = static_cast<uint8_t>(qBound(1, m.captured(2).toInt(), 255));
                    s.autottl_max = static_cast<uint8_t>(qBound(static_cast<int>(s.autottl_min), m.captured(3).toInt(), 255));
                }
            }
        } else if (key == "--dpi-desync-fooling") {
            int flags = FOOL_NONE;
            const QStringList parts = val.toLower().split(',', Qt::SkipEmptyParts);
            for (const QString &f : parts) {
                if (f == "badseq") flags |= FOOL_BADSEQ;
                else if (f == "badsum") flags |= FOOL_BADSUM;
                else if (f == "datanoack") flags |= FOOL_DATANOACK;
                else if (f == "none") flags = FOOL_NONE;
                else {
                    if (outError) *outError = QString("Неизвестный fooling: %1").arg(f);
                    return false;
                }
            }
            s.fooling = static_cast<fooling_flags_t>(flags);
        } else if (key == "--dpi-desync-split-pos") {
            if (val.compare("midsld", Qt::CaseInsensitive) == 0 ||
                val.compare("sni", Qt::CaseInsensitive) == 0) {
                s.split_pos = 0;
            } else {
                bool ok = false;
                int pos = val.toInt(&ok);
                if (!ok || pos < 0) {
                    if (outError) *outError = QString("Некорректный split-pos: %1").arg(val);
                    return false;
                }
                s.split_pos = static_cast<uint32_t>(pos);
            }
        } else if (key == "--dpi-desync-repeats" || key == "-r" || key == "--repeats") {
            bool ok = false;
            int reps = val.toInt(&ok);
            if (!ok || reps < 1 || reps > 20) {
                if (outError) *outError = QString("Некорректный repeats (1..20): %1").arg(val);
                return false;
            }
            s.repeats = static_cast<uint8_t>(reps);
        } else if (key == "--dpi-desync-fragments" || key == "--dpi-desync-split-count") {
            bool ok = false;
            int frags = val.toInt(&ok);
            if (!ok || frags < 2 || frags > 64) {
                if (outError) *outError = QString("Некорректный fragments (2..64): %1").arg(val);
                return false;
            }
            s.fragment_count = static_cast<uint8_t>(frags);
        } else if (key == "--quic") {
            const QString qv = val.toLower();
            if (qv == "fragment" || qv == "frag") s.quic_mode = QUIC_FRAGMENT;
            else if (qv == "block" || qv == "drop") s.quic_mode = QUIC_BLOCK;
            else if (qv == "pass" || qv == "off") s.quic_mode = QUIC_PASS;
            else {
                if (outError) *outError = QString("Некорректный --quic: %1").arg(val);
                return false;
            }
        }
    }

    if (!hasDesync) {
        if (outError) *outError = "Укажи хотя бы --dpi-desync=... (или --split / --disorder / --fake).";
        return false;
    }

    if (hasFake && hasMulti && hasDisorder) {
        s.method = DESYNC_FAKE_MULTIDISORDER;
    } else if (hasFake && hasMulti) {
        s.method = DESYNC_FAKE_MULTISPLIT;
    } else if (hasFake && hasDisorder) {
        s.method = DESYNC_FAKE_DISORDER;
    } else if (hasFake && hasSplit) {
        s.method = DESYNC_FAKE_SPLIT;
    } else if (hasMulti && hasDisorder) {
        s.method = DESYNC_FAKE_MULTIDISORDER;
    } else if (hasMulti) {
        s.method = DESYNC_MULTISPLIT;
    } else if (hasDisorder) {
        s.method = DESYNC_DISORDER;
    } else if (hasFake) {
        s.method = DESYNC_FAKE;
    } else if (hasSplit) {
        s.method = DESYNC_SPLIT;
    } else if (hasSyndata) {
        s.method = DESYNC_SYNDATA;
    }

    *outStrategy = s;
    return true;
}

QString StrategyCmdline::format(const strategy_t &s) {
    QStringList parts;

    QString methodStr = "split";
    switch (s.method) {
        case DESYNC_NONE:               methodStr = "none"; break;
        case DESYNC_SPLIT:              methodStr = "split"; break;
        case DESYNC_DISORDER:           methodStr = "disorder"; break;
        case DESYNC_FAKE:               methodStr = "fake"; break;
        case DESYNC_FAKE_SPLIT:         methodStr = "fake,split"; break;
        case DESYNC_MULTISPLIT:         methodStr = "multisplit"; break;
        case DESYNC_SYNDATA:            methodStr = "syndata"; break;
        case DESYNC_FAKE_DISORDER:      methodStr = "fake,disorder"; break;
        case DESYNC_FAKE_MULTISPLIT:    methodStr = "fake,multisplit"; break;
        case DESYNC_FAKE_MULTIDISORDER: methodStr = "fake,multidisorder"; break;
    }
    parts << ("--dpi-desync=" + methodStr);

    if (s.method == DESYNC_SPLIT || s.method == DESYNC_DISORDER ||
        s.method == DESYNC_FAKE_SPLIT || s.method == DESYNC_FAKE_DISORDER) {
        parts << (s.split_pos == 0
                  ? "--dpi-desync-split-pos=midsld"
                  : QString("--dpi-desync-split-pos=%1").arg(s.split_pos));
    }

    if (s.method == DESYNC_MULTISPLIT || s.method == DESYNC_FAKE_MULTISPLIT ||
        s.method == DESYNC_FAKE_MULTIDISORDER) {
        parts << QString("--dpi-desync-fragments=%1").arg(qBound(2, static_cast<int>(s.fragment_count), 64));
    }

    const bool usesFake = (s.method == DESYNC_FAKE || s.method == DESYNC_FAKE_SPLIT ||
                           s.method == DESYNC_FAKE_DISORDER || s.method == DESYNC_FAKE_MULTISPLIT ||
                           s.method == DESYNC_FAKE_MULTIDISORDER || s.method == DESYNC_SYNDATA ||
                           s.syndata_on_syn);
    if (usesFake) {
        if (s.autottl_delta > 0) {
            parts << QString("--dpi-desync-autottl=%1:%2-%3")
                         .arg(s.autottl_delta).arg(s.autottl_min).arg(s.autottl_max);
        }
        parts << QString("--dpi-desync-ttl=%1").arg(s.fake_ttl);

        QStringList fools;
        if (s.fooling & FOOL_BADSEQ) fools << "badseq";
        if (s.fooling & FOOL_BADSUM) fools << "badsum";
        if (s.fooling & FOOL_DATANOACK) fools << "datanoack";
        if (fools.isEmpty()) fools << "none";
        parts << ("--dpi-desync-fooling=" + fools.join(','));

        parts << QString("--dpi-desync-repeats=%1").arg(qBound(1, static_cast<int>(s.repeats), 20));
    }

    if (s.syndata_on_syn && s.method != DESYNC_SYNDATA) {
        parts << "--syndata";
    }
    if (s.all_domains) {
        parts << "--all-domains";
    }

    QString quicStr = "fragment";
    if (s.quic_mode == QUIC_BLOCK) quicStr = "block";
    else if (s.quic_mode == QUIC_PASS) quicStr = "pass";
    parts << ("--quic=" + quicStr);

    return parts.join(' ');
}

bool StrategyCmdline::saveProfileFile(const QString &filePath, const ProfileDocument &doc, QString *outError) {
    QFile file(filePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (outError) *outError = file.errorString();
        return false;
    }

    if (filePath.endsWith(".txt", Qt::CaseInsensitive)) {
        file.write(doc.cmdline.toUtf8());
        file.write("\n");
        return true;
    }

    QJsonObject obj;
    obj["name"] = doc.name.isEmpty() ? QFileInfo(filePath).baseName() : doc.name;
    obj["version"] = "2.0.0";
    obj["cmdline"] = doc.cmdline;
    obj["hostlist"] = doc.hostlist;
    obj["ipRanges"] = doc.ipRanges;

    file.write(QJsonDocument(obj).toJson(QJsonDocument::Indented));
    return true;
}

bool StrategyCmdline::loadProfileFile(const QString &filePath, ProfileDocument *outDoc, QString *outError) {
    if (!outDoc) return false;

    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) {
        if (outError) *outError = file.errorString();
        return false;
    }

    const QByteArray raw = file.readAll();
    const QString text = QString::fromUtf8(raw).trimmed();

    QJsonParseError jsonErr;
    QJsonDocument jdoc = QJsonDocument::fromJson(raw, &jsonErr);
    if (!jdoc.isNull() && jdoc.isObject()) {
        QJsonObject obj = jdoc.object();
        outDoc->name = obj.value("name").toString(QFileInfo(filePath).baseName());
        outDoc->cmdline = obj.value("cmdline").toString();
        outDoc->hostlist = obj.value("hostlist").toString();
        outDoc->ipRanges = obj.value("ipRanges").toString();

        if (outDoc->cmdline.isEmpty()) {
            if (outError) *outError = "В JSON-профиле нет поля \"cmdline\".";
            return false;
        }
        strategy_t check;
        if (!parse(outDoc->cmdline, &check, outError)) {
            return false;
        }
        return true;
    }

    strategy_t check;
    if (!parse(text, &check, outError)) {
        return false;
    }
    outDoc->name = QFileInfo(filePath).baseName();
    outDoc->cmdline = text;
    outDoc->hostlist.clear();
    outDoc->ipRanges.clear();
    return true;
}
