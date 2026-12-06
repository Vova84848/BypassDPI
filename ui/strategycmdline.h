#ifndef STRATEGYCMDLINE_H
#define STRATEGYCMDLINE_H

#include <QString>
#include <QList>
#include "strategy.h"

struct PresetDefinition {
    int id;
    QString name;
    QString cmdline;
};

struct ProfileDocument {
    QString name;
    QString cmdline;
    QString hostlist;
    QString ipRanges;
};

class StrategyCmdline {
public:
    static QList<PresetDefinition> presets();
    static strategy_t presetStrategy(int presetIndex);
    static QString presetCmdline(int presetIndex);

    static bool parse(const QString &cmdline, strategy_t *outStrategy, QString *outError = nullptr);
    static QString format(const strategy_t &s);

    static bool saveProfileFile(const QString &filePath, const ProfileDocument &doc, QString *outError = nullptr);
    static bool loadProfileFile(const QString &filePath, ProfileDocument *outDoc, QString *outError = nullptr);
};

#endif // STRATEGYCMDLINE_H
