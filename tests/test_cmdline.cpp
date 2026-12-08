#include <QCoreApplication>
#include <QTemporaryDir>
#include <QFile>
#include <cstdio>
#include <cstdlib>

#include "../ui/strategycmdline.h"

static int g_tests_passed = 0;

#define TEST_ASSERT(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    std::printf("Running %s... ", #fn); \
    fn(); \
    g_tests_passed++; \
    std::printf("OK\n"); \
} while (0)

static void assertStrategyEqual(const strategy_t &a, const strategy_t &b) {
    TEST_ASSERT(a.method == b.method);
    TEST_ASSERT(a.fooling == b.fooling);
    TEST_ASSERT(a.fake_ttl == b.fake_ttl);
    TEST_ASSERT(a.split_pos == b.split_pos);
    TEST_ASSERT(a.repeats == b.repeats);
    TEST_ASSERT(a.fragment_count == b.fragment_count);
    TEST_ASSERT(a.quic_mode == b.quic_mode);
    TEST_ASSERT(a.autottl_delta == b.autottl_delta);
    TEST_ASSERT(a.autottl_min == b.autottl_min);
    TEST_ASSERT(a.autottl_max == b.autottl_max);
    TEST_ASSERT(a.all_domains == b.all_domains);
    TEST_ASSERT(a.syndata_on_syn == b.syndata_on_syn);
}

static void test_presets_parse_and_roundtrip(void) {
    const auto presets = StrategyCmdline::presets();
    TEST_ASSERT(presets.size() == 10);

    for (int i = 0; i < presets.size(); ++i) {
        const QString cmd = StrategyCmdline::presetCmdline(i);
        TEST_ASSERT(!cmd.isEmpty());

        strategy_t parsed{};
        QString err;
        bool ok = StrategyCmdline::parse(cmd, &parsed, &err);
        TEST_ASSERT(ok);

        /* BDP-008: presetStrategy(i) must match parse(presetCmdline(i)) for all presets */
        strategy_t fromPreset = StrategyCmdline::presetStrategy(i);
        assertStrategyEqual(parsed, fromPreset);

        const QString formatted = StrategyCmdline::format(parsed);
        strategy_t reparsed{};
        TEST_ASSERT(StrategyCmdline::parse(formatted, &reparsed, &err));
        assertStrategyEqual(parsed, reparsed);
    }

    /* Default preset #8 (Universal) must keep Syndata OFF for mobile hotspot / CGNAT safety */
    TEST_ASSERT(StrategyCmdline::presetStrategy(8).syndata_on_syn == 0);
    /* Preset #9 (Hard ISP) explicitly enables Syndata */
    TEST_ASSERT(StrategyCmdline::presetStrategy(9).syndata_on_syn == 1);

    /* BDP-008: fakedsplit -> FAKE_SPLIT, multidisorder -> MULTIDISORDER (not FAKE_MULTIDISORDER) */
    strategy_t fs{};
    QString err;
    TEST_ASSERT(StrategyCmdline::parse("--dpi-desync=fakedsplit", &fs, &err));
    TEST_ASSERT(fs.method == DESYNC_FAKE_SPLIT);

    strategy_t md{};
    TEST_ASSERT(StrategyCmdline::parse("--dpi-desync=multidisorder --dpi-desync-fragments=10", &md, &err));
    TEST_ASSERT(md.method == DESYNC_MULTIDISORDER);
    TEST_ASSERT(md.fragment_count == 10);
    strategy_t md2{};
    TEST_ASSERT(StrategyCmdline::parse(StrategyCmdline::format(md), &md2, &err));
    assertStrategyEqual(md, md2);
}

static void test_zapret2_cmdline_roundtrip(void) {
    const QString cmd =
        "--dpi-desync=fake,multidisorder "
        "--dpi-desync-ttl=5 "
        "--dpi-desync-autottl=2:3-20 "
        "--dpi-desync-fooling=badsum,datanoack "
        "--dpi-desync-split-pos=midsld "
        "--dpi-desync-repeats=4 "
        "--dpi-desync-fragments=12 "
        "--quic=fragment "
        "--syndata "
        "--all-domains";

    strategy_t s{};
    QString err;
    TEST_ASSERT(StrategyCmdline::parse(cmd, &s, &err));
    TEST_ASSERT(s.method == DESYNC_FAKE_MULTIDISORDER);
    TEST_ASSERT(s.fake_ttl == 5);
    TEST_ASSERT(s.autottl_delta == 2);
    TEST_ASSERT(s.autottl_min == 3);
    TEST_ASSERT(s.autottl_max == 20);
    TEST_ASSERT(s.fooling == (FOOL_BADSUM | FOOL_DATANOACK));
    TEST_ASSERT(s.split_pos == 0);
    TEST_ASSERT(s.repeats == 4);
    TEST_ASSERT(s.fragment_count == 12);
    TEST_ASSERT(s.quic_mode == QUIC_FRAGMENT);
    TEST_ASSERT(s.syndata_on_syn == 1);
    TEST_ASSERT(s.all_domains == 1);

    const QString formatted = StrategyCmdline::format(s);
    strategy_t s2{};
    TEST_ASSERT(StrategyCmdline::parse(formatted, &s2, &err));
    assertStrategyEqual(s, s2);
}

static void test_byebyedpi_short_flags(void) {
    strategy_t s{};
    QString err;
    TEST_ASSERT(StrategyCmdline::parse("-f -d 3 -t 6 -r 4 --quic=pass", &s, &err));
    TEST_ASSERT(s.method == DESYNC_FAKE_DISORDER);
    TEST_ASSERT(s.split_pos == 3);
    TEST_ASSERT(s.fake_ttl == 6);
    TEST_ASSERT(s.repeats == 4);
    TEST_ASSERT(s.quic_mode == QUIC_PASS);
}

static void test_invalid_cmdline_rejected(void) {
    strategy_t s{};
    QString err;

    TEST_ASSERT(!StrategyCmdline::parse("", &s, &err) && !err.isEmpty());
    err.clear();
    TEST_ASSERT(!StrategyCmdline::parse("--dpi-desync-ttl=4", &s, &err) && !err.isEmpty());
    err.clear();
    TEST_ASSERT(!StrategyCmdline::parse("--dpi-desync=split --dpi-desync-ttl=999", &s, &err) && !err.isEmpty());
    err.clear();
    TEST_ASSERT(!StrategyCmdline::parse("--dpi-desync=multisplit --dpi-desync-fragments=100", &s, &err) && !err.isEmpty());
    err.clear();
    TEST_ASSERT(!StrategyCmdline::parse("--dpi-desync=fake --dpi-desync-fooling=bogus", &s, &err) && !err.isEmpty());
    /* BDP-008 regression assertions */
    err.clear();
    TEST_ASSERT(!StrategyCmdline::parse("--dpi-desync=", &s, &err) && !err.isEmpty());
    err.clear();
    TEST_ASSERT(!StrategyCmdline::parse("--dpi-desync=,,,", &s, &err) && !err.isEmpty());
    err.clear();
    TEST_ASSERT(!StrategyCmdline::parse("--dpi-desync=split --unknown-flag=1", &s, &err) && !err.isEmpty());
    err.clear();
    TEST_ASSERT(!StrategyCmdline::parse("--dpi-desync=fake --dpi-desync-autottl=999999999999", &s, &err) && !err.isEmpty());
    err.clear();
    TEST_ASSERT(!StrategyCmdline::parse("--dpi-desync=fake --dpi-desync-autottl=2:25-10", &s, &err) && !err.isEmpty());
    err.clear();
    TEST_ASSERT(!StrategyCmdline::parse("-s notanumber", &s, &err) && !err.isEmpty());
}

static void test_profile_file_roundtrip(void) {
    QTemporaryDir dir;
    TEST_ASSERT(dir.isValid());

    ProfileDocument doc;
    doc.name = "Test Profile";
    doc.cmdline = "--dpi-desync=fake,split --dpi-desync-split-pos=1 --dpi-desync-fooling=badseq --dpi-desync-ttl=4 --quic=block";
    doc.hostlist = "discord.com\nyoutube.com\n";
    doc.ipRanges = "162.159.128.0/20\n";

    QString err;
    const QString jsonPath = dir.filePath("profile.json");
    TEST_ASSERT(StrategyCmdline::saveProfileFile(jsonPath, doc, &err));

    ProfileDocument loadedJson;
    TEST_ASSERT(StrategyCmdline::loadProfileFile(jsonPath, &loadedJson, &err));
    TEST_ASSERT(loadedJson.name == doc.name);
    TEST_ASSERT(loadedJson.cmdline == doc.cmdline);
    TEST_ASSERT(loadedJson.hostlist.trimmed() == doc.hostlist.trimmed());
    TEST_ASSERT(loadedJson.ipRanges.trimmed() == doc.ipRanges.trimmed());

    const QString txtPath = dir.filePath("profile.txt");
    QFile f(txtPath);
    TEST_ASSERT(f.open(QIODevice::WriteOnly | QIODevice::Text));
    f.write(doc.cmdline.toUtf8());
    f.close();

    ProfileDocument loadedTxt;
    TEST_ASSERT(StrategyCmdline::loadProfileFile(txtPath, &loadedTxt, &err));
    TEST_ASSERT(loadedTxt.cmdline.trimmed() == doc.cmdline);
}

int main(int argc, char *argv[]) {
    QCoreApplication app(argc, argv);
    RUN_TEST(test_presets_parse_and_roundtrip);
    RUN_TEST(test_zapret2_cmdline_roundtrip);
    RUN_TEST(test_byebyedpi_short_flags);
    RUN_TEST(test_invalid_cmdline_rejected);
    RUN_TEST(test_profile_file_roundtrip);
    std::printf("All %d cmdline unit tests passed.\n", g_tests_passed);
    return 0;
}
