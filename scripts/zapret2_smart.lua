-- BypassDPI 3.0 — Умный роутер стратегий по сервисам (в стиле zapret2)
-- YouTube, Discord, Roblox, соцсети и остальные сайты получают свою лучшую стратегию!

dpi.log("zapret2_smart.lua активен: умный выбор стратегии для YouTube / Discord / Roblox / Соцсетей")

function on_tls_client_hello(ctx)
    local sni = ctx.sni or ""

    -- YouTube / Google Video: hostfakesplit с подставным ya.ru + rnd/dupsid/rndsni
    if dpi.match_domain(sni, "youtube.com")
        or dpi.match_domain(sni, "googlevideo.com")
        or dpi.match_domain(sni, "ytimg.com")
        or dpi.match_domain(sni, "youtu.be") then
        return dpi.run("hostfakesplit", {
            fake_host = "ya.ru",
            autottl = 2,
            ttl = 8,
            repeats = 2,
            fooling = "badseq,badts",
            tls_mod = "rnd,dupsid,rndsni"
        })
    end

    -- Discord: fake+multidisorder + dupsid + badseq
    if dpi.match_domain(sni, "discord.com")
        or dpi.match_domain(sni, "discord.gg")
        or dpi.match_domain(sni, "discordapp.com")
        or dpi.match_domain(sni, "discord.media") then
        return dpi.run("fake,multidisorder", {
            frags = 16,
            autottl = 2,
            ttl = 8,
            repeats = 3,
            fooling = "badseq",
            tls_mod = "rnd,dupsid"
        })
    end

    -- Roblox / Steam / Игры: fakeddisorder + seqovl
    if dpi.match_domain(sni, "roblox.com")
        or dpi.match_domain(sni, "rbxcdn.com")
        or dpi.match_domain(sni, "steampowered.com") then
        return dpi.run("fakeddisorder", {
            autottl = 2,
            ttl = 8,
            repeats = 2,
            seqovl = 16,
            fooling = "badseq,badts",
            tls_mod = "rnd,dupsid,rndsni"
        })
    end

    -- Instagram / X / Meta / Трекеры: fakeddisorder + badsum + datanoack
    if dpi.match_domain(sni, "instagram.com")
        or dpi.match_domain(sni, "x.com")
        or dpi.match_domain(sni, "twitter.com")
        or dpi.match_domain(sni, "rutracker.org") then
        return dpi.run("fakeddisorder", {
            ttl = 6,
            repeats = 3,
            seqovl = 12,
            fooling = "badsum,datanoack",
            tls_mod = "rnd,dupsid,rndsni"
        })
    end

    -- Все остальные домены из hostlist идут по базовой стратегии BypassDPI
    return nil
end
