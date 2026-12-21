-- BypassDPI 3.2 — Умный роутер стратегий по сервисам (Flowseal v2.0 / zapret2)
-- YouTube WS (googlevideo), YouTube UI, Discord (TCP+UDP), Roblox/Steam, Cloudflare/AI и DoH!

dpi.log("zapret2_smart.lua активен: YouTube WS + Discord + Roblox/Steam + Cloudflare/AI + DoH")

function on_tls_client_hello(ctx)
    local sni = ctx.sni or ""

    -- 0. Не вмешиваемся в Antigravity SmartDNS / проксируемые AI-домены
    if dpi.match_domain(sni, "cloudcode-pa.googleapis.com")
        or dpi.match_domain(sni, "daily-cloudcode-pa.googleapis.com")
        or dpi.match_domain(sni, "aicode.googleapis.com")
        or dpi.match_domain(sni, "antigravity.google") then
        return dpi.pass()
    end

    -- 1. YouTube видеопоток (googlevideo.com): режим YouTube WS (hostfakesplit + wssize=1:6 + md5sig, NAT-safe)
    if dpi.match_domain(sni, "googlevideo.com") then
        return dpi.run("hostfakesplit", {
            fake_host = "www.google.com",
            autottl = 2,
            ttl = 8,
            repeats = 4,
            wssize = 1,
            wssize_scale = 6,
            fooling = "md5sig,badts",
            tls_mod = "rnd,dupsid,rndsni"
        })
    end

    -- 2. YouTube интерфейс / превью: быстрый FAKE TLS AUTO (без wssize, чтобы UI летал)
    if dpi.match_domain(sni, "youtube.com")
        or dpi.match_domain(sni, "ytimg.com")
        or dpi.match_domain(sni, "youtu.be")
        or dpi.match_domain(sni, "ggpht.com")
        or dpi.match_domain(sni, "youtubei.googleapis.com") then
        return dpi.run("fake,multisplit", {
            frags = 16,
            seqovl = 600,
            fake_host = "www.google.com",
            autottl = 2,
            ttl = 8,
            repeats = 5,
            fooling = "badseq",
            tls_mod = "rnd,dupsid,rndsni"
        })
    end

    -- 3. Discord (TCP/Media/Gateway): FAKE TLS AUTO ALT3 (multidisorder + badseq, NAT-safe)
    if dpi.match_domain(sni, "discord.com")
        or dpi.match_domain(sni, "discord.gg")
        or dpi.match_domain(sni, "discordapp.com")
        or dpi.match_domain(sni, "discord.media")
        or dpi.match_domain(sni, "discordcdn.com") then
        return dpi.run("fake,multidisorder", {
            frags = 16,
            fake_host = "www.google.com",
            autottl = 2,
            ttl = 8,
            repeats = 5,
            fooling = "badseq",
            tls_mod = "rnd,dupsid,rndsni"
        })
    end

    -- 4. Roblox / Steam: щадящий fakedsplit без агрессивного seqovl (не ломает clientsettings/steam_api)
    if dpi.match_domain(sni, "roblox.com")
        or dpi.match_domain(sni, "rbxcdn.com")
        or dpi.match_domain(sni, "steampowered.com")
        or dpi.match_domain(sni, "steamcommunity.com") then
        return dpi.run("fakedsplit", {
            autottl = 2,
            ttl = 8,
            repeats = 2,
            fooling = "badseq,badts",
            tls_mod = "rnd,dupsid,rndsni"
        })
    end

    -- 5. DoH-резолверы (обход DPI-фильтрации зашифрованного DNS по SNI)
    if dpi.match_domain(sni, "cloudflare-dns.com")
        or dpi.match_domain(sni, "dns.google")
        or dpi.match_domain(sni, "dns.comss.one")
        or dpi.match_domain(sni, "router.comss.one")
        or dpi.match_domain(sni, "dns.adguard-dns.com")
        or dpi.match_domain(sni, "dns.quad9.net")
        or dpi.match_domain(sni, "doh.dns.sb")
        or dpi.match_domain(sni, "geohide.ru") then
        return dpi.run("fake,multidisorder", {
            frags = 16,
            fake_host = "ya.ru",
            autottl = 2,
            ttl = 8,
            repeats = 4,
            fooling = "badseq",
            tls_mod = "rnd,dupsid,rndsni"
        })
    end

    -- 6. Cloudflare / AI / Соцсети / Трекеры: проверенный 15/15 fake,multisplit + seqovl=600 + badseq
    if dpi.match_domain(sni, "instagram.com")
        or dpi.match_domain(sni, "x.com")
        or dpi.match_domain(sni, "twitter.com")
        or dpi.match_domain(sni, "rutracker.org")
        or dpi.match_domain(sni, "nnmclub.to")
        or dpi.match_domain(sni, "ntc.party")
        or dpi.match_domain(sni, "chatgpt.com")
        or dpi.match_domain(sni, "claude.ai")
        or dpi.match_domain(sni, "gemini.google.com")
        or dpi.match_domain(sni, "cloudflare.com")
        or dpi.match_domain(sni, "workers.dev") then
        return dpi.run("fake,multisplit", {
            frags = 16,
            seqovl = 600,
            fake_host = "www.google.com",
            autottl = 2,
            ttl = 8,
            repeats = 5,
            fooling = "badseq",
            tls_mod = "rnd,dupsid,rndsni"
        })
    end

    -- Все остальные домены из hostlist идут по базовой стратегии BypassDPI
    return nil
end

function on_udp_packet(ctx)
    -- QUIC/HTTP3 (UDP 443) отдаём C-движку (поддерживает QUIC_FAKE RFC 9001, Block, Fragment и Pass)
    if ctx.is_quic then
        return nil
    end

    -- Discord Voice / WebRTC / STUN (актуальные диапазоны Flowseal v2.0; pad=0, чтобы не ломать AEAD/SRTP/STUN)
    if (ctx.dst_port >= 19294 and ctx.dst_port <= 19344)
        or (ctx.dst_port >= 50000 and ctx.dst_port <= 50100) then
        return dpi.udp_fake(6, 0, 0)
    end

    return nil
end
