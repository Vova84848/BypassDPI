-- BypassDPI 3.2 — Анти-16КБ шейпинг (FakedDisorder + SeqOvl=180 + WSSize=1:6 + YouTube WS)
-- Полезно против провайдеров, которые режут YouTube / Cloudflare / Hetzner после 16 КБ.

dpi.log("anti_16kb_throttle.lua активен: YouTube WS + fakeddisorder seqovl=180 + wssize=1:6")

function on_tls_client_hello(ctx)
    local sni = ctx.sni or ""

    -- Видеопоток YouTube (googlevideo): HostFakeSplit + WSSize=1:6 (Flowseal v2.0 YouTube WS)
    if dpi.match_domain(sni, "googlevideo.com") then
        return dpi.run("hostfakesplit", {
            fake_host = "www.google.com",
            autottl = 2,
            ttl = 8,
            repeats = 4,
            wssize = 1,
            wssize_scale = 6,
            fooling = "badseq,badts",
            tls_mod = "rnd,dupsid,rndsni"
        })
    end

    return dpi.run("fakeddisorder", {
        fake_host = "max.ru",
        autottl = 2,
        ttl = 7,
        repeats = 3,
        seqovl = 180,
        wssize = 1,
        wssize_scale = 6,
        fooling = "badseq,badts",
        tls_mod = "rnd,dupsid,rndsni"
    })
end
