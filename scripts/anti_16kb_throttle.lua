-- BypassDPI 3.0 — Анти-16КБ шейпинг (FakedDisorder + SeqOvl + DupSID + RndSNI)
-- Полезно против провайдеров, которые режут YouTube / Cloudflare после 16 КБ.

dpi.log("anti_16kb_throttle.lua активен: fakeddisorder + seqovl=24 + badts")

function on_tls_client_hello(ctx)
    return dpi.run("fakeddisorder", {
        autottl = 2,
        ttl = 7,
        repeats = 3,
        seqovl = 24,
        fooling = "badseq,badts",
        tls_mod = "rnd,dupsid,rndsni"
    })
end
