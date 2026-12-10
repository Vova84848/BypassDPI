-- BypassDPI 3.0 — HostFakeSplit с ротацией «белых» российских доменов (zapret2-style)

local decoys = { "ya.ru", "vk.com", "ozon.ru", "gosuslugi.ru", "max.ru", "sberbank.ru" }
local counter = 0

dpi.log("hostfakesplit_ru.lua активен: ротация приманок " .. table.concat(decoys, ", "))

function on_tls_client_hello(ctx)
    counter = counter + 1
    local decoy = decoys[(counter % #decoys) + 1]
    return dpi.run("hostfakesplit", {
        fake_host = decoy,
        autottl = 2,
        ttl = 8,
        repeats = 2,
        fooling = "badseq,badts",
        tls_mod = "rnd,dupsid,rndsni"
    })
end
