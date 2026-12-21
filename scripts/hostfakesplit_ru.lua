-- BypassDPI 3.2 — HostFakeSplit с ротацией проверенных приманок (Flowseal v2.0 / NAT-safe)

local decoys = { "www.google.com", "ya.ru", "ozon.ru", "max.ru", "vk.com", "sferum.ru", "gosuslugi.ru" }
local counter = 0

dpi.log("hostfakesplit_ru.lua активен: ротация приманок " .. table.concat(decoys, ", "))

function on_tls_client_hello(ctx)
    counter = counter + 1
    local decoy = decoys[(counter % #decoys) + 1]
    return dpi.run("hostfakesplit", {
        fake_host = decoy,
        autottl = 2,
        ttl = 8,
        repeats = 3,
        fooling = "md5sig,badts",
        tls_mod = "rnd,dupsid,rndsni"
    })
end
