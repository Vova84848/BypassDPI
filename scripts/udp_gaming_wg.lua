-- BypassDPI 3.2 — Обфускация UDP / WireGuard / Discord Voice (Flowseal v2.0 + zapret-obfs)

dpi.log("udp_gaming_wg.lua активен: маскировка WireGuard + Discord Voice (19294-19344, 50000-65535)")

function on_udp_packet(ctx)
    -- WireGuard хэндшейки (148B / 92B): 4 фейковых пакета с TTL=7 перед реальным
    if ctx.is_wg then
        return dpi.udp_fake(4, 7, 0)
    end

    -- Блокируем QUIC/443 для стабильного TCP+TLS обхода
    if ctx.is_quic then
        return dpi.drop()
    end

    -- Discord Voice / WebRTC / STUN (19294-19344 и 50000-65535): 6 фейков без паддинга (pad=0, чтобы не ломать AEAD/SRTP/STUN)
    if (ctx.dst_port >= 19294 and ctx.dst_port <= 19344)
        or (ctx.dst_port >= 50000 and ctx.dst_port <= 65535) then
        return dpi.udp_fake(6, 0, 0)
    end

    return nil
end
