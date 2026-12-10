-- BypassDPI 3.0 — Обфускация UDP / WireGuard / Discord Voice (zapret-obfs style)

dpi.log("udp_gaming_wg.lua активен: маскировка WireGuard + паддинг UDP VoIP")

function on_udp_packet(ctx)
    -- WireGuard хэндшейки (148B / 92B): 4 фейковых пакета с TTL=7 перед реальным
    if ctx.is_wg then
        return dpi.udp_fake(4, 7, 0)
    end

    -- Блокируем QUIC/443 для стабильного TCP+TLS обхода
    if ctx.is_quic then
        return dpi.drop()
    end

    -- Discord Voice (50000-65535): 6 фейков + паддинг 8 байт
    if ctx.dst_port >= 50000 and ctx.dst_port <= 65535 then
        return dpi.udp_fake(6, 0, 8)
    end

    return nil
end
