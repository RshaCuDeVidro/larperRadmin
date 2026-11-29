//! Painel Web local (opcional) para acompanhar o larperRadmin pelo celular na mesma rede Wi-Fi.
//! Serve uma página HTML/JS responsiva em `GET /`, o estado JSON em `GET /api/status` e ações
//! rápidas em `POST /api/ping?rid=...` e `POST /api/toggle`.
//!
//! A proteção: o painel escuta só no endereço da rede local (nunca no IP virtual: os peers da
//! VPN não chegam nele), e toda chamada `/api/` exige a chave de acesso no cabeçalho
//! `X-Larper-Token`. A chave vai na URL que o larperRadmin mostra (`?t=...`); a página a lê uma
//! vez e manda em cada pedido. Por ser um cabeçalho próprio, o navegador pergunta antes de
//! mandá-lo de outro site (o preflight CORS), e o painel recusa: um site qualquer não consegue
//! disparar o POST. O `Host` tem de ser o próprio ip:porta do painel (contra DNS rebinding).
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const log = std.log.scoped(.web);

pub const porta_padrao: u16 = 8765;
/// A chave de acesso: 16 bytes sorteados, em hex.
pub const tam_token = 32;
/// Conexões atendidas ao mesmo tempo; as que passam disso fecham na hora.
pub const max_conexoes = 8;
/// O tempo de uma conexão inteira (ler o pedido e responder). Um cliente lento ou parado não
/// segura o painel, e desligar o painel não espera por ele.
pub const prazo_conexao: Io.Duration = .fromSeconds(10);
const max_cabecalhos = 48;

pub const Fonte = struct {
    ctx: *anyopaque,
    estadoJson: *const fn (ctx: *anyopaque, arena: std.mem.Allocator) ?[]u8,
    pingar: *const fn (ctx: *anyopaque, rid: u64) bool,
    alternarConexao: *const fn (ctx: *anyopaque) void,
};

/// Uma chave de acesso nova.
pub fn gerarToken(io: Io) [tam_token]u8 {
    var b: [tam_token / 2]u8 = undefined;
    io.random(&b);
    return std.fmt.bytesToHex(b, .lower);
}

/// Uma chave guardada que ainda serve (hex minúsculo, do tamanho certo).
pub fn tokenValido(t: []const u8) bool {
    if (t.len != tam_token) return false;
    for (t) |ch| if (!std.ascii.isDigit(ch) and !(ch >= 'a' and ch <= 'f')) return false;
    return true;
}

/// A chave que veio no pedido confere com a do painel (comparação em tempo constante).
pub fn tokenConfere(recebido: []const u8, esperado: *const [tam_token]u8) bool {
    if (recebido.len != tam_token) return false;
    var dif: u8 = 0;
    for (recebido, esperado) |a, b| dif |= a ^ b;
    return dif == 0;
}

/// O `Host` do pedido é o próprio painel: `ip:porta` e, escutando no loopback, também
/// `localhost:porta`. Um nome de outro domínio que aponte para cá (DNS rebinding) não passa.
pub fn hostConfere(host: []const u8, ip: [4]u8, porta: u16) bool {
    var b: [32]u8 = undefined;
    const esperado = std.fmt.bufPrint(&b, "{d}.{d}.{d}.{d}:{d}", .{ ip[0], ip[1], ip[2], ip[3], porta }) catch return false;
    if (std.mem.eql(u8, host, esperado)) return true;
    if (ip[0] != 127) return false;
    const local = std.fmt.bufPrint(&b, "localhost:{d}", .{porta}) catch return false;
    return std.ascii.eqlIgnoreCase(host, local);
}

/// A `Origin` que um navegador manda num pedido feito pela própria página do painel.
pub fn origemConfere(origem: []const u8, ip: [4]u8, porta: u16) bool {
    const pre = "http://";
    if (!std.mem.startsWith(u8, origem, pre)) return false;
    return hostConfere(origem[pre.len..], ip, porta);
}

/// Descobre o IPv4 da rede local (Wi-Fi/Ethernet) abrindo um `connect` UDP, que não manda
/// nenhum pacote.
pub fn ipLan(io: Io) ?[4]u8 {
    const alvo: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 1, 1, 1, 1 }, .port = 53 } };
    const st = alvo.connect(io, .{ .mode = .dgram }) catch return null;
    defer st.close(io);
    return switch (st.socket.address) {
        .ip4 => |a| a.bytes,
        .ip6 => null,
    };
}

/// Onde o painel escuta: o IPv4 da rede local, nunca um da faixa da VPN (26.0.0.0/8) nem o
/// próprio VIP; sem rede local, só o loopback.
pub fn escolherIp(io: Io, vip: ?[4]u8) [4]u8 {
    const lo = [4]u8{ 127, 0, 0, 1 };
    const ip = ipLan(io) orelse return lo;
    return if (ipServe(ip, vip)) ip else lo;
}

fn ipServe(ip: [4]u8, vip: ?[4]u8) bool {
    if (ip[0] == 26 or ip[0] == 0 or ip[0] == 127 or ip[0] >= 224) return false;
    if (vip) |v| if (std.mem.eql(u8, &v, &ip)) return false;
    return true;
}

/// Abre a escuta do painel em `ip:porta`. Chamado por quem liga o painel, antes da tarefa: um
/// erro aqui (porta ocupada, endereço que sumiu) volta na hora, e o painel fica desligado.
pub fn abrir(io: Io, ip: [4]u8, porta: u16) Io.net.IpAddress.ListenError!Io.net.Server {
    const addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = ip, .port = porta } };
    // No Windows, o SO_REUSEADDR deixaria outro programa escutar na mesma porta.
    return addr.listen(io, .{ .reuse_address = builtin.os.tag != .windows });
}

/// O painel no ar: a escuta (de `abrir`), o endereço, a chave e de onde vêm os dados.
pub const Painel = struct {
    io: Io,
    gpa: std.mem.Allocator,
    server: Io.net.Server,
    ip: [4]u8,
    porta: u16,
    token: [tam_token]u8,
    fonte: Fonte,
    ativos: std.atomic.Value(u32) = .init(0),

    /// Atende até ser cancelado; cada conexão numa tarefa própria, com prazo. Fecha a escuta ao
    /// sair (a tarefa é dona dela).
    pub fn servir(p: *Painel) Io.Cancelable!void {
        defer p.server.deinit(p.io);
        var grupo: Io.Group = .init;
        defer grupo.cancel(p.io);
        log.info("painel web local no ar em {d}.{d}.{d}.{d}:{d}", .{ p.ip[0], p.ip[1], p.ip[2], p.ip[3], p.porta });
        while (true) {
            const st = p.server.accept(p.io) catch |e| switch (e) {
                error.Canceled => return error.Canceled,
                else => {
                    // Sem descritores, por exemplo: não gira em falso.
                    try p.io.sleep(.fromMilliseconds(100), .awake);
                    continue;
                },
            };
            if (p.ativos.fetchAdd(1, .monotonic) >= max_conexoes) {
                _ = p.ativos.fetchSub(1, .monotonic);
                st.close(p.io);
                continue;
            }
            grupo.concurrent(p.io, conexao, .{ p, st }) catch {
                _ = p.ativos.fetchSub(1, .monotonic);
                st.close(p.io);
            };
        }
    }

    /// Uma conexão: o atendimento corre contra o prazo; o que perder é cancelado. O socket só
    /// fecha depois que o atendimento terminou.
    fn conexao(p: *Painel, st: Io.net.Stream) Io.Cancelable!void {
        defer _ = p.ativos.fetchSub(1, .monotonic);
        defer st.close(p.io);
        const U = union(enum) { feito: Io.Cancelable!void, prazo: Io.Cancelable!void };
        var fila: [2]U = undefined;
        var sel: Io.Select(U) = .init(p.io, &fila);
        defer sel.cancelDiscard();
        sel.concurrent(.feito, atender, .{ p, st }) catch return;
        sel.concurrent(.prazo, Io.sleep, .{ p.io, prazo_conexao, .awake }) catch return;
        _ = try sel.await();
    }
};

/// Lê uma linha do pedido (sem o `\r\n`). null: a conexão acabou ou a linha não cabe.
fn lerLinha(sr: *Io.net.Stream.Reader) Io.Cancelable!?[]const u8 {
    const l = sr.interface.takeDelimiterInclusive('\n') catch {
        if (sr.err) |e| if (e == error.Canceled) return error.Canceled;
        return null;
    };
    return std.mem.trimEnd(u8, l, "\r\n");
}

fn copiar(buf: []u8, s: []const u8) ?[]const u8 {
    if (s.len > buf.len) return null;
    @memcpy(buf[0..s.len], s);
    return buf[0..s.len];
}

fn parametro(consulta: []const u8, nome: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, consulta, '&');
    while (it.next()) |par| {
        if (par.len > nome.len and std.mem.startsWith(u8, par, nome) and par[nome.len] == '=') return par[nome.len + 1 ..];
    }
    return null;
}

fn atender(p: *Painel, st: Io.net.Stream) Io.Cancelable!void {
    const io = p.io;
    var rb: [4096]u8 = undefined;
    var wb: [8192]u8 = undefined;
    var sr = st.reader(io, &rb);
    var sw = st.writer(io, &wb);

    // A linha do pedido e os cabeçalhos que interessam, copiados (o buffer do leitor muda).
    var met_buf: [8]u8 = undefined;
    var alvo_buf: [256]u8 = undefined;
    const primeira = (try lerLinha(&sr)) orelse return;
    var partes = std.mem.splitScalar(u8, primeira, ' ');
    const metodo = copiar(&met_buf, partes.next() orelse return) orelse return;
    const alvo = copiar(&alvo_buf, partes.next() orelse return) orelse
        return enviar(&sw, "414 URI Too Long", "text/plain; charset=utf-8", "pedido longo demais");
    var host_buf: [64]u8 = undefined;
    var host: []const u8 = "";
    var tok_buf: [64]u8 = undefined;
    var tok: []const u8 = "";
    var orig_buf: [96]u8 = undefined;
    var origem: ?[]const u8 = null;
    var n: usize = 0;
    while (true) : (n += 1) {
        if (n == max_cabecalhos) return enviar(&sw, "431 Request Header Fields Too Large", "text/plain; charset=utf-8", "cabeçalhos demais");
        const l = (try lerLinha(&sr)) orelse return;
        if (l.len == 0) break;
        const c = std.mem.findScalar(u8, l, ':') orelse continue;
        const nome = std.mem.trim(u8, l[0..c], " \t");
        const valor = std.mem.trim(u8, l[c + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(nome, "host")) {
            host = copiar(&host_buf, valor) orelse "";
        } else if (std.ascii.eqlIgnoreCase(nome, "x-larper-token")) {
            tok = copiar(&tok_buf, valor) orelse "";
        } else if (std.ascii.eqlIgnoreCase(nome, "origin")) {
            origem = copiar(&orig_buf, valor) orelse "?";
        }
    }

    if (!hostConfere(host, p.ip, p.porta)) return enviar(&sw, "421 Misdirected Request", "text/plain; charset=utf-8", "host recusado");
    if (origem) |o| if (!origemConfere(o, p.ip, p.porta)) return enviar(&sw, "403 Forbidden", "text/plain; charset=utf-8", "origem recusada");
    const q = std.mem.findScalar(u8, alvo, '?');
    const rota = alvo[0 .. q orelse alvo.len];
    const consulta = if (q) |i| alvo[i + 1 ..] else "";
    const get = std.mem.eql(u8, metodo, "GET");
    const post = std.mem.eql(u8, metodo, "POST");
    const json = "application/json; charset=utf-8";

    if (!std.mem.startsWith(u8, rota, "/api/")) {
        if (get and (std.mem.eql(u8, rota, "/") or std.mem.eql(u8, rota, "/index.html")))
            return enviar(&sw, "200 OK", "text/html; charset=utf-8", html_painel);
        return enviar(&sw, "404 Not Found", "text/plain; charset=utf-8", "not found");
    }
    // A API só com a chave. O preflight de outro site (um OPTIONS, sem a chave) também para aqui.
    if (!tokenConfere(tok, &p.token)) return enviar(&sw, "401 Unauthorized", json, "{\"erro\":\"chave\"}");
    if (get and std.mem.eql(u8, rota, "/api/status")) {
        var arena: std.heap.ArenaAllocator = .init(p.gpa);
        defer arena.deinit();
        if (p.fonte.estadoJson(p.fonte.ctx, arena.allocator())) |corpo|
            return enviar(&sw, "200 OK", json, corpo);
        return enviar(&sw, "500 Internal Server Error", json, "{\"erro\":true}");
    }
    if (post and std.mem.eql(u8, rota, "/api/ping")) {
        const rid = std.fmt.parseInt(u64, parametro(consulta, "rid") orelse "", 10) catch 0;
        const ok = rid != 0 and p.fonte.pingar(p.fonte.ctx, rid);
        return enviar(&sw, "200 OK", json, if (ok) "{\"ok\":true}" else "{\"ok\":false}");
    }
    if (post and std.mem.eql(u8, rota, "/api/toggle")) {
        p.fonte.alternarConexao(p.fonte.ctx);
        return enviar(&sw, "200 OK", json, "{\"ok\":true}");
    }
    return enviar(&sw, "404 Not Found", json, "{\"erro\":\"rota\"}");
}

/// Manda a resposta inteira. Um erro de escrita só encerra a conexão; o cancelamento sobe.
fn enviar(sw: *Io.net.Stream.Writer, status: []const u8, tipo: []const u8, corpo: []const u8) Io.Cancelable!void {
    const w = &sw.interface;
    escrever(w, status, tipo, corpo) catch {
        if (sw.err) |e| if (e == error.Canceled) return error.Canceled;
    };
}

fn escrever(w: *Io.Writer, status: []const u8, tipo: []const u8, corpo: []const u8) Io.Writer.Error!void {
    try w.print("HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nCache-Control: no-store\r\n", .{ status, tipo, corpo.len });
    try w.writeAll("X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n");
    try w.writeAll("Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n");
    try w.writeAll("Connection: close\r\n\r\n");
    try w.writeAll(corpo);
    try w.flush();
}

const html_painel =
    \\<!doctype html>
    \\<html lang="pt-BR"><head>
    \\<meta charset="utf-8">
    \\<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
    \\<meta name="color-scheme" content="dark light">
    \\<meta name="theme-color" content="#0d1017" media="(prefers-color-scheme: dark)">
    \\<meta name="theme-color" content="#f4f4f8" media="(prefers-color-scheme: light)">
    \\<meta name="apple-mobile-web-app-capable" content="yes">
    \\<meta name="referrer" content="no-referrer">
    \\<title>larperRadmin</title>
    \\<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='9' fill='%238b7cf6'/><circle cx='16' cy='16' r='6' fill='none' stroke='white' stroke-width='3'/></svg>">
    \\<style>
    \\:root{
    \\  --bg:#0d1017;--sf:#141921;--el:#1b212b;--ov:#222935;
    \\  --tx:#e8ebf1;--mu:#9ea6b6;--fa:#697184;
    \\  --ac:#8b7cf6;--act:#fff;--ok:#3dd68c;--wa:#f2b64c;--er:#ef5b6b;
    \\  --bd:rgba(255,255,255,.07);--hv:rgba(255,255,255,.035);--sel:rgba(139,124,246,.14);
    \\  --g1:rgba(139,124,246,.13);--g2:rgba(61,214,140,.05);
    \\  --sh:0 12px 32px rgba(0,0,0,.45);--avl:74%;--ava:.16;
    \\  --sans:Inter,"Inter Variable",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
    \\  --mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
    \\}
    \\@media (prefers-color-scheme:light){:root{
    \\  --bg:#f4f4f8;--sf:#fff;--el:#f1f1f6;--ov:#fff;
    \\  --tx:#1b1d27;--mu:#5d6275;--fa:#9599a9;
    \\  --ac:#6c5ce7;--ok:#16a463;--wa:#cf870b;--er:#e0444f;
    \\  --bd:rgba(27,29,39,.09);--hv:rgba(27,29,39,.035);--sel:rgba(108,92,231,.10);
    \\  --g1:rgba(108,92,231,.10);--g2:rgba(22,164,99,.05);
    \\  --sh:0 8px 24px rgba(27,29,39,.10);--avl:38%;--ava:.13;
    \\}}
    \\*{box-sizing:border-box;margin:0}
    \\html{-webkit-text-size-adjust:100%}
    \\body{background:var(--bg);color:var(--tx);font:14px/1.45 var(--sans);min-height:100vh;padding:max(16px,env(safe-area-inset-top)) 16px calc(28px + env(safe-area-inset-bottom));-webkit-tap-highlight-color:transparent}
    \\body::before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;background:radial-gradient(70% 45% at 10% -5%,var(--g1),transparent 70%),radial-gradient(55% 40% at 105% 5%,var(--g2),transparent 70%)}
    \\svg{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex:none}
    \\button{font:inherit;color:inherit}
    \\button:focus-visible,input:focus-visible{outline:2px solid var(--ac);outline-offset:2px}
    \\main{max-width:560px;margin:0 auto;display:flex;flex-direction:column;gap:12px}
    \\.card{background:var(--sf);border:1px solid var(--bd);border-radius:12px}
    \\
    \\.hero{padding:16px;display:flex;flex-direction:column;gap:14px;box-shadow:var(--sh)}
    \\.top{display:flex;align-items:center;gap:12px}
    \\.who{display:flex;align-items:center;gap:12px;min-width:0;flex:1}
    \\.logo{width:42px;height:42px;border-radius:12px;background:var(--ac);color:var(--act);display:grid;place-items:center;flex:none;position:relative}
    \\.logo svg{width:20px;height:20px;stroke-width:2.4}
    \\.logo .st{position:absolute;right:-4px;bottom:-4px;width:14px;height:14px;border-radius:50%;border:3px solid var(--sf);background:var(--fa)}
    \\.st.ok{background:var(--ok)}.st.wa{background:var(--wa)}.st.er{background:var(--er)}
    \\.nome{font-weight:650;font-size:16px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    \\.estado{color:var(--mu);font-size:13px}
    \\.ip{appearance:none;border:1px solid var(--bd);background:var(--el);border-radius:10px;padding:12px 14px;display:flex;align-items:center;justify-content:space-between;gap:10px;cursor:pointer;text-align:left}
    \\.ip b{font:600 22px/1.1 var(--mono);letter-spacing:-.01em;font-variant-numeric:tabular-nums}
    \\.ip span{font-size:12px;color:var(--fa);display:flex;align-items:center;gap:6px;white-space:nowrap}
    \\.ip:active{background:var(--hv)}
    \\.nota{font-size:12.5px;color:var(--wa)}
    \\
    \\.btn{appearance:none;border:0;border-radius:9px;padding:10px 14px;font-weight:600;font-size:13px;line-height:1;display:inline-flex;align-items:center;gap:7px;cursor:pointer;background:var(--ac);color:var(--act);transition:background .15s,transform .1s;white-space:nowrap}
    \\.btn:active{transform:scale(.97)}
    \\.btn.sec{background:var(--el);color:var(--tx);border:1px solid var(--bd)}
    \\.btn.perigo{background:var(--er);color:#fff}
    \\.btn:disabled{opacity:.45;cursor:default;transform:none}
    \\
    \\.stats{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
    \\@media (min-width:440px){.stats{grid-template-columns:repeat(4,minmax(0,1fr))}}
    \\.stat{padding:11px 12px}
    \\.stat .k{font-size:10.5px;color:var(--fa);text-transform:uppercase;letter-spacing:.07em;font-weight:650}
    \\.stat .v{font:600 18px/1.2 var(--mono);margin-top:5px;font-variant-numeric:tabular-nums;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    \\.stat .v.t{font-family:var(--sans);font-size:16px;line-height:1.35}
    \\.stat .s{font-size:12px;color:var(--mu);margin-top:1px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    \\.v.ok{color:var(--ok)}
    \\
    \\.barra{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
    \\.seg{display:flex;background:var(--el);border:1px solid var(--bd);border-radius:10px;padding:3px;flex:1 1 230px}
    \\.seg button{appearance:none;border:0;background:none;color:var(--mu);font-weight:600;font-size:12.5px;padding:7px 10px;border-radius:7px;cursor:pointer;flex:1}
    \\.seg button.on{background:var(--sf);color:var(--tx);box-shadow:0 1px 3px rgba(0,0,0,.22)}
    \\.busca{flex:1 1 230px;min-width:0;display:flex;align-items:center;gap:8px;background:var(--el);border:1px solid var(--bd);border-radius:10px;padding:0 11px;color:var(--fa)}
    \\.busca input{appearance:none;border:0;background:none;outline:0;flex:1;min-width:0;color:var(--tx);font:16px var(--sans);padding:8px 0}
    \\.busca input::placeholder{color:var(--fa)}
    \\.busca:focus-within{border-color:var(--ac)}
    \\
    \\.rede{overflow:hidden}
    \\.rh{appearance:none;border:0;background:none;width:100%;display:flex;align-items:center;gap:8px;padding:12px 14px;cursor:pointer;text-align:left}
    \\.rh .chev{color:var(--fa);transition:transform .15s}
    \\.rede:not(.fechada) .rh .chev{transform:rotate(90deg)}
    \\.rt{display:flex;flex-wrap:wrap;align-items:center;gap:5px 7px;flex:1;min-width:0}
    \\.rn{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%}
    \\.badge{font-size:11px;font-weight:600;color:var(--mu);background:var(--el);border:1px solid var(--bd);padding:2px 7px;border-radius:99px;display:inline-flex;align-items:center;gap:4px;flex:none}
    \\.badge svg{width:11px;height:11px}
    \\.badge.pausa{color:var(--wa)}
    \\.rc{font:12px var(--mono);color:var(--fa);flex:none;padding-left:6px}
    \\.rc b{color:var(--tx);font-weight:600}
    \\.lista{border-top:1px solid var(--bd)}
    \\.rede.pausada .lista{opacity:.55}
    \\.peer+.peer{border-top:1px solid var(--bd)}
    \\.pr{appearance:none;border:0;background:none;width:100%;display:flex;align-items:center;gap:11px;padding:10px 14px;cursor:pointer;text-align:left}
    \\.pr:hover,.peer.aberto{background:var(--hv)}
    \\.av{width:34px;height:34px;border-radius:50%;display:grid;place-items:center;font-weight:650;font-size:14px;flex:none;position:relative;background:hsl(var(--h) 60% 55% / var(--ava));color:hsl(var(--h) 65% var(--avl))}
    \\.dot{position:absolute;right:-2px;bottom:-2px;width:12px;height:12px;border-radius:50%;border:2.5px solid var(--sf);background:var(--fa)}
    \\.dot.ok{background:var(--ok)}.dot.wa{background:var(--wa)}
    \\.dot.id{background:var(--sf);box-shadow:inset 0 0 0 2px var(--ok)}
    \\.peer.off .av,.peer.off .pm{opacity:.45}
    \\.pm{flex:1;min-width:0;display:flex;flex-direction:column;gap:1px}
    \\.pn{font-weight:550;display:flex;flex-wrap:wrap;align-items:center;gap:3px 6px;min-width:0}
    \\.nm{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%}
    \\.pi{font:12px var(--mono);color:var(--fa)}
    \\.lado{display:flex;flex-direction:column;align-items:flex-end;gap:2px;flex:none}
    \\.tag{font-size:11px;font-weight:600;color:var(--fa)}
    \\.tag.dir{color:var(--ok)}.tag.relay{color:var(--wa)}
    \\.ms{font:600 13px var(--mono);font-variant-numeric:tabular-nums}
    \\.q-ok{color:var(--ok)}.q-wa{color:var(--wa)}.q-er{color:var(--er)}
    \\.lan{font-size:10.5px;font-weight:650;color:var(--ac);background:var(--sel);padding:2px 7px;border-radius:99px;white-space:nowrap;flex:none}
    \\.mini{font-size:10.5px;color:var(--mu);border:1px solid var(--bd);padding:1px 5px;border-radius:5px;flex:none}
    \\.det{padding:0 14px 14px 59px}
    \\.det dl{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px 14px;margin-bottom:12px}
    \\.det dt{font-size:10.5px;color:var(--fa);text-transform:uppercase;letter-spacing:.06em;font-weight:650}
    \\.det dd{margin:2px 0 0;font:13px var(--mono);overflow-wrap:anywhere}
    \\.acoes{display:flex;gap:8px;flex-wrap:wrap}
    \\.mais{appearance:none;border:0;border-top:1px solid var(--bd);background:none;width:100%;padding:11px;font-size:12.5px;font-weight:600;color:var(--mu);cursor:pointer}
    \\.vazio{padding:18px 14px;color:var(--mu);font-size:13px;text-align:center}
    \\.aviso{padding:10px 14px;border-radius:10px;background:rgba(239,91,107,.12);color:var(--er);border:1px solid rgba(239,91,107,.25);font-size:13px;font-weight:550}
    \\.toast{position:fixed;left:50%;bottom:calc(20px + env(safe-area-inset-bottom));transform:translate(-50%,16px);opacity:0;background:var(--ov);color:var(--tx);border:1px solid var(--bd);box-shadow:var(--sh);padding:10px 16px;border-radius:10px;font-size:13px;font-weight:550;transition:opacity .2s,transform .2s;pointer-events:none;max-width:calc(100% - 32px);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    \\.toast.on{opacity:1;transform:translate(-50%,0)}
    \\footer{text-align:center;color:var(--fa);font-size:11.5px;padding-top:4px}
    \\[hidden]{display:none!important}
    \\@media (prefers-reduced-motion:reduce){*{transition:none!important}}
    \\</style></head><body>
    \\<main>
    \\<div class="aviso" id="aviso" hidden>Sem resposta do larperRadmin. Tentando de novo…</div>
    \\<section class="card hero">
    \\  <div class="top">
    \\    <div class="who">
    \\      <div class="logo"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8"/></svg><i class="st" id="st"></i></div>
    \\      <div style="min-width:0"><div class="nome" id="nome">larperRadmin</div><div class="estado" id="estado">Carregando…</div></div>
    \\    </div>
    \\    <button class="btn sec" id="tog" disabled>…</button>
    \\  </div>
    \\  <button class="ip" id="ip" data-copy=""><b>—</b><span><svg viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>Copiar</span></button>
    \\  <div class="nota" id="nota" hidden></div>
    \\</section>
    \\<section class="stats">
    \\  <div class="card stat"><div class="k">Túneis</div><div class="v" id="s-tun">0</div><div class="s" id="s-tun2">—</div></div>
    \\  <div class="card stat"><div class="k">Servidor</div><div class="v" id="s-srv">—</div><div class="s">latência</div></div>
    \\  <div class="card stat"><div class="k">Escudo</div><div class="v t" id="s-esc">—</div><div class="s" id="s-esc2">redes públicas</div></div>
    \\  <div class="card stat"><div class="k">DNS</div><div class="v t" id="s-dns">—</div><div class="s">nomes .larper</div></div>
    \\</section>
    \\<div class="barra" id="barra" hidden>
    \\  <div class="seg" id="seg"><button data-f="todos" class="on">Todos</button><button data-f="online">Online</button><button data-f="tunel">Com túnel</button></div>
    \\  <label class="busca"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg><input id="q" type="search" placeholder="Buscar nome ou IP" autocomplete="off" spellcheck="false"></label>
    \\</div>
    \\<div id="redes"></div>
    \\<footer>Atualiza sozinho a cada 2 s</footer>
    \\</main>
    \\<div class="toast" id="toast" role="status"></div>
    \\<script>
    \\const $=s=>document.querySelector(s);
    \\// A chave de acesso vem na URL (?t=...) uma vez; fica na memória e na sessão desta aba.
    \\const TK=(()=>{let t='';try{t=new URLSearchParams(location.search).get('t')||''}catch(e){}
    \\ try{if(t)sessionStorage.setItem('larper.t',t);else t=sessionStorage.getItem('larper.t')||''}catch(e){}
    \\ return t})();
    \\const api=(url,op)=>fetch(url,Object.assign({cache:'no-store',headers:{'X-Larper-Token':TK}},op||{}));
    \\const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    \\const I={
    \\ chev:'<svg class="chev" viewBox="0 0 24 24"><path d="m9 6 6 6-6 6"/></svg>',
    \\ lock:'<svg viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
    \\ pause:'<svg viewBox="0 0 24 24"><path d="M9 5v14M15 5v14"/></svg>',
    \\ copy:'<svg viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>',
    \\ ping:'<svg viewBox="0 0 24 24"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg>',
    \\ power:'<svg viewBox="0 0 24 24"><path d="M12 3v8"/><path d="M6.3 6.8a8 8 0 1 0 11.4 0"/></svg>'
    \\};
    \\const ESTADOS={online:['Conectado','ok'],conectando:['Conectando…','wa'],espera:['Reconectando…','wa'],parado:['Desconectado',''],sem_identidade:['Sem identidade','er']};
    \\const ui={filtro:'todos',busca:'',fechadas:new Set(),offline:new Set(),aberto:null,confirma:0,pingando:{}};
    \\try{ui.filtro=localStorage.getItem('larper.filtro')||'todos'}catch(e){}
    \\let dados=null,timer=0,falhas=0,negado=false;
    \\
    \\const hue=s=>{let h=7;for(const c of String(s))h=(h*31+c.codePointAt(0))%360;return h};
    \\const inicial=s=>esc(([...String(s||'?').trim()][0]||'?').toUpperCase());
    \\const qual=ms=>ms<=0?'':ms<80?'ok':ms<160?'wa':'er';
    \\const vivo=p=>p.online||p.conectado;
    \\const bps=n=>n<1024?n+' B/s':n<1048576?(n/1024).toFixed(n<10240?1:0)+' KB/s':(n/1048576).toFixed(1)+' MB/s';
    \\const dur=s=>s<60?s+' s':s<3600?Math.floor(s/60)+' min':Math.floor(s/3600)+' h '+Math.floor(s%3600/60)+' min';
    \\const pct=pm=>(pm/10).toFixed(1).replace(/\.0$/,'')+'%';
    \\
    \\function toast(t){const e=$('#toast');e.textContent=t;e.classList.add('on');clearTimeout(toast.t);toast.t=setTimeout(()=>e.classList.remove('on'),1800)}
    \\async function copiar(t){
    \\ try{
    \\  if(navigator.clipboard&&window.isSecureContext)await navigator.clipboard.writeText(t);
    \\  else{const a=document.createElement('textarea');a.value=t;a.setAttribute('readonly','');a.style.cssText='position:fixed;opacity:0';document.body.appendChild(a);a.select();document.execCommand('copy');a.remove()}
    \\  toast('Copiado: '+t)
    \\ }catch(e){toast('Não deu para copiar')}
    \\}
    \\
    \\function peer(n,p){
    \\ const k=n.nome+'|'+p.rid,ab=ui.aberto===k,on=vivo(p),relay=p.rota==='relay';
    \\ const dot=p.conectado?(relay?'wa':'ok'):on?'id':'';
    \\ const lado=p.conectado
    \\  ?'<span class="tag '+(relay?'relay':'dir')+'">'+(relay?'Relay':'Direto')+'</span><span class="ms q-'+qual(p.ms)+'">'+(p.ms?p.ms+' ms':'—')+'</span>'
    \\  :'<span class="tag">'+(on?'Sem túnel':'Offline')+'</span>';
    \\ const papel=p.papel==='admin'||p.papel==='pendente'?'<span class="mini">'+p.papel+'</span>':'';
    \\ const lan=p.lan_porta?'<span class="lan">'+esc(p.lan_jogo||'LAN')+' :'+p.lan_porta+'</span>':'';
    \\ let det='';
    \\ if(ab){
    \\  const c=(a,b)=>'<div><dt>'+a+'</dt><dd>'+b+'</dd></div>';
    \\  let dl=c('IP',esc(p.ip||'—'));
    \\  if(p.conectado)dl+=c('Rota',relay?'Relay':'Direto '+esc((p.rota||'').toUpperCase()))+c('Latência',p.ms?p.ms+' ms':'—')+c('Jitter',p.jitter_ms+' ms')+c('Perda',pct(p.perda_pm))+c('Tráfego','↓ '+bps(p.rx)+'<br>↑ '+bps(p.tx))+c('Túnel aberto há',dur(p.segundos));
    \\  else dl+=c('Situação',on?'Online, sem túnel':'Offline');
    \\  if(p.lan_porta)dl+=c('Servidor na LAN',esc(p.lan_jogo||'Jogo')+' :'+p.lan_porta);
    \\  const pg=ui.pingando[p.rid]>Date.now();
    \\  det='<div class="det"><dl>'+dl+'</dl><div class="acoes">'
    \\   +(p.ip?'<button class="btn sec" data-copy="'+esc(p.ip)+'">'+I.copy+'Copiar IP</button>':'')
    \\   +'<button class="btn sec" data-ping="'+esc(p.rid)+'"'+(p.conectado&&!pg?'':' disabled')+'>'+I.ping+(pg?'Pingando…':'Ping')+'</button></div></div>';
    \\ }
    \\ return '<div class="peer'+(on?'':' off')+(ab?' aberto':'')+'"><button class="pr" data-k="'+esc(k)+'" aria-expanded="'+ab+'">'
    \\  +'<span class="av" style="--h:'+hue(p.nome||'')+'">'+inicial(p.nome)+'<i class="dot '+dot+'"></i></span>'
    \\  +'<span class="pm"><span class="pn"><span class="nm">'+esc(p.nome||'?')+'</span>'+papel+lan+'</span><span class="pi">'+esc(p.ip||'')+'</span></span>'
    \\  +'<span class="lado">'+lado+'</span></button>'+det+'</div>';
    \\}
    \\
    \\function render(){
    \\ const d=dados;if(!d)return;
    \\ const [txt,cls]=ESTADOS[d.conexao]||[d.conexao,''];
    \\ $('#nome').textContent=d.nome||'larperRadmin';
    \\ $('#estado').textContent=txt;
    \\ $('#st').className='st '+cls;
    \\ const ip=$('#ip');ip.querySelector('b').textContent=d.ip||'—';ip.dataset.copy=d.ip||'';
    \\ const tog=$('#tog'),ligado=d.conexao!=='parado'&&d.conexao!=='sem_identidade';
    \\ tog.disabled=d.conexao==='sem_identidade';
    \\ if(ui.confirma>Date.now()){tog.className='btn perigo';tog.innerHTML=I.power+'Confirmar'}
    \\ else{tog.className=ligado?'btn sec':'btn';tog.innerHTML=I.power+(ligado?'Desconectar':'Conectar')}
    \\ const nota=$('#nota'),rv=d.rede_virtual;
    \\ nota.hidden=!(rv==='sem_permissao'||rv==='indisponivel');
    \\ nota.textContent=rv==='sem_permissao'?'O larperd está sem permissão para criar a interface de rede neste computador.':'A interface de rede virtual não está disponível neste computador.';
    \\
    \\ const redes=d.redes||[],tun=new Set(),onl=new Set();
    \\ for(const n of redes)for(const p of n.peers||[]){if(p.conectado)tun.add(p.rid);if(vivo(p))onl.add(p.rid)}
    \\ $('#s-tun').textContent=tun.size;
    \\ $('#s-tun2').textContent=onl.size+' online';
    \\ $('#s-srv').textContent=d.servidor_ms?d.servidor_ms+' ms':'—';
    \\ const e=$('#s-esc');e.textContent=d.escudo?'Ligado':'Desligado';e.classList.toggle('ok',!!d.escudo);
    \\ $('#s-esc2').textContent=d.escudo?(d.escudo_bloqueados||0)+' bloqueados':'redes públicas';
    \\ const ds=$('#s-dns');ds.textContent=d.dns_ativo?'Ativo':'Desligado';ds.classList.toggle('ok',!!d.dns_ativo);
    \\
    \\ $('#barra').hidden=!redes.length;
    \\ for(const b of document.querySelectorAll('#seg button'))b.classList.toggle('on',b.dataset.f===ui.filtro);
    \\
    \\ const termo=ui.busca.trim().toLowerCase();
    \\ let html='';
    \\ for(const n of redes){
    \\  const ps=n.peers||[],fechada=ui.fechadas.has(n.nome)&&!termo;
    \\  let vis=ps.filter(p=>ui.filtro==='tunel'?p.conectado:ui.filtro==='online'?vivo(p):true);
    \\  if(termo)vis=vis.filter(p=>String(p.nome||'').toLowerCase().includes(termo)||String(p.ip||'').includes(termo));
    \\  if(termo&&!vis.length)continue;
    \\  let ocultos=0;
    \\  if(!termo&&ui.filtro==='todos'&&!ui.offline.has(n.nome)){const v=vis.filter(vivo);ocultos=vis.length-v.length;vis=v}
    \\  const badges=(n.privada?'<span class="badge">'+I.lock+'Privada</span>':'')
    \\   +(n.pausada?'<span class="badge pausa">'+I.pause+'Pausada</span>':'')
    \\   +(n.papel==='admin'?'<span class="badge">Admin</span>':n.papel==='pendente'?'<span class="badge">Pendente</span>':'');
    \\  html+='<section class="card rede'+(fechada?' fechada':'')+(n.pausada?' pausada':'')+'">'
    \\   +'<button class="rh" data-rede="'+esc(n.nome)+'" aria-expanded="'+!fechada+'">'+I.chev+'<span class="rt"><span class="rn">'+esc(n.nome)+'</span>'+badges+'</span>'
    \\   +'<span class="rc"><b>'+ps.filter(vivo).length+'</b>/'+ps.length+'</span></button>';
    \\  if(!fechada){
    \\   html+='<div class="lista">'+(vis.length?vis.map(p=>peer(n,p)).join(''):'<div class="vazio">'+(ps.length?'Ninguém aqui com esse filtro.':'Só você nesta rede por enquanto.')+'</div>')+'</div>';
    \\   if(ocultos)html+='<button class="mais" data-off="'+esc(n.nome)+'">Mostrar '+ocultos+' offline</button>';
    \\   else if(!termo&&ui.filtro==='todos'&&ui.offline.has(n.nome))html+='<button class="mais" data-off="'+esc(n.nome)+'">Ocultar offline</button>';
    \\  }
    \\  html+='</section>';
    \\ }
    \\ if(!html)html='<div class="card vazio">'+(d.conexao==='sem_identidade'?'Este computador ainda não tem identidade no Radmin.':termo?'Nenhum peer com esse nome ou IP.':'Nenhuma rede ainda. Entre numa rede pelo larperRadmin no computador.')+'</div>';
    \\ $('#redes').innerHTML=html;
    \\}
    \\
    \\function semChave(){
    \\ negado=true;clearTimeout(timer);
    \\ const a=$('#aviso');a.hidden=false;
    \\ a.textContent=TK?'A chave de acesso deste link não vale mais. Abra de novo o endereço completo que o larperRadmin mostra em Configurações → Painel Web.':'Este link está sem a chave de acesso. Abra o endereço completo (com ?t=…) que o larperRadmin mostra em Configurações → Painel Web.';
    \\ $('#estado').textContent='Sem acesso';$('#st').className='st er';$('#tog').disabled=true;
    \\}
    \\
    \\async function atualizar(){
    \\ clearTimeout(timer);
    \\ if(negado)return;
    \\ if(!TK)return semChave();
    \\ try{
    \\  const r=await api('/api/status');
    \\  if(r.status===401)return semChave();
    \\  if(!r.ok)throw new Error(r.status);
    \\  dados=await r.json();falhas=0;$('#aviso').hidden=true;render();
    \\ }catch(e){if(++falhas>1){const a=$('#aviso');a.textContent='Sem resposta do larperRadmin. Tentando de novo…';a.hidden=false}}
    \\ if(!document.hidden)timer=setTimeout(atualizar,2000);
    \\}
    \\
    \\async function post(url){
    \\ try{const r=await api(url,{method:'POST'});if(r.status===401){semChave();return null}return await r.json()}catch(e){return null}
    \\}
    \\async function pingar(rid){
    \\ ui.pingando[rid]=Date.now()+3000;render();
    \\ const r=await post('/api/ping?rid='+encodeURIComponent(rid));
    \\ if(!r||!r.ok){delete ui.pingando[rid];toast('Sem túnel com esse peer agora')}
    \\ else setTimeout(()=>{delete ui.pingando[rid];atualizar()},3000);
    \\ render();
    \\}
    \\async function alternar(){
    \\ const d=dados;if(!d)return;
    \\ const ligado=d.conexao!=='parado'&&d.conexao!=='sem_identidade';
    \\ if(ligado&&ui.confirma<Date.now()){ui.confirma=Date.now()+3000;render();setTimeout(render,3100);return}
    \\ ui.confirma=0;
    \\ if(!await post('/api/toggle'))toast('Não deu para falar com o larperRadmin');
    \\ setTimeout(atualizar,400);
    \\}
    \\
    \\document.addEventListener('click',e=>{
    \\ const b=e.target.closest('button');if(!b)return;
    \\ const ds=b.dataset;
    \\ if(b.id==='tog')return alternar();
    \\ if(ds.copy!==undefined){if(ds.copy)copiar(ds.copy);return}
    \\ if(ds.ping!==undefined)return pingar(ds.ping);
    \\ if(ds.f){ui.filtro=ds.f;try{localStorage.setItem('larper.filtro',ds.f)}catch(e){}return render()}
    \\ if(ds.k!==undefined){ui.aberto=ui.aberto===ds.k?null:ds.k;return render()}
    \\ if(ds.rede!==undefined){const r=ds.rede;ui.fechadas.has(r)?ui.fechadas.delete(r):ui.fechadas.add(r);return render()}
    \\ if(ds.off!==undefined){const r=ds.off;ui.offline.has(r)?ui.offline.delete(r):ui.offline.add(r);return render()}
    \\});
    \\$('#q').addEventListener('input',e=>{ui.busca=e.target.value;render()});
    \\document.addEventListener('visibilitychange',()=>{if(!document.hidden)atualizar()});
    \\atualizar();
    \\</script>
    \\</body></html>
;

test "html do painel web manda a chave em cada chamada" {
    try std.testing.expect(std.mem.find(u8, html_painel, "/api/status") != null);
    try std.testing.expect(std.mem.find(u8, html_painel, "'X-Larper-Token':TK") != null);
    try std.testing.expect(std.mem.find(u8, html_painel, "fetch(") != null);
    // Todo fetch passa pelo `api`, que põe a chave.
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, html_painel, "fetch("));
}

test "chave de acesso: gerada, guardada e comparada" {
    const testing = std.testing;
    const t = gerarToken(testing.io);
    try testing.expect(tokenValido(&t));
    try testing.expect(tokenConfere(&t, &t));
    var outra = t;
    outra[0] = if (t[0] == 'a') 'b' else 'a';
    try testing.expect(!tokenConfere(&outra, &t));
    try testing.expect(!tokenConfere(t[0 .. tam_token - 1], &t));
    try testing.expect(!tokenConfere("", &t));
    try testing.expect(!tokenValido("ABCDEF0123456789abcdef0123456789"));
    try testing.expect(!tokenValido("abc"));
}

test "Host e Origin só do próprio painel" {
    const testing = std.testing;
    const lan = [4]u8{ 192, 168, 0, 10 };
    try testing.expect(hostConfere("192.168.0.10:8765", lan, 8765));
    try testing.expect(!hostConfere("192.168.0.10", lan, 8765));
    try testing.expect(!hostConfere("192.168.0.10:8766", lan, 8765));
    try testing.expect(!hostConfere("evil.example:8765", lan, 8765));
    try testing.expect(!hostConfere("localhost:8765", lan, 8765));
    try testing.expect(!hostConfere("", lan, 8765));
    const lo = [4]u8{ 127, 0, 0, 1 };
    try testing.expect(hostConfere("127.0.0.1:8765", lo, 8765));
    try testing.expect(hostConfere("LocalHost:8765", lo, 8765));
    try testing.expect(origemConfere("http://192.168.0.10:8765", lan, 8765));
    try testing.expect(!origemConfere("https://192.168.0.10:8765", lan, 8765));
    try testing.expect(!origemConfere("http://evil.example", lan, 8765));
    try testing.expect(!origemConfere("null", lan, 8765));
}

test "o painel nunca escuta no IP virtual" {
    const testing = std.testing;
    try testing.expect(ipServe(.{ 192, 168, 1, 5 }, .{ 26, 1, 2, 3 }));
    try testing.expect(!ipServe(.{ 26, 1, 2, 3 }, .{ 26, 1, 2, 3 }));
    try testing.expect(!ipServe(.{ 26, 9, 9, 9 }, null));
    try testing.expect(!ipServe(.{ 10, 0, 0, 7 }, .{ 10, 0, 0, 7 }));
    try testing.expect(!ipServe(.{ 0, 0, 0, 0 }, null));
}

test "parametro lê a consulta da URL" {
    const testing = std.testing;
    try testing.expectEqualStrings("42", parametro("rid=42", "rid").?);
    try testing.expectEqualStrings("7", parametro("x=1&rid=7&y=2", "rid").?);
    try testing.expect(parametro("ridx=7", "rid") == null);
    try testing.expect(parametro("", "rid") == null);
}
