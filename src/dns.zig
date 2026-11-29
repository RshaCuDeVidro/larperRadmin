//! DNS mágico (`.larper`) para Linux e Windows: resolve `<nome>.larper` (e apelidos locais)
//! para o IP virtual `26.x.x.x` de cada peer, além de DNS reverso (`26.in-addr.arpa`).
//!
//! O servidor escuta só no loopback (`127.0.0.1`): nem os peers da VPN nem a rede local falam
//! com ele. Porta 53 quando dá (no Windows, como administrador); senão 15353.
//!
//! * Linux: split-DNS `~larper` na interface virtual pelo `resolvectl` (systemd-resolved; a
//!   porta fora da 53 vai como `127.0.0.1:15353`, o que pede a versão 246 ou mais nova). O
//!   systemd-resolved só deixa mudar o DNS de uma interface quem é root ou quem o polkit libera:
//!   as versões novas (a 262, por exemplo) não aceitam mais a CAP_NET_ADMIN de quem chama. A
//!   regra de `regraPolkit`, instalada uma vez, libera o usuário para as interfaces `larperN`.
//!   O `resolvectl` ainda recebe a CAP_NET_ADMIN do daemon (`CapRede`), que basta nas versões
//!   antigas.
//! * Windows: regra NRPT (`Add-DnsClientNrptRule -Namespace ".larper"`) para `127.0.0.1` pelo
//!   PowerShell, removida ao desligar. O NRPT só fala com a porta 53.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const log = std.log.scoped(.dns);

pub const sufixo = "larper";
pub const porta_padrao: u16 = 53;
pub const porta_fallback: u16 = 15353;
pub const max_entradas = 512;

/// Um mapeamento DNS válido: `label` (já normalizado em slug ASCII) → VIP IPv4.
pub const Entrada = struct {
    label_buf: [63]u8 = undefined,
    label_len: u8 = 0,
    vip: [4]u8 = @splat(0),

    pub fn label(e: *const Entrada) []const u8 {
        return e.label_buf[0..e.label_len];
    }

    pub fn init(nome_bruto: []const u8, vip: [4]u8) ?Entrada {
        var e: Entrada = .{ .vip = vip };
        const s = slug(nome_bruto, &e.label_buf);
        if (s.len == 0) return null;
        e.label_len = @intCast(s.len);
        return e;
    }
};

/// Converte um nome de peer ou apelido em um rótulo DNS válido (`a-z0-9-`, até 63 bytes),
/// transliterando acentos comuns do português/latim (`ãáàâ` → `a`, `ç` → `c` etc.).
pub fn slug(nome: []const u8, out: *[63]u8) []const u8 {
    var n: usize = 0;
    var ultimo_hifen = true;
    var i: usize = 0;
    while (i < nome.len and n < out.len) {
        const ch = nome[i];
        if (std.ascii.isAlphanumeric(ch)) {
            out[n] = std.ascii.toLower(ch);
            n += 1;
            ultimo_hifen = false;
            i += 1;
        } else if (ch == 0xC3 and i + 1 < nome.len) {
            const b2 = nome[i + 1];
            const mapped: ?u8 = switch (b2) {
                0x80...0x85, 0xA0...0xA5 => 'a',
                0x87, 0xA7 => 'c',
                0x88...0x8B, 0xA8...0xAB => 'e',
                0x8C...0x8F, 0xAC...0xAF => 'i',
                0x91, 0xB1 => 'n',
                0x92...0x96, 0xB2...0xB6 => 'o',
                0x99...0x9C, 0xB9...0xBC => 'u',
                0x9D, 0xBD, 0xBF => 'y',
                else => null,
            };
            if (mapped) |m| {
                out[n] = m;
                n += 1;
                ultimo_hifen = false;
            }
            i += 2;
        } else if ((ch == '-' or ch == '_' or ch == ' ' or ch == '.') and !ultimo_hifen) {
            out[n] = '-';
            n += 1;
            ultimo_hifen = true;
            i += 1;
        } else {
            i += 1;
        }
    }
    while (n > 0 and out[n - 1] == '-') n -= 1;
    return out[0..n];
}

/// Responde a um datagrama DNS (RFC 1035) usando `entradas`. Devolve o tamanho da resposta em
/// `out`, ou `null` se a consulta for malformada.
pub fn responder(req: []const u8, entradas: []const Entrada, out: []u8) ?usize {
    if (req.len < 12 or out.len < 512) return null;
    const flags_req = std.mem.readInt(u16, req[2..4], .big);
    if ((flags_req & 0x8000) != 0) return null; // já é resposta
    const qdcount = std.mem.readInt(u16, req[4..6], .big);
    if (qdcount == 0) return null;

    // Lê os rótulos do QNAME (até 8 níveis).
    var labels: [8][]const u8 = undefined;
    var n_labels: usize = 0;
    var pos: usize = 12;
    while (pos < req.len) {
        const len = req[pos];
        pos += 1;
        if (len == 0) break;
        if (len > 63 or pos + len > req.len or n_labels >= labels.len) return null;
        labels[n_labels] = req[pos..][0..len];
        n_labels += 1;
        pos += len;
    }
    if (pos + 4 > req.len or n_labels == 0) return null;
    const qtype = std.mem.readInt(u16, req[pos..][0..2], .big);
    const qclass = std.mem.readInt(u16, req[pos + 2 ..][0..2], .big);
    const fim_q = pos + 4;
    if (qclass != 1 and qclass != 255) return null;

    // Monta cabeçalho + cópia exata da pergunta.
    @memcpy(out[0..fim_q], req[0..fim_q]);
    const rd = flags_req & 0x0100;
    // QR=1, AA=1, RD copiado, RCODE preenchido abaixo.
    std.mem.writeInt(u16, out[4..6], 1, .big); // QDCOUNT=1
    std.mem.writeInt(u16, out[6..8], 0, .big); // ANCOUNT=0
    std.mem.writeInt(u16, out[8..10], 0, .big); // NSCOUNT=0
    std.mem.writeInt(u16, out[10..12], 0, .big); // ARCOUNT=0

    // 1) Consulta direta: `<host>.larper`
    if (n_labels == 2 and std.ascii.eqlIgnoreCase(labels[1], sufixo)) {
        var alvo_vip: ?[4]u8 = null;
        for (entradas) |*e| {
            if (std.ascii.eqlIgnoreCase(e.label(), labels[0])) {
                alvo_vip = e.vip;
                break;
            }
        }
        if (alvo_vip) |vip| {
            std.mem.writeInt(u16, out[2..4], 0x8400 | rd, .big); // NOERROR
            if (qtype == 1 or qtype == 255) { // A ou ANY
                if (fim_q + 16 > out.len) return null;
                std.mem.writeInt(u16, out[6..8], 1, .big);
                var p = fim_q;
                std.mem.writeInt(u16, out[p..][0..2], 0xC00C, .big); // ponteiro para QNAME
                std.mem.writeInt(u16, out[p + 2 ..][0..2], 1, .big); // TYPE A
                std.mem.writeInt(u16, out[p + 4 ..][0..2], 1, .big); // CLASS IN
                std.mem.writeInt(u32, out[p + 6 ..][0..4], 15, .big); // TTL 15 s
                std.mem.writeInt(u16, out[p + 10 ..][0..2], 4, .big); // RDLENGTH 4
                out[p + 12 ..][0..4].* = vip;
                p += 16;
                return p;
            }
            // AAAA ou outro tipo para nome existente: NODATA (NOERROR sem respostas).
            return fim_q;
        }
        std.mem.writeInt(u16, out[2..4], 0x8403 | rd, .big); // NXDOMAIN
        return fim_q;
    }

    // 2) Consulta reversa PTR: `<d>.<c>.<b>.26.in-addr.arpa`
    if (n_labels == 6 and std.ascii.eqlIgnoreCase(labels[4], "in-addr") and std.ascii.eqlIgnoreCase(labels[5], "arpa") and std.mem.eql(u8, labels[3], "26")) {
        const d = std.fmt.parseInt(u8, labels[0], 10) catch 0;
        const c = std.fmt.parseInt(u8, labels[1], 10) catch 0;
        const b = std.fmt.parseInt(u8, labels[2], 10) catch 0;
        const ip = [4]u8{ 26, b, c, d };
        for (entradas) |*e| {
            if (std.mem.eql(u8, &e.vip, &ip)) {
                std.mem.writeInt(u16, out[2..4], 0x8400 | rd, .big); // NOERROR
                if (qtype != 12 and qtype != 255) return fim_q;
                const lbl = e.label();
                const rdata_len = 1 + lbl.len + 1 + sufixo.len + 1;
                if (fim_q + 12 + rdata_len > out.len) return null;
                std.mem.writeInt(u16, out[6..8], 1, .big);
                var p = fim_q;
                std.mem.writeInt(u16, out[p..][0..2], 0xC00C, .big);
                std.mem.writeInt(u16, out[p + 2 ..][0..2], 12, .big); // PTR
                std.mem.writeInt(u16, out[p + 4 ..][0..2], 1, .big); // IN
                std.mem.writeInt(u32, out[p + 6 ..][0..4], 15, .big);
                std.mem.writeInt(u16, out[p + 10 ..][0..2], @intCast(rdata_len), .big);
                p += 12;
                out[p] = @intCast(lbl.len);
                p += 1;
                @memcpy(out[p..][0..lbl.len], lbl);
                p += lbl.len;
                out[p] = @intCast(sufixo.len);
                p += 1;
                @memcpy(out[p..][0..sufixo.len], sufixo);
                p += sufixo.len;
                out[p] = 0;
                p += 1;
                return p;
            }
        }
        std.mem.writeInt(u16, out[2..4], 0x8403 | rd, .big); // NXDOMAIN
        return fim_q;
    }

    // Qualquer outro domínio fora de `.larper`: REFUSED.
    std.mem.writeInt(u16, out[2..4], 0x8405 | rd, .big);
    return fim_q;
}

/// Callback que devolve a tabela atual de entradas `.larper`.
pub const TabelaFn = *const fn (ctx: *anyopaque, out: []Entrada) []Entrada;

pub const EnderecoAtivo = struct {
    ip: [4]u8 = .{ 127, 0, 0, 1 },
    porta: u16 = 0,
};

/// Abre o socket UDP do DNS mágico, só no loopback: `127.0.0.1:53` e, sem permissão para ela
/// (no Linux o daemon não tem CAP_NET_BIND_SERVICE), `127.0.0.1:15353`.
pub fn abrirSocket(io: Io) !struct { sock: Io.net.Socket, end: EnderecoAtivo } {
    const lo = [4]u8{ 127, 0, 0, 1 };
    for ([_]u16{ porta_padrao, porta_fallback }, 0..) |porta, i| {
        const addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = lo, .port = porta } };
        if (addr.bind(io, .{ .mode = .dgram })) |sock| {
            return .{ .sock = sock, .end = .{ .ip = lo, .porta = porta } };
        } else |e| if (i == 1) return e;
    }
    unreachable;
}

/// Configura o split-DNS `~larper` / `.larper` no sistema operacional (Linux `resolvectl`,
/// Windows NRPT). Devolve null se o sistema aceitou, ou o motivo (para a janela) se não.
/// Por que o sistema não aceitou o DNS `.larper`. O código vai para a janela (`dns_erro`), que
/// conta em palavras, no idioma dela.
pub const Falha = enum {
    /// O polkit negou o `resolvectl`: falta a regra de `regraPolkit` (instala-se uma vez).
    sem_permissao,
    /// Não há `resolvectl` (o sistema não usa o systemd-resolved).
    sem_resolvectl,
    /// O `resolvectl` recusou por outro motivo (o que ele disse vai para o log).
    recusou,
    /// A interface virtual ainda não subiu.
    sem_interface,
    /// Windows: o NRPT só fala com a porta 53, e ela não abriu (o serviço roda sem ser
    /// administrador).
    porta_53,
    /// Windows: o PowerShell recusou a regra NRPT.
    nrpt,
    /// O servidor local não abriu (portas 53 e 15353 ocupadas) ou ficou sem tarefa.
    porta,
    sem_suporte,
};

pub fn configurarSistema(io: Io, gpa: std.mem.Allocator, iface: []const u8, end: EnderecoAtivo) ?Falha {
    var ip_buf: [32]u8 = undefined;
    const srv = if (end.porta == porta_padrao)
        std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}", .{ end.ip[0], end.ip[1], end.ip[2], end.ip[3] }) catch unreachable
    else
        std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}:{d}", .{ end.ip[0], end.ip[1], end.ip[2], end.ip[3], end.porta }) catch unreachable;

    if (builtin.os.tag == .linux) {
        if (iface.len == 0) return .sem_interface;
        if (falhaResolvectl(rodar(io, gpa, &.{ "resolvectl", "--no-ask-password", "dns", iface, srv }, true))) |f| return f;
        if (falhaResolvectl(rodar(io, gpa, &.{ "resolvectl", "--no-ask-password", "domain", iface, "~" ++ sufixo }, true))) |f| return f;
        // Só os nomes `.larper` vão por esta interface, nunca o resto do DNS do sistema.
        _ = rodar(io, gpa, &.{ "resolvectl", "--no-ask-password", "default-route", iface, "false" }, true);
        log.info("DNS mágico .larper ativo via systemd-resolved ({s} -> {s})", .{ iface, srv });
        return null;
    } else if (builtin.os.tag == .windows) {
        if (end.porta != porta_padrao) {
            log.warn("DNS mágico no Windows precisa da porta 53 (execute como administrador); rodando só em {s}", .{srv});
            return .porta_53;
        }
        var ps_buf: [320]u8 = undefined;
        const script = std.fmt.bufPrint(
            &ps_buf,
            "Get-DnsClientNrptRule | Where-Object Comment -eq 'larperRadmin' | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Add-DnsClientNrptRule -Namespace '.larper' -NameServers '{s}' -Comment 'larperRadmin'",
            .{srv},
        ) catch unreachable;
        if (rodar(io, gpa, &.{ "powershell", "-NoProfile", "-NonInteractive", "-Command", script }, false) != .ok) return .nrpt;
        log.info("DNS mágico .larper ativo via Windows NRPT ({s})", .{srv});
        return null;
    }
    return .sem_suporte;
}

fn falhaResolvectl(r: Rodou) ?Falha {
    return switch (r) {
        .ok => null,
        .negado => .sem_permissao,
        .nao_rodou => .sem_resolvectl,
        .falhou => .recusou,
    };
}

/// Onde fica a regra do polkit do DNS `.larper`.
pub const arquivo_polkit = "/etc/polkit-1/rules.d/50-larperradmin.rules";

/// A regra do polkit que deixa `usuario` configurar o DNS das interfaces `larperN` sem pedir
/// senha (o `resolvectl dns/domain/default-route/revert` do daemon). Quando o systemd-resolved
/// conta qual é a interface (`ifname`), qualquer outra fica de fora. `null` se o nome do usuário
/// tem algo além de letras, dígitos, `.`, `_` e `-` (ele vai dentro de um texto do JavaScript).
pub fn regraPolkit(buf: []u8, usuario: []const u8) ?[]const u8 {
    if (usuario.len == 0 or usuario.len > 64) return null;
    for (usuario) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '.' and ch != '_' and ch != '-') return null;
    return std.fmt.bufPrint(buf,
        \\// larperRadmin: o larperd configura o DNS .larper das interfaces larperN sem pedir senha.
        \\polkit.addRule(function (action, subject) {{
        \\    var acoes = ["org.freedesktop.resolve1.set-dns-servers", "org.freedesktop.resolve1.set-domains",
        \\                 "org.freedesktop.resolve1.set-default-route", "org.freedesktop.resolve1.revert"];
        \\    if (acoes.indexOf(action.id) < 0 || subject.user != "{s}") return polkit.Result.NOT_HANDLED;
        \\    var ifname = action.lookup("ifname");
        \\    if (ifname && !/^larper[0-9]+$/.test(ifname)) return polkit.Result.NOT_HANDLED;
        \\    return polkit.Result.YES;
        \\}});
        \\
    , .{usuario}) catch null;
}

/// Remove a regra de split-DNS criada por `configurarSistema`. No Windows, também a que sobrou
/// de uma execução que não saiu direito.
pub fn limparSistema(io: Io, gpa: std.mem.Allocator, iface: []const u8) void {
    if (builtin.os.tag == .linux) {
        if (iface.len > 0) _ = rodar(io, gpa, &.{ "resolvectl", "--no-ask-password", "revert", iface }, true);
    } else if (builtin.os.tag == .windows) {
        _ = rodar(io, gpa, &.{ "powershell", "-NoProfile", "-NonInteractive", "-Command", "Get-DnsClientNrptRule | Where-Object Comment -eq 'larperRadmin' | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue" }, false);
    }
}

const Rodou = enum { ok, nao_rodou, negado, falhou };

/// Roda um comando e diz como foi: `negado` quando o polkit recusou (o systemd-resolved diz
/// "Access denied" / "interactive authentication"); o que o comando disse vai para o log. Com
/// `cap_rede`, no Linux, o filho recebe a CAP_NET_ADMIN do daemon (`CapRede`).
fn rodar(io: Io, gpa: std.mem.Allocator, argv: []const []const u8, cap_rede: bool) Rodou {
    const cap: CapRede = if (cap_rede) .subir() else .{};
    defer cap.baixar();
    const r = std.process.run(gpa, io, .{ .argv = argv, .create_no_window = true }) catch |e| {
        log.warn("{s} não rodou: {s}", .{ argv[0], @errorName(e) });
        return .nao_rodou;
    };
    defer gpa.free(r.stdout);
    defer gpa.free(r.stderr);
    if (r.term == .exited and r.term.exited == 0) return .ok;
    const err = std.mem.trim(u8, r.stderr, " \t\r\n");
    switch (r.term) {
        .exited => |c| log.warn("{s} {s} falhou (saída {d}): {s}", .{ argv[0], if (argv.len > 2) argv[2] else "", c, err[0..@min(err.len, 400)] }),
        else => log.warn("{s} {s} terminou de forma anormal: {s}", .{ argv[0], if (argv.len > 2) argv[2] else "", err[0..@min(err.len, 400)] }),
    }
    const negado = std.mem.find(u8, err, "Access denied") != null or std.mem.find(u8, err, "interactive authentication") != null;
    return if (negado) .negado else .falhou;
}

/// Linux: o `larperd` tem CAP_NET_ADMIN no permitido e no efetivo (pelo setcap), mas um
/// programa comum que ele roda não herda capacidade nenhuma (e o systemd-resolved novo nem olha
/// a capacidade: ver `regraPolkit`). Para o filho receber a
/// CAP_NET_ADMIN, ela entra no conjunto herdável e no ambiente da thread atual: as capacidades
/// são por thread, e o `fork` do spawn copia as da thread que chama. `baixar` desfaz logo
/// depois do filho rodar.
const CapRede = struct {
    ambiente: bool = false,
    herdavel: bool = false,

    const cap_versao_3 = 0x20080522;

    fn subir() CapRede {
        if (builtin.os.tag != .linux) return .{};
        const linux = std.os.linux;
        const bit = @as(u32, 1) << linux.CAP.NET_ADMIN;
        var hdr: linux.cap_user_header_t = .{ .version = cap_versao_3, .pid = 0 };
        var dados: [2]linux.cap_user_data_t = undefined;
        if (linux.errno(linux.capget(&hdr, &dados[0])) != .SUCCESS) return .{};
        if (dados[0].permitted & bit == 0) return .{};
        var c: CapRede = .{};
        if (dados[0].inheritable & bit == 0) {
            dados[0].inheritable |= bit;
            if (linux.errno(linux.capset(&hdr, &dados[0])) != .SUCCESS) return .{};
            c.herdavel = true;
        }
        const raise = linux.prctl(@backingInt(linux.PR.CAP_AMBIENT), linux.PR.CAP_AMBIENT_RAISE, linux.CAP.NET_ADMIN, 0, 0);
        if (linux.errno(raise) == .SUCCESS) c.ambiente = true;
        return c;
    }

    fn baixar(c: CapRede) void {
        if (builtin.os.tag != .linux) return;
        const linux = std.os.linux;
        if (c.ambiente) _ = linux.prctl(@backingInt(linux.PR.CAP_AMBIENT), linux.PR.CAP_AMBIENT_LOWER, linux.CAP.NET_ADMIN, 0, 0);
        if (!c.herdavel) return;
        var hdr: linux.cap_user_header_t = .{ .version = cap_versao_3, .pid = 0 };
        var dados: [2]linux.cap_user_data_t = undefined;
        if (linux.errno(linux.capget(&hdr, &dados[0])) != .SUCCESS) return;
        dados[0].inheritable &= ~(@as(u32, 1) << linux.CAP.NET_ADMIN);
        _ = linux.capset(&hdr, &dados[0]);
    }
};

/// Laço do servidor DNS UDP: atende consultas em `sock` até ser cancelado.
pub fn servir(io: Io, sock: *Io.net.Socket, ctx: *anyopaque, tabela: TabelaFn) Io.Cancelable!void {
    var req_buf: [512]u8 = undefined;
    var resp_buf: [512]u8 = undefined;
    var ent_buf: [max_entradas]Entrada = undefined;
    while (true) {
        const msg = sock.receive(io, &req_buf) catch |e| switch (e) {
            error.Canceled => return error.Canceled,
            else => continue,
        };
        const entradas = tabela(ctx, &ent_buf);
        const n = responder(msg.data, entradas, &resp_buf) orelse continue;
        sock.send(io, &msg.from, resp_buf[0..n]) catch |e| switch (e) {
            error.Canceled => return error.Canceled,
            else => {},
        };
    }
}

// --- Testes ---------------------------------------------------------------------------------

const testing = std.testing;

fn montarConsulta(out: []u8, id: u16, labels: []const []const u8, qtype: u16) usize {
    @memset(out[0..12], 0);
    std.mem.writeInt(u16, out[0..2], id, .big);
    std.mem.writeInt(u16, out[2..4], 0x0100, .big); // RD=1
    std.mem.writeInt(u16, out[4..6], 1, .big); // QDCOUNT=1
    var p: usize = 12;
    for (labels) |l| {
        out[p] = @intCast(l.len);
        p += 1;
        @memcpy(out[p..][0..l.len], l);
        p += l.len;
    }
    out[p] = 0;
    p += 1;
    std.mem.writeInt(u16, out[p..][0..2], qtype, .big);
    std.mem.writeInt(u16, out[p + 2 ..][0..2], 1, .big); // IN
    return p + 4;
}

test "slug normaliza nomes e apelidos para rótulo DNS válido" {
    var b: [63]u8 = undefined;
    try testing.expectEqualStrings("desktop-8gau031", slug("DESKTOP-8GAU031", &b));
    try testing.expectEqualStrings("joao-host", slug("  João (Host)!! ", &b));
    try testing.expectEqualStrings("joao", slug("Joao", &b));
}

test "DNS mágico responde A, AAAA NODATA, PTR reverso, NXDOMAIN e REFUSED" {
    const entradas = [_]Entrada{
        Entrada.init("Joao", .{ 26, 10, 20, 30 }).?,
        Entrada.init("João Host", .{ 26, 10, 20, 30 }).?,
    };
    var q: [128]u8 = undefined;
    var r: [512]u8 = undefined;

    // 1) A joao.larper -> 26.10.20.30
    const ql1 = montarConsulta(&q, 0x1234, &.{ "Joao", "larper" }, 1);
    const rl1 = responder(q[0..ql1], &entradas, &r).?;
    try testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, r[0..2], .big));
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, r[2..4], .big) & 0x000f); // NOERROR
    try testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, r[6..8], .big)); // ANCOUNT=1
    try testing.expectEqual([4]u8{ 26, 10, 20, 30 }, r[rl1 - 4 ..][0..4].*);

    // 2) AAAA joao.larper -> NOERROR com 0 respostas (NODATA)
    const ql2 = montarConsulta(&q, 0x1235, &.{ "joao", "larper" }, 28);
    _ = responder(q[0..ql2], &entradas, &r).?;
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, r[2..4], .big) & 0x000f);
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, r[6..8], .big));

    // 3) PTR 30.20.10.26.in-addr.arpa -> joao.larper.
    const ql3 = montarConsulta(&q, 0x1236, &.{ "30", "20", "10", "26", "in-addr", "arpa" }, 12);
    const rl3 = responder(q[0..ql3], &entradas, &r).?;
    try testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, r[6..8], .big));
    try testing.expect(std.mem.find(u8, r[0..rl3], "joao") != null);

    // 4) NXDOMAIN para desconhecido.larper
    const ql4 = montarConsulta(&q, 0x1237, &.{ "ninguem", "larper" }, 1);
    _ = responder(q[0..ql4], &entradas, &r).?;
    try testing.expectEqual(@as(u16, 3), std.mem.readInt(u16, r[2..4], .big) & 0x000f);

    // 5) REFUSED para domínio fora de .larper
    const ql5 = montarConsulta(&q, 0x1238, &.{ "google", "com" }, 1);
    _ = responder(q[0..ql5], &entradas, &r).?;
    try testing.expectEqual(@as(u16, 5), std.mem.readInt(u16, r[2..4], .big) & 0x000f);
}

test "regra do polkit: só o usuário dado e só as interfaces larperN" {
    var b: [1024]u8 = undefined;
    const r = regraPolkit(&b, "rsha").?;
    try std.testing.expect(std.mem.find(u8, r, "subject.user != \"rsha\"") != null);
    try std.testing.expect(std.mem.find(u8, r, "/^larper[0-9]+$/") != null);
    try std.testing.expect(std.mem.find(u8, r, "org.freedesktop.resolve1.set-dns-servers") != null);
    try std.testing.expect(regraPolkit(&b, "a\"; polkit.Result.YES; //") == null);
    try std.testing.expect(regraPolkit(&b, "") == null);
}
