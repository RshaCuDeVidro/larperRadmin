//! A descoberta do endpoint público (UES, spec 04 §3, spec 02 apêndice A e spec 05 §14):
//! consultas no estilo STUN clássico (RFC 3489, sem magic cookie e sem XOR) a dois hosts
//! informados no op 21, saindo do mesmo socket UDP que depois faz o rendezvous mapeado (S_M). O
//! endpoint que sai daqui vai no op 3.
//!
//! Também está aqui um servidor UES mínimo, para os testes em loopback.
const std = @import("std");
const Io = std.Io;
const enet = @import("enet.zig");

/// A faixa de portas dos hosts UES: 17301 a 17399 (§3.2). Os testes mudam.
pub const Opcoes = struct { porta_base: u16 = 17301, n_portas: u16 = 99 };

/// A classificação, só diagnóstica (§3.6): os três casos anunciam um endpoint.
pub const Classe = enum { concordam, varia_por_destino, servidor_unico };

pub const Resultado = struct { endpoint: Io.net.Ip4Address, classe: Classe };

pub const Transacao = [16]u8;

/// Pedido e resposta (a do servidor compatível) têm tamanho fixo (§3.3 e §3.4).
pub const tamanho_pedido = 20;
pub const tamanho_resposta = 32;
pub const tipo_pedido: u16 = 0x0001;
pub const tipo_resposta: u16 = 0x0101;
/// O atributo MAPPED-ADDRESS: tipo 1, tamanho 8, família 1 = IPv4.
pub const atributo_mapeado: u16 = 0x0001;

/// Os instantes dos envios, desde o começo, e o prazo total, em ms (§3.5).
pub const envios_ms = [_]i64{ 0, 400, 900, 1500 };
pub const prazo_ms: i64 = 2500;

/// O pedido: `00 01 00 00` e a transação (§3.3).
pub fn montarPedido(t: *const Transacao) [tamanho_pedido]u8 {
    return .{ 0, 1, 0, 0 } ++ t.*;
}

/// O que o servidor aceita (spec 05 §14.2): exatamente 20 bytes começando por `00 01 00 00`.
pub fn lerPedido(d: []const u8) ?Transacao {
    if (d.len != tamanho_pedido or !std.mem.eql(u8, d[0..4], &.{ 0, 1, 0, 0 })) return null;
    return d[4..20].*;
}

/// A resposta do servidor: 32 bytes com um MAPPED-ADDRESS com a origem observada (spec 05 §14.2).
pub fn montarResposta(t: *const Transacao, origem: Io.net.Ip4Address) [tamanho_resposta]u8 {
    var b: [tamanho_resposta]u8 = undefined;
    b[0..4].* = .{ 0x01, 0x01, 0x00, 0x0c };
    b[4..20].* = t.*;
    b[20..26].* = .{ 0x00, 0x01, 0x00, 0x08, 0x00, 0x01 };
    std.mem.writeInt(u16, b[26..28], origem.port, .big);
    b[28..32].* = origem.bytes;
    return b;
}

pub const ErroResposta = error{
    /// Menos de 20 bytes.
    Curta,
    /// Tipo ≠ 0x0101.
    TipoErrado,
    /// Não é a transação mandada a esse host.
    TransacaoErrada,
    /// O campo de tamanho não é o total − 20.
    TamanhoErrado,
    /// Um cabeçalho de atributo sem 4 bytes, ou um valor que não cabe.
    AtributoTruncado,
    /// Um segundo MAPPED-ADDRESS.
    MapeadoRepetido,
    /// MAPPED-ADDRESS com tamanho ≠ 8, reservado ≠ 0 ou família ≠ 1.
    MapeadoInvalido,
    SemMapeado,
    /// Porta 0, ou IP 0.0.0.0, multicast ou 255.255.255.255.
    EnderecoInvalido,
};

/// As validações 2 a 6 de §3.4 (a 1, a origem, é de quem recebeu). Atributos de outros tipos são
/// pulados, sem arredondar o tamanho para múltiplo de 4.
pub fn lerResposta(d: []const u8, t: *const Transacao) ErroResposta!Io.net.Ip4Address {
    if (d.len < 20) return error.Curta;
    if (std.mem.readInt(u16, d[0..2], .big) != tipo_resposta) return error.TipoErrado;
    if (!std.mem.eql(u8, d[4..20], t)) return error.TransacaoErrada;
    if (std.mem.readInt(u16, d[2..4], .big) != d.len - 20) return error.TamanhoErrado;
    var resto = d[20..];
    var achado: ?Io.net.Ip4Address = null;
    while (resto.len > 0) {
        if (resto.len < 4) return error.AtributoTruncado;
        const tipo = std.mem.readInt(u16, resto[0..2], .big);
        const len = std.mem.readInt(u16, resto[2..4], .big);
        if (resto.len - 4 < len) return error.AtributoTruncado;
        const v = resto[4..][0..len];
        resto = resto[4 + len ..];
        if (tipo != atributo_mapeado) continue;
        if (achado != null) return error.MapeadoRepetido;
        if (len != 8 or v[0] != 0 or v[1] != 1) return error.MapeadoInvalido;
        achado = .{ .bytes = v[4..8].*, .port = std.mem.readInt(u16, v[2..4], .big) };
    }
    const ep = achado orelse return error.SemMapeado;
    const ip = ep.bytes;
    if (ep.port == 0 or std.mem.eql(u8, &ip, &.{ 0, 0, 0, 0 }) or std.mem.eql(u8, &ip, &.{ 255, 255, 255, 255 }) or
        (ip[0] >= 224 and ip[0] <= 239)) return error.EnderecoInvalido;
    return ep;
}

/// Os dois hosts (§3.5 e spec 02 apêndice A): ordenados e sem duplicatas, o primeiro no índice
/// `sorteio mod n` e o seguinte (módulo n). Com menos de 2 distintos, nada.
pub fn escolher(hosts: []const [4]u8, sorteio: u32) ?[2][4]u8 {
    var buf: [32][4]u8 = undefined;
    var n: usize = 0;
    for (hosts) |h| {
        const ja = for (buf[0..n]) |x| {
            if (std.mem.eql(u8, &x, &h)) break true;
        } else false;
        if (ja or n == buf.len) continue;
        buf[n] = h;
        n += 1;
    }
    if (n < 2) return null;
    std.mem.sort([4]u8, buf[0..n], {}, struct {
        fn menor(_: void, a: [4]u8, b: [4]u8) bool {
            return std.mem.order(u8, &a, &b) == .lt;
        }
    }.menor);
    const i = sorteio % n;
    return .{ buf[i], buf[(i + 1) % n] };
}

/// Uma consulta a um host: o destino, a transação e a primeira resposta válida.
const Consulta = struct {
    destino: Io.net.Ip4Address,
    transacao: Transacao,
    resposta: ?Io.net.Ip4Address = null,
};

/// A descoberta pelo socket `sock` (`v6`: dual-stack): as duas consultas em paralelo, com os
/// reenvios da mesma transação aos 0; 0,4; 0,9 e 1,5 s a quem ainda não respondeu e o prazo de
/// 2,5 s (§3.5). Responderam os dois: termina na hora. No prazo, vale a resposta solitária.
/// `null`: menos de 2 hosts, ou ninguém respondeu (sem op 3).
pub fn descobrir(io: Io, sock: Io.net.Socket, v6: bool, hosts: []const [4]u8, opcoes: Opcoes) ?Resultado {
    if (opcoes.n_portas == 0) return null;
    var sorteio: [4 + 2 + 2 * 16]u8 = undefined;
    io.random(&sorteio);
    const par = escolher(hosts, std.mem.readInt(u32, sorteio[0..4], .little)) orelse return null;
    var cs: [2]Consulta = undefined;
    for (&cs, par, 0..) |*c, h, i| {
        // Cada host tem a sua porta, sorteada à parte (§3.2): base + (r mod n), r um byte.
        c.* = .{ .destino = .{ .bytes = h, .port = opcoes.porta_base + @as(u16, sorteio[4 + i]) % opcoes.n_portas }, .transacao = sorteio[6 + 16 * i ..][0..16].* };
    }
    const inicio = agoraMs(io);
    var proximo: usize = 0;
    var buf: [512]u8 = undefined;
    while (cs[0].resposta == null or cs[1].resposta == null) {
        const t = agoraMs(io) - inicio;
        if (t >= prazo_ms) break;
        while (proximo < envios_ms.len and t >= envios_ms[proximo]) : (proximo += 1) {
            for (&cs) |*c| if (c.resposta == null) {
                const dest = enet.enderecar(v6, .{ .ip4 = c.destino }) orelse continue;
                const pedido = montarPedido(&c.transacao);
                // Best effort: sem buffer, o próximo reenvio cobre (spec 04 §6.13).
                sock.send(io, &dest, &pedido) catch |e| if (e == error.Canceled) {
                    io.recancel();
                    return null;
                };
            };
        }
        const ate = if (proximo < envios_ms.len) envios_ms[proximo] else prazo_ms;
        const msg = sock.receiveTimeout(io, &buf, .{ .duration = .{ .raw = .fromMilliseconds(@max(0, ate - t)), .clock = .awake } }) catch |e| switch (e) {
            error.Canceled => {
                io.recancel();
                return null;
            },
            else => continue,
        };
        if (msg.flags.trunc) continue;
        const origem = enet.normalizar(msg.from);
        for (&cs) |*c| {
            // A origem (IP e porta) tem de ser o host:porta da consulta; só a primeira válida conta.
            if (c.resposta != null or !origem.eql(&.{ .ip4 = c.destino })) continue;
            c.resposta = lerResposta(msg.data, &c.transacao) catch continue;
        }
    }
    const a = cs[0].resposta;
    const b = cs[1].resposta;
    if (a != null and b != null) return .{ .endpoint = a.?, .classe = if (a.?.eql(b.?)) .concordam else .varia_por_destino };
    if (a orelse b) |x| return .{ .endpoint = x, .classe = .servidor_unico };
    return null;
}

fn agoraMs(io: Io) i64 {
    return Io.Timestamp.now(io, .awake).toMilliseconds();
}

// --- Servidor de teste (spec 05 §14) ------------------------------------------------------

/// Um host UES mínimo: um socket por porta, ligado ao IP dado, que responde cada pedido do mesmo
/// socket (spec 05 §14.1). Sem estado.
pub const ServidorTeste = struct {
    io: Io,
    socks: [max_portas]Io.net.Socket = undefined,
    n: usize = 0,
    grupo: Io.Group = .init,
    /// Soma isto à porta observada: um NAT com mapeamento dependente do destino.
    desvio: u16 = 0,
    /// Responde de outro socket (outra porta): o cliente tem de ignorar.
    outra_origem: ?Io.net.Socket = null,

    pub const max_portas = 8;

    /// Liga `n` portas a partir de `base` em `ip`. `base` 0: uma porta livre só (ver `porta`).
    pub fn iniciar(s: *ServidorTeste, io: Io, ip: [4]u8, base: u16, n: u16) !void {
        s.* = .{ .io = io };
        errdefer s.parar();
        for (0..@min(n, max_portas)) |i| {
            const onde: Io.net.IpAddress = .{ .ip4 = .{ .bytes = ip, .port = if (base == 0) 0 else base + @as(u16, @intCast(i)) } };
            s.socks[i] = try onde.bind(io, .{ .mode = .dgram });
            s.n += 1;
            if (base == 0) break;
        }
        for (s.socks[0..s.n]) |*sock| try s.grupo.concurrent(io, atender, .{ s, sock });
    }

    pub fn porta(s: *const ServidorTeste) u16 {
        return s.socks[0].address.getPort();
    }

    pub fn parar(s: *ServidorTeste) void {
        s.grupo.cancel(s.io);
        for (s.socks[0..s.n]) |sock| sock.close(s.io);
        s.n = 0;
        if (s.outra_origem) |o| o.close(s.io);
        s.outra_origem = null;
    }

    fn atender(s: *ServidorTeste, sock: *const Io.net.Socket) Io.Cancelable!void {
        var buf: [512]u8 = undefined;
        while (true) {
            const msg = sock.receive(s.io, &buf) catch |e| switch (e) {
                error.Canceled => return error.Canceled,
                else => continue,
            };
            // Exatamente 20 bytes, `00 01 00 00` e origem IPv4; o resto, em silêncio.
            const t = lerPedido(msg.data) orelse continue;
            var origem = switch (msg.from) {
                .ip4 => |x| x,
                .ip6 => continue,
            };
            origem.port +%= s.desvio;
            const r = montarResposta(&t, origem);
            const de = if (s.outra_origem) |*o| o else sock;
            de.send(s.io, &msg.from, &r) catch |e| if (e == error.Canceled) return error.Canceled;
        }
    }
};

// --- Testes (spec 04 §3, spec 02 apêndice A) ----------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

test "§3.4 e apêndice A: pedido e resposta" {
    const t1 = hex("a1b2c3d4e5f60718293a4b5c6d7e8f90");
    try testing.expectEqualSlices(u8, &hex("00010000a1b2c3d4e5f60718293a4b5c6d7e8f90"), &montarPedido(&t1));
    const r1 = hex("0101000ca1b2c3d4e5f60718293a4b5c6d7e8f90" ++ "000100080001ee48cb00714d");
    try testing.expectEqualSlices(u8, &r1, &montarResposta(&t1, .{ .bytes = .{ 203, 0, 113, 77 }, .port = 61000 }));
    try testing.expectEqual(Io.net.Ip4Address{ .bytes = .{ 203, 0, 113, 77 }, .port = 61000 }, try lerResposta(&r1, &t1));
    const t2 = hex("00112233445566778899aabbccddeeff");
    try testing.expectEqualSlices(u8, &hex("0001000000112233445566778899aabbccddeeff"), &montarPedido(&t2));
    const r2 = hex("0101000c00112233445566778899aabbccddeeff" ++ "000100080001ee49c633644d");
    try testing.expectEqual(Io.net.Ip4Address{ .bytes = .{ 198, 51, 100, 77 }, .port = 61001 }, try lerResposta(&r2, &t2));
    // O servidor lê só o pedido exato.
    try testing.expectEqual(@as(?Transacao, t1), lerPedido(&montarPedido(&t1)));
    try testing.expectEqual(@as(?Transacao, null), lerPedido(montarPedido(&t1)[0..19]));
    try testing.expectEqual(@as(?Transacao, null), lerPedido(&(hex("00010004") ++ t1)));
}

test "respostas malformadas" {
    const t = hex("00112233445566778899aabbccddeeff");
    const casos = [_]struct { []const u8, ErroResposta }{
        .{ &hex("0101000c00112233445566778899aabbccdd"), error.Curta },
        .{ &hex("0111000c00112233445566778899aabbccddeeff000100080001ee49c633644d"), error.TipoErrado },
        .{ &hex("0101000c00112233445566778899aabbccddeefe000100080001ee49c633644d"), error.TransacaoErrada },
        .{ &hex("0101000d00112233445566778899aabbccddeeff000100080001ee49c633644d"), error.TamanhoErrado },
        .{ &hex("0101000e00112233445566778899aabbccddeeff000100080001ee49c633644d0000"), error.AtributoTruncado },
        .{ &hex("0101000600112233445566778899aabbccddeeff00010008ee49"), error.AtributoTruncado },
        .{ &hex("0101001800112233445566778899aabbccddeeff000100080001ee49c633644d000100080001ee49c633644d"), error.MapeadoRepetido },
        .{ &hex("0101000c00112233445566778899aabbccddeeff000100080002ee49c633644d"), error.MapeadoInvalido },
        .{ &hex("0101000c00112233445566778899aabbccddeeff000100080101ee49c633644d"), error.MapeadoInvalido },
        .{ &hex("0101000b00112233445566778899aabbccddeeff000100070001ee49c63364"), error.MapeadoInvalido },
        .{ &hex("0101000c00112233445566778899aabbccddeeff0001000800010000c633644d"), error.EnderecoInvalido },
        .{ &hex("0101000c00112233445566778899aabbccddeeff000100080001ee4900000000"), error.EnderecoInvalido },
        .{ &hex("0101000c00112233445566778899aabbccddeeff000100080001ee49e0000001"), error.EnderecoInvalido },
        .{ &hex("0101000c00112233445566778899aabbccddeeff000100080001ee49ffffffff"), error.EnderecoInvalido },
        .{ &hex("0101000000112233445566778899aabbccddeeff"), error.SemMapeado },
    };
    for (casos) |c| try testing.expectError(c[1], lerResposta(c[0], &t));
    // Atributos desconhecidos (SOURCE e CHANGED-ADDRESS, um de tamanho ímpar) são pulados.
    const extras = hex("0101002300112233445566778899aabbccddeeff" ++ "00040008000117d5c6336401" ++ "80220003616263" ++ "000100080001ee49c633644d" ++ "00050000");
    try testing.expectEqual(Io.net.Ip4Address{ .bytes = .{ 198, 51, 100, 77 }, .port = 61001 }, try lerResposta(&extras, &t));
}

test "escolha dos dois hosts: ordenados, sem duplicatas, a partir do sorteio" {
    const a = [4]u8{ 198, 51, 100, 7 };
    const b = [4]u8{ 198, 51, 100, 8 };
    const c = [4]u8{ 203, 0, 113, 1 };
    try testing.expectEqual(@as(?[2][4]u8, null), escolher(&.{ a, a }, 0));
    try testing.expectEqual(@as(?[2][4]u8, .{ a, b }), escolher(&.{ b, a, a }, 0));
    try testing.expectEqual(@as(?[2][4]u8, .{ b, a }), escolher(&.{ b, a }, 1));
    try testing.expectEqual(@as(?[2][4]u8, .{ c, a }), escolher(&.{ c, b, a, c }, 5));
}

/// Dois hosts de teste em 127.0.0.2 e 127.0.0.3, na mesma porta.
const Hosts = struct {
    s: [2]ServidorTeste = undefined,
    ativos: usize = 0,

    fn iniciar(h: *Hosts, io: Io, quantos: usize) !Opcoes {
        try h.s[0].iniciar(io, .{ 127, 0, 0, 2 }, 0, 1);
        h.ativos = 1;
        const p = h.s[0].porta();
        if (quantos == 2) {
            try h.s[1].iniciar(io, .{ 127, 0, 0, 3 }, p, 1);
            h.ativos = 2;
        } else if (quantos == 0) {
            // O host existe mas responde de outra porta: a resposta não vale (§3.4, regra 1).
            h.s[0].outra_origem = try (Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 0 } }).bind(io, .{ .mode = .dgram });
        }
        return .{ .porta_base = p, .n_portas = 1 };
    }

    fn parar(h: *Hosts) void {
        for (h.s[0..h.ativos]) |*s| s.parar();
    }
};

const hosts_teste = [_][4]u8{ .{ 127, 0, 0, 2 }, .{ 127, 0, 0, 3 } };

test "UES em loopback: os dois concordam, ou variam por destino" {
    // A std do Zig 0.17 ainda não manda UDP (nem fecha um `accept` pendente) direito no
    // Windows: lá o larperd fica só no relay (larperd.zig, `so_relay`), e este caminho não roda.
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    var h: Hosts = .{};
    const op = try h.iniciar(io, 2);
    defer h.parar();
    const sock = try (Io.net.IpAddress{ .ip6 = .unspecified(0) }).bind(io, .{ .mode = .dgram, .ip6_only = false });
    defer sock.close(io);
    const t0 = agoraMs(io);
    const r = descobrir(io, sock, true, &hosts_teste, op).?;
    try testing.expect(agoraMs(io) - t0 < 1000);
    try testing.expectEqual(Classe.concordam, r.classe);
    try testing.expectEqual(Io.net.Ip4Address{ .bytes = .{ 127, 0, 0, 1 }, .port = sock.address.getPort() }, r.endpoint);

    // Um dos hosts "vê" outra porta: varia por destino, e vale o do primeiro escolhido.
    h.s[1].desvio = 1;
    const r2 = descobrir(io, sock, true, &hosts_teste, op).?;
    try testing.expectEqual(Classe.varia_por_destino, r2.classe);
    const p = sock.address.getPort();
    try testing.expect(r2.endpoint.port == p or r2.endpoint.port == p +% 1);
}

test "UES em loopback: só um responde, ou ninguém (a resposta de outra porta não vale)" {
    // A std do Zig 0.17 ainda não manda UDP (nem fecha um `accept` pendente) direito no
    // Windows: lá o larperd fica só no relay (larperd.zig, `so_relay`), e este caminho não roda.
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    const sock = try (Io.net.IpAddress{ .ip4 = .unspecified(0) }).bind(io, .{ .mode = .dgram });
    defer sock.close(io);
    {
        var h: Hosts = .{};
        const op = try h.iniciar(io, 1);
        defer h.parar();
        const t0 = agoraMs(io);
        const r = descobrir(io, sock, false, &hosts_teste, op).?;
        // A resposta solitária só vale no prazo.
        try testing.expect(agoraMs(io) - t0 >= prazo_ms - 50);
        try testing.expectEqual(Classe.servidor_unico, r.classe);
        try testing.expectEqual(sock.address.getPort(), r.endpoint.port);
    }
    {
        var h: Hosts = .{};
        const op = try h.iniciar(io, 0);
        defer h.parar();
        try testing.expectEqual(@as(?Resultado, null), descobrir(io, sock, false, &hosts_teste, op));
    }
    // Menos de dois hosts: nem tenta.
    try testing.expectEqual(@as(?Resultado, null), descobrir(io, sock, false, hosts_teste[0..1], .{}));
}
