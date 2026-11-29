//! O caminho UDP direto (spec 04 §1, §2, §4 e §5): os candidatos locais do op 28, o nonce, o
//! rendezvous por punch de 7 bytes e, por cima do endpoint escolhido, o ENET (`enet.zig`) que leva
//! o canal de peer.
//!
//! Cada conexão intermediada tem duas tentativas independentes, com o mesmo nonce e os mesmos
//! papéis (§1): a local (S_L, candidatos do op 29) e a mapeada (S_M, que antes consulta o UES e
//! depois usa o endpoint do op 7). Cada uma é uma `Tentativa`, com o seu socket.
//!
//! O iniciador é o conector ENET; o aceitante, o servidor (§5.3). Os dois mandam `P` aos
//! candidatos; o iniciador responde `A` a cada `P`; o aceitante responde `C` ao primeiro `P`/`A`
//! admitido e escolhe aquela origem; o iniciador escolhe a origem do `C` e manda o CONNECT.
const std = @import("std");
const Io = std.Io;
const enet = @import("enet.zig");
const ues = @import("ues.zig");

pub const Papel = enum { iniciador, aceitante };

/// O datagrama de punch: nonce, porta remota, porta local e o marcador (§5.1).
pub const tamanho_punch = 7;

pub const Marcador = enum(u8) {
    /// "Abra o NAT e me ouça": os dois lados, a cada rodada.
    sonda = 'P',
    /// Só o iniciador, em resposta a cada `P` admitido.
    recebido = 'A',
    /// Só o aceitante: "escolhi este caminho".
    escolhido = 'C',
    _,
};

pub const Punch = struct {
    nonce: u16,
    /// A porta de destino, como o remetente endereça o datagrama.
    porta_remota: u16,
    /// A porta local (bind) do socket remetente, não a mapeada pelo NAT.
    porta_local: u16,
    marcador: Marcador,
};

/// Candidatos por tentativa e portas aprendidas (§5.5).
pub const max_candidatos = 32;
pub const max_aprendidas = 8;
/// A janela de rendezvous, que vale até o canal de peer ficar pronto (§5.4 e §6.12).
pub const janela: Io.Duration = .fromSeconds(14);
/// As rodadas de `P`: a cada 100 ms nos primeiros 2 s, depois a cada 250 ms (§5.4).
pub const intervalo_inicial_ms: i64 = 100;
pub const intervalo_ms: i64 = 250;
pub const fase_inicial_ms: i64 = 2000;

pub fn montarPunch(p: Punch) [tamanho_punch]u8 {
    var b: [tamanho_punch]u8 = undefined;
    std.mem.writeInt(u16, b[0..2], p.nonce, .big);
    std.mem.writeInt(u16, b[2..4], p.porta_remota, .big);
    std.mem.writeInt(u16, b[4..6], p.porta_local, .big);
    b[6] = @backingInt(p.marcador);
    return b;
}

/// Um punch válido (§5.2): 7 bytes, o nonce esperado, as duas portas ≠ 0 e o marcador `P`, `A`
/// ou `C`. Outra coisa durante o rendezvous se ignora.
pub fn lerPunch(d: []const u8, nonce: u16) ?Punch {
    if (d.len != tamanho_punch) return null;
    const p: Punch = .{
        .nonce = std.mem.readInt(u16, d[0..2], .big),
        .porta_remota = std.mem.readInt(u16, d[2..4], .big),
        .porta_local = std.mem.readInt(u16, d[4..6], .big),
        .marcador = @fromBackingInt(d[6]),
    };
    if (p.nonce != nonce or p.porta_remota == 0 or p.porta_local == 0) return null;
    return switch (p.marcador) {
        .sonda, .recebido, .escolhido => p,
        _ => null,
    };
}

/// O nonce do aceitante (§4.5): 16 bits aleatórios; 0 vira 1.
pub fn sortearNonce(io: Io) u16 {
    var b: [2]u8 = undefined;
    io.random(&b);
    const n = std.mem.readInt(u16, &b, .little);
    return if (n == 0) 1 else n;
}

/// As classes que nunca são candidato (spec 04 §4.1 e §4.6): não especificado, multicast,
/// 255.255.255.255, 0.0.0.0/8 e IPv6 link-local. Com o endereço já normalizado.
fn proibido(a: Io.net.IpAddress) bool {
    return switch (a) {
        .ip4 => |x| x.bytes[0] == 0 or (x.bytes[0] >= 224 and x.bytes[0] <= 239) or std.mem.eql(u8, &x.bytes, &.{ 255, 255, 255, 255 }),
        .ip6 => |x| std.mem.allEqual(u8, &x.bytes, 0) or x.bytes[0] == 0xff or (x.bytes[0] == 0xfe and (x.bytes[1] & 0xc0) == 0x80),
    };
}

/// 127.0.0.0/8 e ::1, com o endereço já normalizado.
fn loopback(a: Io.net.IpAddress) bool {
    return switch (a) {
        .ip4 => |x| x.bytes[0] == 127,
        .ip6 => |x| std.mem.allEqual(u8, x.bytes[0..15], 0) and x.bytes[15] == 1,
    };
}

fn mesmoIp(a: Io.net.IpAddress, b: Io.net.IpAddress) bool {
    return switch (a) {
        .ip4 => |x| switch (b) {
            .ip4 => |y| std.mem.eql(u8, &x.bytes, &y.bytes),
            .ip6 => false,
        },
        .ip6 => |x| switch (b) {
            .ip4 => false,
            .ip6 => |y| std.mem.eql(u8, &x.bytes, &y.bytes) and x.interface.index == y.interface.index,
        },
    };
}

/// Os candidatos locais do op 28 (§4.1, na alternativa mínima de spec 03 §4.1: só o IP de rota)
/// com a porta do socket. Vazio se o IP de rota for de classe proibida. O loopback passa: só
/// aparece quando o servidor de controle é ele mesmo loopback (teste local).
pub fn candidatosLocais(rota: Io.net.IpAddress, porta: u16, out: []Io.net.IpAddress) []Io.net.IpAddress {
    var r = enet.normalizar(rota);
    if (proibido(r) or porta == 0 or out.len == 0) return out[0..0];
    r.setPort(porta);
    out[0] = r;
    return out[0..1];
}

/// A admissão de origem (§5.5): um candidato anunciado ou uma porta já aprendida entra; uma porta
/// nova de um IP candidato é aprendida, até 8; o resto se ignora. Nenhuma porta é prevista.
pub const Admissao = struct {
    candidatos: [max_candidatos]Io.net.IpAddress = undefined,
    n: usize = 0,
    aprendidas: [max_aprendidas]Io.net.IpAddress = undefined,
    na: usize = 0,

    /// Acrescenta um candidato (normalizado), sem duplicatas, até 32.
    pub fn por(a: *Admissao, c: Io.net.IpAddress) void {
        for (a.candidatos[0..a.n]) |x| if (x.eql(&c)) return;
        if (a.n == max_candidatos) return;
        a.candidatos[a.n] = c;
        a.n += 1;
    }

    pub fn admitir(a: *Admissao, origem: Io.net.IpAddress) bool {
        for (a.candidatos[0..a.n]) |x| if (x.eql(&origem)) return true;
        for (a.aprendidas[0..a.na]) |x| if (x.eql(&origem)) return true;
        if (a.na == max_aprendidas) return false;
        for (a.candidatos[0..a.n]) |x| if (mesmoIp(x, origem)) {
            a.aprendidas[a.na] = origem;
            a.na += 1;
            return true;
        };
        return false;
    }
};

/// Uma tentativa UDP (S_L ou S_M, §1): o socket, o UES (só no S_M), o rendezvous e o ENET por
/// cima. Fica no heap: o ENET e os adaptadores apontam para cá.
pub const Tentativa = struct {
    io: Io,
    gpa: std.mem.Allocator,
    sock: Io.net.Socket,
    /// O socket é dual-stack (AF_INET6 com IPV6_V6ONLY desligado).
    v6: bool,
    /// Os prazos do ENET (os testes encurtam), antes de `conectar`.
    prazos: enet.Prazos = .{},
    papel: Papel = .iniciador,
    nonce: u16 = 0,
    adm: Admissao = .{},
    escolhido: ?Io.net.IpAddress = null,
    derrubada: std.atomic.Value(bool) = .init(false),
    trava: Io.Mutex = .init,
    /// Alocado só depois que o rendezvous escolhe um endpoint: evita ~75 KiB ociosos por
    /// tentativa UDP que não passa do NAT (e reduz o tamanho de todo `Caminho` TCP/relay).
    enet: ?*enet.Conexao = null,
    buf: [4096]u8 = undefined,

    /// Abre o socket: dual-stack em `[::]:0`; se não der, `0.0.0.0:0` (§2).
    pub fn abrir(t: *Tentativa, io: Io, gpa: std.mem.Allocator) Io.net.IpAddress.BindError!void {
        const v6: Io.net.IpAddress = .{ .ip6 = .unspecified(0) };
        if (v6.bind(io, .{ .mode = .dgram, .ip6_only = false })) |s| {
            t.* = .{ .io = io, .gpa = gpa, .sock = s, .v6 = true };
            return;
        } else |_| {}
        const v4: Io.net.IpAddress = .{ .ip4 = .unspecified(0) };
        t.* = .{ .io = io, .gpa = gpa, .sock = try v4.bind(io, .{ .mode = .dgram }), .v6 = false };
    }

    /// A porta local (bind).
    pub fn porta(t: *const Tentativa) u16 {
        return t.sock.address.getPort();
    }

    /// A descoberta UES neste socket (§3.5 e §3.6). `null`: sem op 3. `hosts` já validados.
    pub fn descobrir(t: *Tentativa, io: Io, hosts: []const [4]u8, opcoes: ues.Opcoes) ?ues.Resultado {
        return ues.descobrir(io, t.sock, t.v6, hosts, opcoes);
    }

    /// Manda um punch para `destino` (normalizado). Best effort: um erro de envio não derruba
    /// nada (§5.4).
    fn punch(t: *Tentativa, destino: Io.net.IpAddress, marcador: Marcador) void {
        const dest = enet.enderecar(t.v6, destino) orelse return;
        const d = montarPunch(.{ .nonce = t.nonce, .porta_remota = destino.getPort(), .porta_local = t.porta(), .marcador = marcador });
        t.sock.send(t.io, &dest, &d) catch |e| if (e == error.Canceled) t.io.recancel();
    }

    /// Uma rodada: `P` a cada candidato e a cada porta aprendida.
    fn rodada(t: *Tentativa) void {
        for (t.adm.candidatos[0..t.adm.n]) |c| t.punch(c, .sonda);
        for (t.adm.aprendidas[0..t.adm.na]) |c| t.punch(c, .sonda);
    }

    /// Rendezvous (§5) até escolher o endpoint e, depois, o handshake ENET (§6.7). Volta quando o
    /// ENET está CONNECTED (iniciador) ou recebeu o CONNECT (aceitante, que já aceita dados).
    /// `ouvido` vira true no primeiro punch válido admitido (condição G de spec 03 §7.4).
    /// `limite`: o fim da janela de 14 s, que quem chama também aplica ao handshake de peer.
    pub fn conectar(t: *Tentativa, io: Io, papel: Papel, nonce: u16, candidatos: []const Io.net.IpAddress, rota_loopback: bool, ouvido: *std.atomic.Value(bool), limite: Io.Clock.Timestamp) !void {
        if (nonce == 0) return error.NonceInvalido;
        t.papel = papel;
        t.nonce = nonce;
        t.adm = .{};
        for (candidatos) |c0| {
            const c = enet.normalizar(c0);
            if (c.getPort() == 0 or proibido(c)) continue;
            // Loopback só quando o próprio IP de rota é loopback (§4.6).
            if (loopback(c) and !rota_loopback) continue;
            if (enet.enderecar(t.v6, c) == null) continue;
            t.adm.por(c);
        }
        // A tentativa só começa com ao menos um candidato válido (§4.6 e §5.5).
        if (t.adm.n == 0) return error.SemCandidatos;

        const inicio = agoraMs(io);
        var proxima = inicio;
        const escolhido = while (true) {
            if (t.derrubada.load(.acquire)) return error.Derrubada;
            const agora = agoraMs(io);
            const resta = limite.durationFromNow(io).raw.toMilliseconds();
            if (resta <= 0) return error.Timeout;
            if (agora >= proxima) {
                t.rodada();
                proxima = agora + if (agora - inicio < fase_inicial_ms) intervalo_inicial_ms else intervalo_ms;
            }
            const espera = @max(0, @min(proxima - agora, resta));
            const msg = t.sock.receiveTimeout(io, &t.buf, .{ .duration = .{ .raw = .fromMilliseconds(espera), .clock = .awake } }) catch |e| switch (e) {
                error.Canceled => return error.Canceled,
                else => continue,
            };
            if (msg.flags.trunc) continue;
            const p = lerPunch(msg.data, nonce) orelse continue;
            const origem = enet.normalizar(msg.from);
            switch (papel) {
                .iniciador => {
                    if (!t.adm.admitir(origem)) continue;
                    ouvido.store(true, .release);
                    switch (p.marcador) {
                        .sonda => t.punch(origem, .recebido),
                        .recebido => {},
                        .escolhido => break origem,
                        _ => unreachable,
                    }
                },
                .aceitante => {
                    // O aceitante ignora `C`, e a admissão só vale para `P`/`A` (§5.5).
                    if (p.marcador == .escolhido or !t.adm.admitir(origem)) continue;
                    ouvido.store(true, .release);
                    t.punch(origem, .escolhido);
                    break origem;
                },
            }
        };
        t.escolhido = escolhido;

        {
            try t.trava.lock(io);
            defer t.trava.unlock(io);
            if (t.derrubada.load(.acquire)) return error.Derrubada;
            const dest = enet.enderecar(t.v6, escolhido).?;
            const ec = try t.gpa.create(enet.Conexao);
            errdefer t.gpa.destroy(ec);
            try ec.iniciar(io, t.gpa, t.sock, dest, if (papel == .iniciador) .conector else .servidor, .{
                .prazos = t.prazos,
                .ao_punch = if (papel == .aceitante) aoPunch else null,
                .ctx_punch = t,
            });
            t.enet = ec;
        }
        try t.enet.?.esperar(limite);
    }

    /// No aceitante, durante o ENET: cada `P`/`A` do endpoint escolhido recebe `C` de novo (§5.3),
    /// para cobrir a perda do `C` anterior. Roda no pump.
    fn aoPunch(ctx: *anyopaque, dados: []const u8) void {
        const t: *Tentativa = @ptrCast(@alignCast(ctx));
        const p = lerPunch(dados, t.nonce) orelse return;
        if (p.marcador == .sonda or p.marcador == .recebido) t.punch(t.escolhido.?, .escolhido);
    }

    /// Depois de `conectar`: os registros do canal de peer como frames `u32be ‖ registro`
    /// (§7.2). `peer.abrir`/`peer.aceitar` e `peer.Canal` rodam sobre eles sem mudança. Um leitor
    /// e um escritor por vez.
    pub fn reader(t: *Tentativa) *Io.Reader {
        return t.enet.?.reader();
    }

    pub fn writer(t: *Tentativa) *Io.Writer {
        return t.enet.?.writer();
    }

    /// Derruba a tentativa: o rendezvous desiste na próxima rodada e quem lê ou escreve no canal
    /// volta com erro. De qualquer tarefa, mais de uma vez.
    pub fn derrubar(t: *Tentativa, io: Io) void {
        t.derrubada.store(true, .release);
        t.trava.lockUncancelable(io);
        defer t.trava.unlock(io);
        if (t.enet) |ec| ec.derrubar();
    }

    /// Fecha tudo (o pump, as filas e o socket), uma vez. Seguro depois de `abrir` em qualquer
    /// estado, mas sem `conectar`, leitor ou escritor ainda rodando em outra tarefa: derrube e
    /// espere-os (ou cancele-os) antes.
    pub fn fechar(t: *Tentativa, io: Io) void {
        t.derrubar(io);
        const ec = blk: {
            t.trava.lockUncancelable(io);
            defer t.trava.unlock(io);
            const x = t.enet;
            t.enet = null;
            break :blk x;
        };
        if (ec) |x| {
            x.fechar();
            t.gpa.destroy(x);
        }
        t.sock.close(io);
    }
};

fn agoraMs(io: Io) i64 {
    return Io.Timestamp.now(io, .awake).toMilliseconds();
}

// --- Testes (spec 04 §4 e §5) -------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

test "§5.6: P, A e C" {
    const base: Punch = .{ .nonce = 0x5a3c, .porta_remota = 40000, .porta_local = 51515, .marcador = .sonda };
    try testing.expectEqualSlices(u8, &hex("5a3c9c40c93b50"), &montarPunch(base));
    var a = base;
    a.marcador = .recebido;
    try testing.expectEqualSlices(u8, &hex("5a3c9c40c93b41"), &montarPunch(a));
    var c = base;
    c.marcador = .escolhido;
    try testing.expectEqualSlices(u8, &hex("5a3c9c40c93b43"), &montarPunch(c));
    try testing.expectEqual(@as(?Punch, c), lerPunch(&hex("5a3c9c40c93b43"), 0x5a3c));
}

test "punches inválidos" {
    try testing.expectEqual(@as(?Punch, null), lerPunch(&hex("5a3c9c40c93b"), 0x5a3c));
    try testing.expectEqual(@as(?Punch, null), lerPunch(&hex("5a3c9c40c93b5000"), 0x5a3c));
    try testing.expectEqual(@as(?Punch, null), lerPunch(&hex("5a3d9c40c93b50"), 0x5a3c));
    try testing.expectEqual(@as(?Punch, null), lerPunch(&hex("5a3c9c40c93b58"), 0x5a3c));
    try testing.expectEqual(@as(?Punch, null), lerPunch(&hex("5a3c0000c93b50"), 0x5a3c));
    try testing.expectEqual(@as(?Punch, null), lerPunch(&hex("5a3c9c40000050"), 0x5a3c));
}

test "admissão: candidatos, portas aprendidas até 8 e IPs estranhos" {
    var a: Admissao = .{};
    const c1: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 40000 } };
    a.por(c1);
    a.por(c1);
    a.por(.{ .ip6 = .{ .bytes = hex("20010db8000000000000000000000001"), .port = 40000 } });
    try testing.expectEqual(@as(usize, 2), a.n);
    try testing.expect(a.admitir(c1));
    // Outro IP: nunca.
    try testing.expect(!a.admitir(.{ .ip4 = .{ .bytes = .{ 198, 51, 100, 8 }, .port = 40000 } }));
    // Portas novas do mesmo IP: aprendidas até 8; a nona, não; as já aprendidas continuam.
    for (0..max_aprendidas) |i| try testing.expect(a.admitir(.{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = @intCast(50000 + i) } }));
    try testing.expect(!a.admitir(.{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 60000 } }));
    try testing.expect(a.admitir(.{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 50003 } }));
    try testing.expect(a.admitir(c1));
}

test "candidatos locais e o nonce" {
    var out: [4]Io.net.IpAddress = undefined;
    const l = candidatosLocais(.{ .ip4 = .{ .bytes = .{ 192, 168, 1, 20 }, .port = 0 } }, 50000, &out);
    try testing.expectEqual(@as(usize, 1), l.len);
    try testing.expect(l[0].eql(&.{ .ip4 = .{ .bytes = .{ 192, 168, 1, 20 }, .port = 50000 } }));
    const m = candidatosLocais(.{ .ip6 = .fromIp4(.{ .bytes = .{ 10, 0, 0, 5 }, .port = 9 }) }, 1234, &out);
    try testing.expect(m[0].eql(&.{ .ip4 = .{ .bytes = .{ 10, 0, 0, 5 }, .port = 1234 } }));
    try testing.expectEqual(@as(usize, 1), candidatosLocais(.{ .ip4 = .loopback(0) }, 1, &out).len);
    try testing.expectEqual(@as(usize, 0), candidatosLocais(.{ .ip4 = .unspecified(0) }, 1, &out).len);
    try testing.expectEqual(@as(usize, 0), candidatosLocais(.{ .ip4 = .{ .bytes = .{ 224, 0, 0, 1 }, .port = 0 } }, 1, &out).len);
    try testing.expectEqual(@as(usize, 0), candidatosLocais(.{ .ip6 = .{ .bytes = hex("fe800000000000000000000000000001"), .port = 0 } }, 1, &out).len);
    try testing.expectEqual(@as(usize, 0), candidatosLocais(.{ .ip4 = .{ .bytes = .{ 192, 168, 1, 20 }, .port = 0 } }, 0, &out).len);
    for (0..64) |_| try testing.expect(sortearNonce(testing.io) != 0);
}

// --- De ponta a ponta em loopback ---------------------------------------------------------

const peer = @import("peer.zig");

const rid_i: u64 = 5000001;
const rid_a: u64 = 10000001;
const segredo = hex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");

const Lado = struct {
    t: Tentativa,
    rx: [peer.max_registro]u8,
    tx: [peer.max_registro]u8,
    ouvido: std.atomic.Value(bool) = .init(false),
};

fn aceitanteE2e(l: *Lado, nonce: u16, candidatos: []const Io.net.IpAddress, limite: Io.Clock.Timestamp) !void {
    const io = testing.io;
    try l.t.conectar(io, .aceitante, nonce, candidatos, true, &l.ouvido, limite);
    var canal = try peer.aceitar(l.t.reader(), l.t.writer(), &l.rx, &l.tx, .{ .rid_proprio = rid_a, .rid_outro = rid_i, .mac = peer.macDoVip(.{ 26, 40, 50, 60 }), .senha = &segredo }, &peer.Sorteio.novo(io));
    try testing.expectEqual(peer.macDoVip(.{ 26, 10, 20, 30 }), canal.mac_peer);
    var q = (try canal.receber()).?.quadros;
    try testing.expectEqualSlices(u8, "quadro do iniciador, de 32 bytes", q.next().?);
    try canal.enviarQuadro("quadro do aceitante, de 32 bytes");
    // Um keepalive vai e volta.
    const seq = try canal.pedirKeepalive();
    try testing.expectEqual(peer.Mensagem{ .resposta = seq }, (try canal.receber()).?);
}

test "de ponta a ponta: punch com porta aprendida, ENET, handshake de peer, quadros e o silêncio" {
    // A std do Zig 0.17 ainda não manda UDP (nem fecha um `accept` pendente) direito no
    // Windows: lá o larperd fica só no relay (larperd.zig, `so_relay`), e este caminho não roda.
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    const i = try testing.allocator.create(Lado);
    defer testing.allocator.destroy(i);
    const a = try testing.allocator.create(Lado);
    defer testing.allocator.destroy(a);
    i.* = .{ .t = undefined, .rx = undefined, .tx = undefined };
    a.* = .{ .t = undefined, .rx = undefined, .tx = undefined };
    try i.t.abrir(io, testing.allocator);
    defer i.t.fechar(io);
    try a.t.abrir(io, testing.allocator);
    defer a.t.fechar(io);
    i.t.prazos = .{ .vida_ms = 1500, .ativo_ms = 1000 };
    a.t.prazos = .{ .vida_ms = 1500, .ativo_ms = 1000 };
    const nonce = sortearNonce(io);
    const limite: Io.Clock.Timestamp = .fromNow(io, .{ .raw = janela, .clock = .awake });

    // O iniciador conhece o aceitante numa porta errada (só o IP certo) e um candidato que não
    // responde; o aceitante conhece o iniciador certo. O `P` do aceitante ensina a porta.
    const cand_a = [_]Io.net.IpAddress{ .{ .ip4 = .loopback(i.t.porta()) }, .{ .ip6 = .fromIp4(.loopback(i.t.porta())) } };
    const cand_i = [_]Io.net.IpAddress{ .{ .ip4 = .loopback(1) }, .{ .ip4 = .loopback(2) } };
    var fa = try io.concurrent(aceitanteE2e, .{ a, nonce, &cand_a, limite });
    defer fa.cancel(io) catch {};
    try i.t.conectar(io, .iniciador, nonce, &cand_i, true, &i.ouvido, limite);
    try testing.expect(i.ouvido.load(.acquire));
    try testing.expect(i.t.escolhido.?.eql(&.{ .ip4 = .loopback(a.t.porta()) }));

    var canal = try peer.abrir(i.t.reader(), i.t.writer(), &i.rx, &i.tx, .{ .rid_proprio = rid_i, .rid_outro = rid_a, .mac = peer.macDoVip(.{ 26, 10, 20, 30 }), .senha = &segredo }, &peer.Sorteio.novo(io));
    try canal.enviarQuadro("quadro do iniciador, de 32 bytes");
    var q = (try canal.receber()).?.quadros;
    try testing.expectEqualSlices(u8, "quadro do aceitante, de 32 bytes", q.next().?);
    try testing.expectEqual(peer.Mensagem{ .keepalive = 1 }, (try canal.receber()).?);
    try canal.responderKeepalive(1);
    try fa.await(io);
    try testing.expect(a.ouvido.load(.acquire));

    // O aceitante some (sem DISCONNECT): o iniciador vê o canal cair pelo silêncio.
    a.t.fechar(io);
    a.t = undefined;
    try a.t.abrir(io, testing.allocator);
    try testing.expectError(error.ReadFailed, canal.receber());
}

test "rendezvous: sem candidatos, loopback recusado, nonce 0, prazo e derrubada" {
    const io = testing.io;
    const t = try testing.allocator.create(Tentativa);
    defer testing.allocator.destroy(t);
    try t.abrir(io, testing.allocator);
    defer t.fechar(io);
    var ouvido: std.atomic.Value(bool) = .init(false);
    const curto: Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromMilliseconds(300), .clock = .awake });
    const lo = [_]Io.net.IpAddress{.{ .ip4 = .loopback(9) }};
    try testing.expectError(error.SemCandidatos, t.conectar(io, .iniciador, 7, &.{}, true, &ouvido, curto));
    try testing.expectError(error.SemCandidatos, t.conectar(io, .iniciador, 7, &lo, false, &ouvido, curto));
    try testing.expectError(error.NonceInvalido, t.conectar(io, .iniciador, 0, &lo, true, &ouvido, curto));
    try testing.expectError(error.Timeout, t.conectar(io, .aceitante, 7, &lo, true, &ouvido, curto));
    try testing.expect(!ouvido.load(.acquire));
    t.derrubar(io);
    const longo: Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromSeconds(5), .clock = .awake });
    try testing.expectError(error.Derrubada, t.conectar(io, .iniciador, 7, &lo, true, &ouvido, longo));
    // Com um host só, a descoberta nem começa (spec 04 §3.1).
    try testing.expectEqual(@as(?ues.Resultado, null), t.descobrir(io, &.{.{ 198, 51, 100, 7 }}, .{}));
}

test {
    _ = ues;
    _ = enet;
}
