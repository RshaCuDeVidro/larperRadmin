//! O TCP direto entre peers (spec 03 §4): a escuta do respondedor, os candidatos, a ordem e o
//! paralelismo das tentativas do abridor, o preâmbulo de rendezvous de 24 bytes e a resposta
//! com o checksum de 4 bytes.
//!
//! Depois do rendezvous, o mesmo socket passa ao stream de registros `u32be ‖ payload` (§5.1):
//! `peer.abrir`/`peer.aceitar` rodam sobre o `reader()` e o `writer()` da `Conexao`, como no
//! relay. No caso padrão só o aceitante escuta e só o iniciador disca (§2.5).
//!
//! A escolha de quem vence entre os caminhos, a serialização dos handshakes no respondedor e o
//! que fazer com o canal são da malha; aqui ficam as peças de cada conexão e as trilhas.
const std = @import("std");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const crc = @import("crc.zig");
const relay = @import("relay.zig");
const controle = @import("controle.zig");

/// Os 4 primeiros bytes do preâmbulo (§4.4). Provavelmente tamanho 20 e tipo 1 [?]: só se
/// compara byte a byte.
pub const assinatura = [4]u8{ 0x00, 0x14, 0x00, 0x01 };
pub const tamanho_preambulo = 24;
pub const tamanho_resposta = 4;

/// Prazos e limites recomendados (ESCOLHA, §4.3 e §4.6).
pub const max_trilhas = 4;
pub const prazo_trilha: Io.Duration = .fromSeconds(8);
pub const prazo_connect: Io.Duration = .fromSeconds(2);
/// Connect, preâmbulo, SH e S1/S2/S3 de um candidato.
pub const prazo_candidato: Io.Duration = .fromSeconds(3);
/// O respondedor espera os 24 bytes por 3 s depois do accept.
pub const prazo_preambulo: Io.Duration = .fromSeconds(3);
/// Cada handshake no respondedor, contado da vez dele.
pub const prazo_handshake: Io.Duration = .fromSeconds(10);
pub const max_aceitas = 8;
pub const max_validacoes = 4;
pub const backlog = 8;

// --- Preâmbulo e checksum (§4.4 e §4.5) -----------------------------------------------------

/// O preâmbulo que o abridor manda logo depois do connect, em claro e sem comprimento.
pub const Preambulo = struct {
    /// O RID de quem disca.
    rid: u64,
    cid: u64,
    /// O SID que o abridor recebeu no LoginComplete da própria sessão (≠ 0).
    sid: u32,

    pub fn montar(p: Preambulo) [tamanho_preambulo]u8 {
        var b: [tamanho_preambulo]u8 = undefined;
        b[0..4].* = assinatura;
        std.mem.writeInt(u64, b[4..12], p.rid, .big);
        std.mem.writeInt(u64, b[12..20], p.cid, .big);
        std.mem.writeInt(u32, b[20..24], p.sid, .big);
        return b;
    }

    /// Os campos, se a assinatura confere (as outras condições de §4.6 são de `valido`).
    pub fn ler(b: *const [tamanho_preambulo]u8) ?Preambulo {
        if (!std.mem.eql(u8, b[0..4], &assinatura)) return null;
        return .{
            .rid = std.mem.readInt(u64, b[4..12], .big),
            .cid = std.mem.readInt(u64, b[12..20], .big),
            .sid = std.mem.readInt(u32, b[20..24], .big),
        };
    }
};

/// A resposta do respondedor: o checksum (§4.5) dos bytes 4–23 do preâmbulo, `u32be`.
pub fn resposta(b: *const [tamanho_preambulo]u8) [tamanho_resposta]u8 {
    var r: [tamanho_resposta]u8 = undefined;
    std.mem.writeInt(u32, &r, crc.checksum(b[4..]), .big);
    return r;
}

/// As quatro condições de §4.6: assinatura; RID = o outro lado do CID e ≠ 0; CID = o da oferta
/// e ≠ 0; SID ≠ 0 (o valor não é comparado com nada).
pub fn valido(b: *const [tamanho_preambulo]u8, rid_outro: u64, cid: u64) bool {
    const p = Preambulo.ler(b) orelse return false;
    return p.rid != 0 and p.rid == rid_outro and p.cid != 0 and p.cid == cid and p.sid != 0;
}

pub const ErroRendezvous = error{
    /// A resposta não é o checksum do preâmbulo: o abridor passa ao próximo candidato (§4.4).
    ChecksumErrado,
    /// O preâmbulo recebido falhou em §4.6: o respondedor fecha sem responder.
    PreambuloInvalido,
} || Io.Reader.Error || Io.Writer.Error;

/// O lado do abridor: manda o preâmbulo e confere a resposta. Daí em diante, `r` e `w` são o
/// stream de registros.
pub fn apresentar(r: *Io.Reader, w: *Io.Writer, preambulo: *const [tamanho_preambulo]u8) ErroRendezvous!void {
    try w.writeAll(preambulo);
    try w.flush();
    const veio = try r.takeArray(tamanho_resposta);
    if (!std.mem.eql(u8, veio, &resposta(preambulo))) return error.ChecksumErrado;
}

/// O lado do respondedor: lê exatamente 24 bytes e, se valem as condições de §4.6, responde o
/// checksum. O prazo (3 s) é de quem chama.
pub fn responder(r: *Io.Reader, w: *Io.Writer, rid_outro: u64, cid: u64) ErroRendezvous!void {
    const b = try r.takeArray(tamanho_preambulo);
    if (!valido(b, rid_outro, cid)) return error.PreambuloInvalido;
    try w.writeAll(&resposta(b));
    try w.flush();
}

// --- Candidatos (§4.1 a §4.3) ---------------------------------------------------------------

/// Os grupos da ordenação (§4.3): 0 IPv4 público, 1 IPv6 público, 2 IPv4 privado (10/8,
/// 172.16/12, 192.168/16, loopback, 169.254/16), 3 IPv6 "privado" (ULA, loopback, Teredo).
pub fn grupo(ip: IpAddress) u2 {
    switch (normalizar(ip)) {
        .ip4 => |a| {
            const b = a.bytes;
            const privado = b[0] == 10 or (b[0] == 172 and b[1] & 0xf0 == 16) or (b[0] == 192 and b[1] == 168) or
                b[0] == 127 or (b[0] == 169 and b[1] == 254);
            return if (privado) 2 else 0;
        },
        .ip6 => |a| {
            const b = a.bytes;
            const privado = b[0] & 0xfe == 0xfc or controle.ehLoopback(ip) or
                (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0 and b[3] == 0);
            return if (privado) 3 else 1;
        },
    }
}

/// O IPv4 mapeado em IPv6 vira IPv4 (§4.2); o resto fica igual.
pub fn normalizar(ip: IpAddress) IpAddress {
    switch (ip) {
        .ip4 => return ip,
        .ip6 => |a| {
            const prefixo = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
            if (!std.mem.eql(u8, a.bytes[0..12], &prefixo)) return ip;
            return .{ .ip4 = .{ .bytes = a.bytes[12..16].*, .port = a.port } };
        },
    }
}

/// A lista final de tentativas do abridor (§4.2 e §4.3). Os candidatos já vêm filtrados por
/// `controle.Candidatos` (§8.6 de spec 02); aqui sai o loopback, a menos que a conexão de
/// controle também seja loopback (servidor local), e os grupos são intercalados um a um.
pub fn ordenar(candidatos: []const IpAddress, rota_loopback: bool, out: []IpAddress) []IpAddress {
    var grupos: [4][controle.max_candidatos]IpAddress = undefined;
    var n: [4]usize = @splat(0);
    for (candidatos) |c0| {
        const c = normalizar(c0);
        if (controle.ehLoopback(c) and !rota_loopback) continue;
        const g = grupo(c);
        if (n[g] == controle.max_candidatos) continue;
        grupos[g][n[g]] = c;
        n[g] += 1;
    }
    var total: usize = 0;
    var i: usize = 0;
    while (total < out.len) : (i += 1) {
        var algum = false;
        for (0..4) |g| if (i < n[g] and total < out.len) {
            out[total] = grupos[g][i];
            total += 1;
            algum = true;
        };
        if (!algum) break;
    }
    return out[0..total];
}

/// Quantas trilhas (§4.3): L = min(4, N).
pub fn trilhas(n: usize) usize {
    return @min(max_trilhas, n);
}

/// Os endereços que o respondedor anuncia no op 2 (§4.1), na alternativa mínima: só o endereço
/// local da conexão de controle, com a porta da escuta. Sai o não especificado, o multicast e o
/// IPv6 link-local; o loopback só fica quando a própria conexão de controle é loopback (servidor
/// local de teste), o espelho da exceção de §4.2.
pub fn candidatosLocais(rota: IpAddress, porta: u16, out: []IpAddress) []IpAddress {
    if (out.len == 0 or porta == 0) return out[0..0];
    var ip = normalizar(rota);
    ip.setPort(porta);
    const proibido = switch (ip) {
        .ip4 => |a| a.bytes[0] == 0 or (a.bytes[0] >= 224 and a.bytes[0] <= 239) or std.mem.eql(u8, &a.bytes, &.{ 255, 255, 255, 255 }),
        .ip6 => |a| std.mem.allEqual(u8, &a.bytes, 0) or a.bytes[0] == 0xff or (a.bytes[0] == 0xfe and a.bytes[1] & 0xc0 == 0x80) or
            !a.interface.isNone(),
    };
    if (proibido) return out[0..0];
    out[0] = ip;
    return out[0..1];
}

// --- Conexão e escuta ------------------------------------------------------------------------

/// Uma conexão TCP direta: o socket e o leitor e o escritor do stream de registros. Fica no
/// lugar, porque o canal de peer aponta para os buffers daqui.
pub const Conexao = struct {
    stream: Io.net.Stream,
    leitor: Io.net.Stream.Reader,
    escritor: Io.net.Stream.Writer,
    buf_leitura: [8192]u8,
    buf_escrita: [8192]u8,

    /// Com um stream já conectado (o do accept).
    pub fn iniciar(c: *Conexao, io: Io, stream: Io.net.Stream) void {
        c.stream = stream;
        c.leitor = stream.reader(io, &c.buf_leitura);
        c.escritor = stream.writer(io, &c.buf_escrita);
    }

    /// O abridor: conecta em `destino` (com o prazo do connect), manda o preâmbulo e confere o
    /// checksum. Volta com o stream de registros pronto; falhou, o socket já está fechado.
    pub fn discar(c: *Conexao, io: Io, destino: IpAddress, preambulo: *const [tamanho_preambulo]u8, prazo: Io.Duration) !void {
        c.iniciar(io, try relay.conectar(io, destino, prazo));
        errdefer c.fechar(io);
        try apresentar(c.reader(), c.writer(), preambulo);
    }

    pub fn reader(c: *Conexao) *Io.Reader {
        return &c.leitor.interface;
    }

    pub fn writer(c: *Conexao) *Io.Writer {
        return &c.escritor.interface;
    }

    /// Fecha os dois sentidos: quem estiver lendo ou escrevendo volta com erro.
    pub fn derrubar(c: *Conexao, io: Io) void {
        c.stream.shutdown(io, .both) catch {};
    }

    pub fn fechar(c: *Conexao, io: Io) void {
        c.stream.close(io);
    }
};

/// A escuta do respondedor (§4.1): porta efêmera, de preferência dual-stack (`[::]:0`, que no
/// Linux já aceita IPv4 mapeado); sem IPv6, `0.0.0.0:0`. Backlog 8.
pub const Escuta = struct {
    server: Io.net.Server,

    pub fn abrir(io: Io) Io.net.IpAddress.ListenError!Escuta {
        const v6: IpAddress = .{ .ip6 = .unspecified(0) };
        if (v6.listen(io, .{ .kernel_backlog = backlog })) |s| return .{ .server = s } else |e| switch (e) {
            error.Canceled => return e,
            else => {},
        }
        const v4: IpAddress = .{ .ip4 = .unspecified(0) };
        return .{ .server = try v4.listen(io, .{ .kernel_backlog = backlog }) };
    }

    pub fn porta(e: *const Escuta) u16 {
        return e.server.socket.address.getPort();
    }

    pub fn aceitar(e: *Escuta, io: Io) Io.net.Server.AcceptError!Io.net.Stream {
        return e.server.accept(io);
    }

    pub fn fechar(e: *Escuta, io: Io) void {
        e.server.deinit(io);
    }
};

// --- Trilhas (§4.3) ------------------------------------------------------------------------

/// As trilhas do abridor: L = min(4, N) em paralelo; a trilha k tenta os candidatos k, k+L,
/// k+2L… da lista final, em sequência, com 8 s por trilha e 3 s por candidato. `tentar(ctx,
/// destino)` faz um candidato inteiro (connect, preâmbulo, handshake) e volta sem erro só se o
/// canal ficou estabelecido e venceu; estourado o prazo, ele é cancelado e tem de liberar o que
/// abriu. A primeira trilha que vence encerra as outras.
pub fn Trilhas(comptime Ctx: type, comptime tentar: fn (Ctx, IpAddress) anyerror!void) type {
    return struct {
        /// `true` se algum candidato venceu.
        pub fn rodar(io: Io, ctx: Ctx, lista: []const IpAddress) Io.Cancelable!bool {
            const l = trilhas(lista.len);
            if (l == 0) return false;
            const U = union(enum) { trilha: Io.Cancelable!bool };
            var buf: [max_trilhas]U = undefined;
            var sel: Io.Select(U) = .init(io, &buf);
            defer sel.cancelDiscard();
            var iniciadas: usize = 0;
            for (0..l) |k| {
                sel.concurrent(.trilha, trilha, .{ io, ctx, lista, k, l }) catch continue;
                iniciadas += 1;
            }
            for (0..iniciadas) |_| {
                const r = try sel.await();
                if (try r.trilha) return true;
            }
            return false;
        }

        fn trilha(io: Io, ctx: Ctx, lista: []const IpAddress, k: usize, l: usize) Io.Cancelable!bool {
            const inicio = Io.Timestamp.now(io, .awake);
            var i = k;
            while (i < lista.len) : (i += l) {
                const passou = inicio.durationTo(Io.Timestamp.now(io, .awake));
                const resta = prazo_trilha.nanoseconds - passou.nanoseconds;
                if (resta <= 0) break;
                const prazo: Io.Duration = .{ .nanoseconds = @min(resta, prazo_candidato.nanoseconds) };
                relay.comPrazo(io, prazo, tentar, .{ ctx, lista[i] }) catch |e| switch (e) {
                    error.Canceled => return error.Canceled,
                    else => continue,
                };
                return true;
            }
            return false;
        }
    };
}

// --- Testes (spec 03 §4 e apêndice A.1; spec 02 apêndice C) ---------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

test "A.1: preâmbulo e resposta" {
    const p: Preambulo = .{ .rid = 5000001, .cid = 0x1122334455667788, .sid = 7 };
    const b = p.montar();
    try testing.expectEqualSlices(u8, &hex("00140001" ++ "00000000004c4b41" ++ "1122334455667788" ++ "00000007"), &b);
    try testing.expectEqualSlices(u8, &hex("04c327a5"), &resposta(&b));
    try testing.expectEqual(p, Preambulo.ler(&b).?);
    // O exemplo do apêndice C de spec 02.
    const c = (Preambulo{ .rid = 0x0000014A2B3C4D5E, .cid = 0x1122334455667788, .sid = 0xc1d }).montar();
    try testing.expectEqualSlices(u8, &hex("00140001" ++ "0000014a2b3c4d5e" ++ "1122334455667788" ++ "00000c1d"), &c);
    try testing.expectEqualSlices(u8, &hex("f9772e67"), &resposta(&c));
}

test "§4.6: as condições do respondedor" {
    const rid: u64 = 5000001;
    const cid: u64 = 0x1122334455667788;
    const bom = (Preambulo{ .rid = rid, .cid = cid, .sid = 7 }).montar();
    try testing.expect(valido(&bom, rid, cid));
    // Assinatura, RID, CID e SID errados; RID e CID zero.
    var x = bom;
    x[1] = 0x15;
    try testing.expect(!valido(&x, rid, cid));
    try testing.expect(!valido(&bom, rid + 1, cid));
    try testing.expect(!valido(&bom, rid, cid + 1));
    try testing.expect(!valido(&(Preambulo{ .rid = rid, .cid = cid, .sid = 0 }).montar(), rid, cid));
    try testing.expect(!valido(&(Preambulo{ .rid = 0, .cid = cid, .sid = 7 }).montar(), 0, cid));
    try testing.expect(!valido(&(Preambulo{ .rid = rid, .cid = 0, .sid = 7 }).montar(), rid, 0));
    // Qualquer SID ≠ 0 vale.
    try testing.expect(valido(&(Preambulo{ .rid = rid, .cid = cid, .sid = 0xffffffff }).montar(), rid, cid));
}

fn end(comptime s: []const u8, porta: u16) IpAddress {
    return IpAddress.parse(s, porta) catch unreachable;
}

test "§4.3: grupos, intercalação, loopback e trilhas" {
    try testing.expectEqual(@as(u2, 0), grupo(end("203.0.113.4", 1)));
    try testing.expectEqual(@as(u2, 2), grupo(end("172.20.0.1", 1)));
    try testing.expectEqual(@as(u2, 0), grupo(end("172.32.0.1", 1)));
    try testing.expectEqual(@as(u2, 2), grupo(end("169.254.3.4", 1)));
    try testing.expectEqual(@as(u2, 1), grupo(end("2001:db8::1", 1)));
    try testing.expectEqual(@as(u2, 3), grupo(end("fd00::1", 1)));
    try testing.expectEqual(@as(u2, 3), grupo(end("2001:0:1::1", 1)));
    try testing.expectEqual(@as(u2, 3), grupo(end("::1", 1)));
    try testing.expectEqual(@as(u2, 0), grupo(end("::ffff:198.51.100.7", 1)));

    const cands = [_]IpAddress{
        end("192.168.1.20", 40000), end("10.0.0.5", 40000), end("198.51.100.7", 40000),
        end("2001:db8::7", 40000),  end("fd12::7", 40000),  end("127.0.0.1", 40000),
        end("203.0.113.9", 40000),
    };
    var out: [32]IpAddress = undefined;
    const l = ordenar(&cands, false, &out);
    const esperado = [_]IpAddress{
        end("198.51.100.7", 40000), end("2001:db8::7", 40000), end("192.168.1.20", 40000), end("fd12::7", 40000),
        end("203.0.113.9", 40000),  end("10.0.0.5", 40000),
    };
    try testing.expectEqual(esperado.len, l.len);
    for (esperado, l) |a, b| try testing.expect(a.eql(&b));
    // Com a conexão de controle em loopback, o 127.0.0.1 fica (grupo 2, depois do 10.0.0.5).
    const l2 = ordenar(&cands, true, &out);
    try testing.expectEqual(@as(usize, 7), l2.len);
    try testing.expect(l2[6].eql(&end("127.0.0.1", 40000)));
    try testing.expectEqual(@as(usize, 0), trilhas(0));
    try testing.expectEqual(@as(usize, 3), trilhas(3));
    try testing.expectEqual(@as(usize, 4), trilhas(9));
}

test "§4.1: candidatos locais" {
    var out: [1]IpAddress = undefined;
    const l = candidatosLocais(end("192.168.15.20", 51515), 40123, &out);
    try testing.expectEqual(@as(usize, 1), l.len);
    try testing.expect(l[0].eql(&end("192.168.15.20", 40123)));
    try testing.expect(candidatosLocais(end("::ffff:10.1.2.3", 9), 7, &out)[0].eql(&end("10.1.2.3", 7)));
    try testing.expectEqual(@as(usize, 0), candidatosLocais(end("0.0.0.0", 1), 7, &out).len);
    try testing.expectEqual(@as(usize, 0), candidatosLocais(end("fe80::1", 1), 7, &out).len);
    try testing.expectEqual(@as(usize, 0), candidatosLocais(end("224.0.0.1", 1), 7, &out).len);
    try testing.expectEqual(@as(usize, 0), candidatosLocais(end("10.1.2.3", 1), 0, &out).len);
    // Loopback: a conexão de controle é loopback, então ele vale (servidor local).
    try testing.expectEqual(@as(usize, 1), candidatosLocais(end("127.0.0.1", 1), 7, &out).len);
}

/// Um respondedor de teste: aceita uma conexão e responde (ou não) ao preâmbulo.
fn respondedorTeste(io: Io, e: *Escuta, rid: u64, cid: u64, eco: []const u8) !void {
    var c: Conexao = undefined;
    c.iniciar(io, try e.aceitar(io));
    defer c.fechar(io);
    try responder(c.reader(), c.writer(), rid, cid);
    try c.writer().writeAll(eco);
    try c.writer().flush();
}

test "rendezvous em loopback: preâmbulo, checksum e o stream depois; preâmbulo errado fica sem resposta" {
    // A std do Zig 0.17 ainda não manda UDP (nem fecha um `accept` pendente) direito no
    // Windows: lá o larperd fica só no relay (larperd.zig, `so_relay`), e este caminho não roda.
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    var e = try Escuta.abrir(io);
    defer e.fechar(io);
    const destino = end("127.0.0.1", e.porta());
    const rid: u64 = 5000001;
    const cid: u64 = 0x1122334455667788;
    const p = (Preambulo{ .rid = rid, .cid = cid, .sid = 7 }).montar();

    var f = try io.concurrent(respondedorTeste, .{ io, &e, rid, cid, "depois" });
    var c: Conexao = undefined;
    try c.discar(io, destino, &p, prazo_connect);
    try testing.expectEqualSlices(u8, "depois", try c.reader().takeArray(6));
    c.fechar(io);
    try f.await(io);

    // CID errado: o respondedor fecha sem responder; o abridor vê o fim do stream.
    var g = try io.concurrent(respondedorTeste, .{ io, &e, rid, cid + 1, "" });
    try testing.expectError(error.EndOfStream, c.discar(io, destino, &p, prazo_connect));
    try testing.expectError(error.PreambuloInvalido, g.await(io));
}

const Contagem = struct {
    tentados: std.atomic.Value(usize) = .init(0),
    vence: IpAddress,

    fn tentar(c: *Contagem, destino: IpAddress) anyerror!void {
        _ = c.tentados.fetchAdd(1, .monotonic);
        if (!destino.eql(&c.vence)) return error.Falhou;
    }
};

test "trilhas: a primeira que vence encerra a corrida; sem vencedor, false" {
    const io = testing.io;
    const lista = [_]IpAddress{ end("10.0.0.1", 1), end("10.0.0.2", 1), end("10.0.0.3", 1), end("10.0.0.4", 1), end("10.0.0.5", 1), end("10.0.0.6", 1) };
    var c: Contagem = .{ .vence = lista[5] };
    try testing.expect(try Trilhas(*Contagem, Contagem.tentar).rodar(io, &c, &lista));
    var nenhum: Contagem = .{ .vence = end("10.9.9.9", 1) };
    try testing.expect(!try Trilhas(*Contagem, Contagem.tentar).rodar(io, &nenhum, &lista));
    try testing.expectEqual(@as(usize, 6), nenhum.tentados.load(.monotonic));
    try testing.expect(!try Trilhas(*Contagem, Contagem.tentar).rodar(io, &nenhum, &.{}));
}
