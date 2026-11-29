//! Os fluxos do cliente sobre a sessão de controle: o registro de um dispositivo novo (spec 01
//! §10, spec 02 §6.4), a identidade que ele deixa e que o cliente guarda (spec 02 §11), e o
//! Login da sessão de anexação (propósito 4, spec 02 §7.1).
const std = @import("std");
const Io = std.Io;
const controle = @import("controle.zig");
const sessao = @import("sessao.zig");

/// A identidade deste dispositivo: o que o Registered entrega e o cliente guarda. A credencial
/// é segredo de longa duração (a senha SH dos propósitos 4 e 5).
pub const Identidade = struct {
    rid: u64,
    vip: [4]u8,
    companion: [16]u8,
    /// O servidor das sessões seguintes.
    servidor: [4]u8,
    nome_buf: [controle.max_unidades_nome * 3]u8 = undefined,
    nome_len: usize = 0,
    cred_buf: [controle.max_credencial]u8 = undefined,
    cred_len: usize = 0,
    /// O 0x0A0001C7, de uso desconhecido: guardado, nunca usado (spec 01 §10.3).
    legada_buf: [controle.max_credencial]u8 = undefined,
    legada_len: usize = 0,

    pub fn nome(i: *const Identidade) []const u8 {
        return i.nome_buf[0..i.nome_len];
    }

    pub fn credencial(i: *const Identidade) []const u8 {
        return i.cred_buf[0..i.cred_len];
    }

    pub fn deRegistered(r: controle.Registered) error{SemEspaco}!Identidade {
        var i: Identidade = .{ .rid = r.rid, .vip = r.vip, .companion = r.companion, .servidor = r.servidor_origem };
        i.nome_len = (try r.nome.utf8(&i.nome_buf)).len;
        @memcpy(i.cred_buf[0..r.credencial.len], r.credencial);
        i.cred_len = r.credencial.len;
        if (r.credencial_legada) |l| {
            @memcpy(i.legada_buf[0..l.len], l);
            i.legada_len = l.len;
        }
        return i;
    }

    /// Uma linha `chave=valor` por campo; a credencial em hex (o SH usa os bytes crus, não o
    /// texto hex).
    pub fn escrever(i: *const Identidade, w: *Io.Writer) Io.Writer.Error!void {
        try w.print("rid={d}\nvip={d}.{d}.{d}.{d}\nservidor={d}.{d}.{d}.{d}\nnome={s}\n", .{
            i.rid,         i.vip[0],      i.vip[1],      i.vip[2],      i.vip[3],
            i.servidor[0], i.servidor[1], i.servidor[2], i.servidor[3], i.nome(),
        });
        try w.print("companion={x}\ncredencial={x}\nlegada={x}\n", .{ &i.companion, i.credencial(), i.legada_buf[0..i.legada_len] });
    }

    pub fn ler(texto: []const u8) error{Formato}!Identidade {
        var i: Identidade = .{ .rid = 0, .vip = undefined, .companion = undefined, .servidor = undefined };
        var tem: [6]bool = @splat(false);
        var linhas = std.mem.splitScalar(u8, texto, '\n');
        while (linhas.next()) |linha_crua| {
            const linha = std.mem.trimEnd(u8, linha_crua, "\r");
            const eq = std.mem.findScalar(u8, linha, '=') orelse continue;
            const k = linha[0..eq];
            const v = linha[eq + 1 ..];
            if (std.mem.eql(u8, k, "rid")) {
                i.rid = std.fmt.parseInt(u64, v, 10) catch return error.Formato;
                tem[0] = true;
            } else if (std.mem.eql(u8, k, "vip")) {
                i.vip = ip4(v) orelse return error.Formato;
                tem[1] = true;
            } else if (std.mem.eql(u8, k, "servidor")) {
                i.servidor = ip4(v) orelse return error.Formato;
                tem[2] = true;
            } else if (std.mem.eql(u8, k, "nome")) {
                if (v.len > i.nome_buf.len) return error.Formato;
                @memcpy(i.nome_buf[0..v.len], v);
                i.nome_len = v.len;
                tem[3] = true;
            } else if (std.mem.eql(u8, k, "companion")) {
                if (v.len != 32) return error.Formato;
                _ = std.fmt.hexToBytes(&i.companion, v) catch return error.Formato;
                tem[4] = true;
            } else if (std.mem.eql(u8, k, "credencial")) {
                i.cred_len = (std.fmt.hexToBytes(&i.cred_buf, v) catch return error.Formato).len;
                tem[5] = true;
            } else if (std.mem.eql(u8, k, "legada")) {
                i.legada_len = (std.fmt.hexToBytes(&i.legada_buf, v) catch return error.Formato).len;
            }
        }
        for (tem) |t| if (!t) return error.Formato;
        if (i.cred_len < controle.min_credencial) return error.Formato;
        return i;
    }
};

fn ip4(s: []const u8) ?[4]u8 {
    var out: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, s, '.');
    for (&out) |*o| o.* = std.fmt.parseInt(u8, it.next() orelse return null, 10) catch return null;
    if (it.next() != null) return null;
    return out;
}

pub const Registro = union(enum) {
    /// A identidade ficou no `id` passado a `registrar`.
    registrado,
    /// O servidor manda procurar outro (op 12): recomece lá, com RSA e SH novos.
    redirecionado: [4]u8,
    /// Encerrou sem registrar (op 16).
    recusado: ?controle.Encerrada.Motivo,
};

/// Depois do handshake de propósito 3, manda o Login de registro e espera a resposta: o 21 e
/// depois o 8, um redirect ou uma recusa (spec 01 §10.2). `id` guarda a identidade grande
/// sem passar pela pilha de quem chama.
pub fn registrar(s: *sessao.Sessao, nome: []const u8, id: *Identidade) !Registro {
    var buf: [controle.max_login]u8 = undefined;
    try s.enviar(try (controle.Login{ .nome = nome, .proposito = .register }).montar(&buf));
    while (true) switch (try controle.lerDoServidor(try s.receber())) {
        .registered => |r| {
            id.* = try Identidade.deRegistered(r);
            return .registrado;
        },
        .redirect => |r| return .{ .redirecionado = r.host },
        .encerrada => |e| return .{ .recusado = e.motivo },
        .login_complete, .heartbeat, .mensagem, .networks, .resposta_rede, .passo_entrada, .networks_changes, .join_approved, .recusa, .public_networks, .new_connection, .candidatos_tcp, .endpoint_mapeado, .candidatos_udp, .oferta_relay, .outro => {},
    };
}

/// O Login da sessão de anexação (propósito 4), com a latência medida no SH (ms).
pub fn entrar(s: *sessao.Sessao, nome: []const u8, latencia: u32) !void {
    var buf: [controle.max_login]u8 = undefined;
    try s.enviar(try (controle.Login{ .nome = nome, .proposito = .{ .attach = .{ .latencia = latencia } } }).montar(&buf));
}

// --- Testes --------------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;
const rsa = @import("rsa.zig");
const tlv = @import("tlv.zig");

/// O LoginComplete e o Registered de spec 02 §13.9 (a credencial a0..bf por extenso).
const resposta_registro = hex("00000004" ++ "01000320" ++ "00000015" ++
    "00000004" ++ "0100025b" ++ "00000c1d" ++
    "00000028" ++ "00001340" ++
    "0000000c" ++ "0e00036c" ++ "3230332e302e3131332e3500" ++
    "0000000c" ++ "0e00036c" ++ "3230332e302e3131332e3600");
const registered = hex("00000004" ++ "01000320" ++ "00000008" ++
    "0000009a" ++ "00001233" ++
    "00000008" ++ "020001e1" ++ "0000014a2b3c4d5e" ++
    "00000004" ++ "01000305" ++ "1a2b3c4d" ++
    "00000016" ++ "03000304" ++ "00420061006e0063006100640061002d003000370001" ++
    "00000010" ++ "09000305" ++ "fdfd000000000000000000001a2b3c4d" ++
    "00000020" ++ "0a0001c8" ++ "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf" ++
    "00000018" ++ "030001e2" ++ "003200300033002e0030002e003100310033002e00340001");

const AuthRegistro = struct {
    fn segredo(_: *anyopaque, proposito: rsa.Purpose, id: u64) ?sessao.Segredo {
        if (proposito != .register or id < 1 or id > controle.max_seletor) return null;
        return .{ .senha = "rpassword" };
    }
};

/// O servidor de teste: handshake, confere que chegou um Login de registro e responde com o
/// 21 e o 8 da spec.
fn servidorRegistro(io: Io, server: *Io.net.Server) !void {
    const stream = try server.accept(io);
    defer stream.close(io);
    var rb: [4096]u8 = undefined;
    var wb: [4096]u8 = undefined;
    var sr = stream.reader(io, &rb);
    var sw = stream.writer(io, &wb);
    var rx: [65536]u8 = undefined;
    var tx: [65536]u8 = undefined;
    const chave: rsa.PrivateKey = .{ .public = try .init(&rsa.teste.n), .d = &rsa.teste.d };
    var salt: [16]u8 = undefined;
    io.random(&salt);
    var nada: u8 = 0;
    var ac = try sessao.aceitarServidor(&sr.interface, &sw.interface, &rx, &tx, &chave, .{ .ptr = &nada, .segredo = AuthRegistro.segredo }, &salt, .random(io));
    const login = try tlv.lerMensagem(try ac.sessao.receber(), .cliente);
    try testing.expectEqual(@as(u32, 20), login.op);
    try ac.sessao.enviar(&resposta_registro);
    try ac.sessao.enviar(&registered);
}

test "registro de ponta a ponta por TCP: handshake, Login, 21 e 8, e a identidade guardada" {
    const io = testing.io;
    var addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var fut = try io.concurrent(servidorRegistro, .{ io, &server });

    const stream = try server.socket.address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var rb: [4096]u8 = undefined;
    var wb: [4096]u8 = undefined;
    var sr = stream.reader(io, &rb);
    var sw = stream.writer(io, &wb);
    var rx: [65536]u8 = undefined;
    var tx: [65536]u8 = undefined;
    const chave = try rsa.PublicKey.init(&rsa.teste.n);
    const sorteio = sessao.Sorteio.novo(io, &chave);
    var s = try sessao.abrirCliente(&sr.interface, &sw.interface, &rx, &tx, &chave, .register, 42, "rpassword", &sorteio);
    const id = try testing.allocator.create(Identidade);
    defer testing.allocator.destroy(id);
    const r = try registrar(&s, "Bancada-07", id);
    try testing.expect(r == .registrado);
    try testing.expectEqual(@as(u64, 0x14a2b3c4d5e), id.rid);
    try testing.expectEqualStrings("Bancada-07", id.nome());
    try testing.expectEqualSlices(u8, &.{ 26, 43, 60, 77 }, &id.vip);
    try testing.expectEqualSlices(u8, &.{ 203, 0, 113, 4 }, &id.servidor);
    try testing.expectEqualSlices(u8, &hex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"), id.credencial());
    try fut.await(io);

    // Guardar e ler de volta.
    var buf: [16384]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try id.escrever(&w);
    const lido = try testing.allocator.create(Identidade);
    defer testing.allocator.destroy(lido);
    lido.* = try Identidade.ler(w.buffered());
    try testing.expectEqual(id.rid, lido.rid);
    try testing.expectEqualStrings(id.nome(), lido.nome());
    try testing.expectEqualSlices(u8, id.credencial(), lido.credencial());
    try testing.expectEqualSlices(u8, &id.companion, &lido.companion);
    try testing.expectError(error.Formato, Identidade.ler("rid=5\n"));
}
