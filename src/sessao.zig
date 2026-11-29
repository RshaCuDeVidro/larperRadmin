//! A sessão de controle (spec 01 §1 a §7): o marcador e o bloco RSA, o SH dentro do canal
//! com K0 e a troca para K1. Daí em diante, cada frame leva um registro cifrado com uma
//! mensagem de controle (spec 02).
//!
//! Os dois lados estão aqui: o cliente fala com o servidor de coordenação, e o servidor serve
//! aos testes e ao servidor próprio. Os dois falam por um `std.Io.Reader` e um
//! `std.Io.Writer`, então tanto faz se embaixo é TCP, um relay ou bytes num teste.
const std = @import("std");
const Io = std.Io;
const channel = @import("channel.zig");
const sh = @import("sh.zig");
const rsa = @import("rsa.zig");

pub const Error = error{ BadEcho, BadMarker, UnknownIdentity, BadFrame, BadBlock } ||
    sh.Error || channel.OpenError || Io.Reader.Error || Io.Writer.Error;

/// O que o cliente sorteia para abrir uma sessão. Os testes passam valores fixos.
pub const Sorteio = struct {
    z: [rsa.secret_length]u8,
    /// O padding do bloco RSA; só os primeiros `PublicKey.paddingLength()` bytes valem.
    ps: [1024 - 79]u8,
    a: sh.Secret,

    pub fn novo(io: Io, chave: *const rsa.PublicKey) Sorteio {
        var s: Sorteio = .{ .z = undefined, .ps = undefined, .a = .random(io) };
        io.random(&s.z);
        rsa.nonzeroRandom(io, s.ps[0..chave.paddingLength()]);
        return s;
    }
};

pub const Sessao = struct {
    r: *Io.Reader,
    w: *Io.Writer,
    canal: channel.Channel,
    /// Onde chegam os registros (decifrados no lugar) e onde os que saem são cifrados.
    rx: []u8,
    tx: []u8,
    /// O maior frame aceito: o do handshake até o rekey, depois o da sessão.
    limite: usize = channel.max_handshake_frame,

    /// Cifra `plain` num registro e manda o frame.
    pub fn enviar(s: *Sessao, plain: []const u8) Error!void {
        try channel.writeFrame(s.w, s.canal.seal(plain, s.tx));
        try s.w.flush();
    }

    /// Espera o próximo frame e devolve o plaintext (um pedaço de `rx`, válido até a próxima
    /// leitura).
    pub fn receber(s: *Sessao) Error![]u8 {
        return s.canal.open(try channel.readFrame(s.r, s.rx[0..@min(s.rx.len, s.limite)]));
    }

    fn concluir(s: *Sessao, key: *const [sh.key_length]u8) void {
        s.canal.rekey(key[0..32].*);
        s.limite = channel.max_frame;
    }
};

/// O cliente: marcador, bloco RSA, eco, SH com K0 e rekey para K1 (spec 01 §1). Volta com o
/// canal em K1, e o próximo registro a enviar é o Login.
pub fn abrirCliente(
    r: *Io.Reader,
    w: *Io.Writer,
    rx: []u8,
    tx: []u8,
    chave: *const rsa.PublicKey,
    proposito: rsa.Purpose,
    id: u64,
    senha: []const u8,
    sorteio: *const Sorteio,
) Error!Sessao {
    var cli = try sh.Client.init(id, senha, sorteio.a);
    try channel.writeFrame(w, &rsa.marker);
    var bloco: [1024]u8 = undefined;
    try channel.writeFrame(w, chave.encrypt(&rsa.message(proposito, &sorteio.z), sorteio.ps[0..chave.paddingLength()], &bloco));
    try w.flush();
    var eco: [rsa.marker.len]u8 = undefined;
    if (!std.mem.eql(u8, try channel.readFrame(r, &eco), &rsa.marker)) return error.BadEcho;

    var s: Sessao = .{ .r = r, .w = w, .canal = .init(sorteio.z[0..32].*), .rx = rx, .tx = tx };
    var b1: [20]u8 = undefined;
    try s.enviar(cli.hello(&b1));
    var b3: [sh.prime_length + 12]u8 = undefined;
    try s.enviar(try cli.group(try s.receber(), &b3));
    var b5: [32]u8 = undefined;
    try s.enviar(try cli.public(try s.receber(), &b5));
    // O servidor já está em K1 quando o SH-6 chega; o cliente troca depois de conferir o M2.
    const key = try cli.finish(try s.receber());
    s.concluir(&key);
    return s;
}

/// Como o servidor autentica uma identidade no SH (spec 01 §8.7).
pub const Segredo = union(enum) {
    /// Pela senha: o salt é sorteado na hora (propósito 3, canal entre peers).
    senha: []const u8,
    /// Pelo verificador guardado (propósitos 4 e 5, entrada em rede privada).
    verificador: struct { salt: []const u8, v: []const u8 },
};

/// Quem decide, a partir do propósito e da identidade pedida, como autenticar. null fecha a
/// conexão (identidade desconhecida).
pub const Autenticador = struct {
    ptr: *anyopaque,
    segredo: *const fn (ptr: *anyopaque, proposito: rsa.Purpose, id: u64) ?Segredo,
};

pub const Aceita = struct { sessao: Sessao, proposito: rsa.Purpose, id: u64 };

/// O servidor: marcador, bloco RSA (até 4096 bytes), eco e o SH, e o rekey logo depois de
/// mandar o SH-6. `salt` serve à variante por senha; `b` é o expoente do servidor.
pub fn aceitarServidor(
    r: *Io.Reader,
    w: *Io.Writer,
    rx: []u8,
    tx: []u8,
    chave: *const rsa.PrivateKey,
    auth: Autenticador,
    salt: []const u8,
    b: sh.Secret,
) Error!Aceita {
    var mk: [rsa.marker.len]u8 = undefined;
    if (!std.mem.eql(u8, try channel.readFrame(r, &mk), &rsa.marker)) return error.BadMarker;
    var blk: [4096]u8 = undefined;
    const boot = try chave.decrypt(try channel.readFrame(r, &blk));
    try channel.writeFrame(w, &rsa.marker);
    try w.flush();

    var s: Sessao = .{ .r = r, .w = w, .canal = .init(boot.z[0..32].*), .rx = rx, .tx = tx };
    var srv = sh.Server.init(b);
    const id = try srv.hello(try s.receber());
    const seg = auth.segredo(auth.ptr, boot.purpose, id) orelse return error.UnknownIdentity;
    var b2: [sh.max_message]u8 = undefined;
    try s.enviar(switch (seg) {
        .senha => |p| try srv.offerPassword(p, salt, &b2),
        .verificador => |ver| try srv.offer(ver.salt, ver.v, &b2),
    });
    var b4: [sh.prime_length + 12]u8 = undefined;
    try s.enviar(try srv.public(try s.receber(), &b4));
    var b6: [32]u8 = undefined;
    const fim = try srv.finish(try s.receber(), &b6);
    try s.enviar(fim.reply);
    s.concluir(&fim.key);
    return .{ .sessao = s, .proposito = boot.purpose, .id = id };
}

// --- Testes --------------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

/// Os vetores V5, V6 e V9 da spec 01 §13.
const v = struct {
    const id: u64 = 0x000001a2b3c4d5e6;
    const senha = hex("303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f");
    const a = hex("46fce31724633f6e4182a42f478798246bdda36cb9f85daa6f83cf02ce5c3791");
    const bloco = hex("34c563e866acfd3b9e60c5a051ef80ae4f3a358fd4bd2c54f7accd6423474999f724107c471e2f287b1aafb6c4a635141f26bfffef59f85e67b39872970a359763ce2b594eb53e6040409348808d26f988cd309f756fee8138bc344050ec31b33875796b7438a367addac788078438e3a6d88fb96226a9836b0c211295ab354c6c215947e368b782871087ca5ce64f53b88de4ebed8a7545a66707077ecca65de3326311c12972c9ef3c8689c153e827067654f663b63b2f83c918dd45bda419");
    const c_sh1 = hex("000000208f145e3b77b88c46940491f40d2844d2b016da453baf5d818f5894cbc4924423");
    const s_sh2 = hex("000000f0c3a1866162a02351b278ae834233b0ab640c5a3ae695c03ce32c012e97c04d67cf2304fe66093b92121c304d4219407a87d5d48e41e4603d248b0a5d27cf7671b27dafdb0cefe5773bbac10b8533d374cee6c8cc4ead1ab853350f8410d2fd1a99ebceb947bafe2a711d5863f65938d7187197fa6d0d92e258e68e7af7f149488bb583bc64a96290610f8b4bf1c13f4521dd8c1b8f2f23a7bd7c2f13a352532804107ae8c520122dc833efea2fac87b713365f31f7c814b1a5880a44862fbb696b03f685eb0c1d487d402fa0d64756847f0bb4739d6378786eb8608251401e3cb13532af88603a16ce9bd262c014783a");
    const c_sh3 = hex("000000e0d9b848d77e782608031343b8e1eadc97ddf2aa825da2eee86e1e2a61db48687863897167280aaf2db872a873926593e32c97c825b13251c6989fe0dba8bde6ee3c9dd6a6b0df21920a003753f7d64bb937e14b0591a95ab22ed291e5da37218cda1a2854d2d3dd4c653b658adb7475cafeb6bfbfa353d8fd6411ac2f17ca066883727abf8f21afe7b2b489af766fd61c6a3710ba181a62aaceb8efb98c35d0ecd201c2cf6231274e305a6adfd698caf47949f66c2f59230b140b67d76bd4068dfdc6209d9c8b888350a02fa9a606185eb7587c50cda54735cf2cf22a8106eda3");
    const s_sh4 = hex("000000e051b2566a273aa7fe756d783f03b838226a59ffa5806a67a0e47dae0182296351ffdc4f81b1eedeaff9a23a152a2272057ebfa31f27806e1ae15a17c9f54e0b09d2a5217c9529f3ec0d731565d0a8654dea31d0af23f0558db1605644cc6230fc436032fae3e5d6dce7fd6046d7072fca5e3c41d886312e9d1a329906db36ce12ab1c28daea0c8568116855455a76e12129a71c909ecec9a2eae6568c7133b0a02db6a0336faaadf959c4011242cac1bfb395a0b36f8edf7be2024d3e03dccfeb1e8eb38532e32ef8afcc464927ce89796f6f043aa7667dde4905a180b3a48eb1");
    const c_sh5 = hex("00000030d97f64debc675dcaecfd0241132248f9094fba77800cf8377f11e7781f07f3c8dbb00b38f2169c3d8fc90c08be04285e");
    const s_sh6 = hex("00000030c8f3d4c9ec6174c77b2628551212d978f271f4fae3d78b341e3250f8096c4067f721ea1ca14782a4ae72639c6952ef51");
    const c_k1 = hex("000000307d2d06cbf7215ce0d015b927e70eb962ab33de65bbb61e6c99b06460e564a14a79e50b82e7ffbada12a5c5b32fcfa224");
    const s_k1 = hex("000000302cb348d38c3978a58e682a74ae7e6c8795d4ef2a35ad6524d499bf8f467ec639f50e42c52eecc5e3cd14ccdbca2bb10d");
};

fn sorteioDosVetores() Sorteio {
    var s: Sorteio = .{ .z = undefined, .ps = undefined, .a = .fromBytes(&v.a) };
    for (&s.z, 0x40..) |*b, i| b.* = @intCast(i);
    for (s.ps[0..113], 0..) |*b, i| b.* = @intCast((37 * i + 11) % 255 + 1);
    return s;
}

test "o cliente abre a sessão byte a byte como nos vetores (V6, V9)" {
    // O que o servidor manda, na ordem: o eco e os registros do V6.
    const entrada = hex("0000000403000000") ++ v.s_sh2 ++ v.s_sh4 ++ v.s_sh6 ++ v.s_k1;
    var r: Io.Reader = .fixed(&entrada);
    var saida: [4096]u8 = undefined;
    var w: Io.Writer = .fixed(&saida);
    var rx: [65536]u8 = undefined;
    var tx: [65536]u8 = undefined;
    const chave = rsa.PublicKey.official();
    const sorteio = sorteioDosVetores();

    // O propósito 3 é o do V9; o SH do V6 não depende do propósito.
    var s = try abrirCliente(&r, &w, &rx, &tx, &chave, .register, v.id, &v.senha, &sorteio);
    try s.enviar("PRIMEIRO REGISTRO APOS REKEY (C->S)");
    const esperado = hex("0000000403000000") ++ hex("000000c0") ++ v.bloco ++ v.c_sh1 ++ v.c_sh3 ++ v.c_sh5 ++ v.c_k1;
    try testing.expectEqualSlices(u8, &esperado, w.buffered());
    try testing.expectEqualStrings("resposta do servidor apos rekey", try s.receber());
}

const AuthTeste = struct {
    fn segredo(_: *anyopaque, proposito: rsa.Purpose, id: u64) ?Segredo {
        if (proposito != .register or id < 1 or id > 1000) return null;
        return .{ .senha = "rpassword" };
    }
};

fn servidorTeste(io: Io, server: *Io.net.Server) !void {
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
    var ac = try aceitarServidor(&sr.interface, &sw.interface, &rx, &tx, &chave, .{ .ptr = &nada, .segredo = AuthTeste.segredo }, &salt, .random(io));
    try testing.expectEqual(rsa.Purpose.register, ac.proposito);
    try testing.expectEqual(@as(u64, 777), ac.id);
    // Eco cifrado: o que chega volta com um prefixo.
    var buf: [128]u8 = undefined;
    const msg = try ac.sessao.receber();
    try ac.sessao.enviar(try std.fmt.bufPrint(&buf, "eco: {s}", .{msg}));
}

test "cliente e servidor por TCP de verdade, em loopback" {
    const io = testing.io;
    var addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var fut = try io.concurrent(servidorTeste, .{ io, &server });

    const destino = server.socket.address;
    const stream = try destino.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var rb: [4096]u8 = undefined;
    var wb: [4096]u8 = undefined;
    var sr = stream.reader(io, &rb);
    var sw = stream.writer(io, &wb);
    var rx: [65536]u8 = undefined;
    var tx: [65536]u8 = undefined;
    const chave = try rsa.PublicKey.init(&rsa.teste.n);
    const sorteio = Sorteio.novo(io, &chave);
    var s = try abrirCliente(&sr.interface, &sw.interface, &rx, &tx, &chave, .register, 777, "rpassword", &sorteio);
    try s.enviar("olá, servidor");
    try testing.expectEqualStrings("eco: olá, servidor", try s.receber());
    try fut.await(io);
}
