//! O broker de peers do lado do cliente (spec 02 §8 e spec 03 §2, §3, §6.1 e §7).
//!
//! O iniciador abre uma sessão de propósito 5 no servidor do peer, manda o Login com o RID do
//! alvo e recebe o 21 e o 11 (o CID e o segredo) com `pedir`. Daí em diante, lê com `lerEvento`
//! os candidatos (6, 29 e 7) e o 23 com o seu ticket; quem manda os ops 2, 28, 3 e 22 e corre os
//! caminhos é a malha. `iniciar` é o fluxo inteiro do modo só relay (spec 03 §7.5): só o op 22.
//!
//! O aceitante recebe o 11 e o resto pela sessão de anexação, com o CID da oferta; o
//! `Aceitante` daqui é o do modo só relay, que pede o próprio ticket com o op 22 e espera o 23.
//! Com o ticket, os dois conectam no relay (`relay.zig`) e fazem o handshake do canal
//! (`peer.zig`) com o segredo como senha.
const std = @import("std");
const Io = std.Io;
const controle = @import("controle.zig");
const sessao = @import("sessao.zig");
const relay = @import("relay.zig");
const tlv = @import("tlv.zig");
const log = std.log.scoped(.broker);

/// O iniciador lê no máximo 32 registros na sessão de propósito 5 antes de desistir (spec 03
/// §7.2). O prazo da leitura (30 s, e 12 s depois do 23) é de quem chama.
pub const max_registros = 32;
/// No modo só relay, o aceitante pede o ticket 300 ms depois de começar (spec 03 §7.3).
pub const espera_pedido_aceitante: Io.Duration = .fromMilliseconds(300);

/// Uma oferta de conexão (op 11), copiada da mensagem: o buffer da sessão é reaproveitado.
pub const Oferta = struct {
    cid: u64,
    /// O RID do outro lado.
    rid: u64,
    buf: [controle.max_segredo]u8 = undefined,
    len: usize = 0,

    pub fn de(nc: controle.NewConnection) Oferta {
        var o: Oferta = .{ .cid = nc.cid, .rid = nc.rid, .len = nc.segredo.len };
        @memcpy(o.buf[0..o.len], nc.segredo);
        return o;
    }

    /// A senha do handshake de peer (`peer.Lado.senha`).
    pub fn senha(o: *const Oferta) []const u8 {
        return o.buf[0..o.len];
    }
};

/// Onde e com que ticket entrar no relay (op 23).
pub const Relay = struct {
    destino: Io.net.IpAddress,
    ticket: relay.Ticket,

    pub fn de(o: controle.OfertaRelay) Relay {
        return .{ .destino = o.destino(), .ticket = o.ticket };
    }
};

/// O que o iniciador sai sabendo.
pub const Iniciado = struct {
    oferta: Oferta,
    relay: Relay,
    /// O ID do servidor do 21, que o preâmbulo do TCP direto usa.
    id_servidor: ?u32,
};

pub const ErroIniciador = error{
    /// Op 44: o servidor não intermedeia (alvo offline, ou sem rede aprovada em comum) (§8.3).
    Recusado,
    /// Op 16 na sessão de propósito 5.
    Encerrado,
    /// Op 11 com outro RID que não o alvo, ou um segundo op 11 na mesma sessão (§8.3).
    OfertaInvalida,
    /// 32 registros sem o 11 e o 23 (spec 03 §7.2).
    SemOferta,
} || sessao.Error || controle.ErroLeitura || controle.ErroEscrita;

/// O iniciador no modo só relay (spec 02 §8.7 e spec 03 §7.5). Depois do handshake de propósito
/// 5, manda o Login com o alvo, espera o 21 e o 11 (em qualquer ordem), confere o RID e pede o
/// relay; volta com o 23 do mesmo CID. Não manda op 2, 28 nem 3, e ignora 6, 7 e 29. A sessão
/// fica aberta enquanto o canal viver e fecha junto (§8.7, item 8).
pub fn iniciar(s: *sessao.Sessao, nome: []const u8, latencia: u32, alvo: u64, out: *Iniciado) ErroIniciador!void {
    var p: Pedido = undefined;
    try pedir(s, nome, latencia, alvo, &p);
    out.oferta = p.oferta;
    out.id_servidor = p.id_servidor;
    var b: [controle.max_broker]u8 = undefined;
    try s.enviar(try (controle.PedidoRelay{ .cid = p.oferta.cid }).montar(&b));
    while (p.lidos < max_registros) {
        p.lidos += 1;
        switch (try lerEvento(s, p.oferta.cid)) {
            .login => |lc| out.id_servidor = lc.id_servidor orelse out.id_servidor,
            .relay => |r| {
                out.relay = r;
                return;
            },
            else => {},
        }
    }
    return error.SemOferta;
}

/// O que o iniciador sabe ao receber o 11 (spec 02 §8.7, itens 1 a 3).
pub const Pedido = struct {
    oferta: Oferta,
    /// Do 21, se ele veio antes do 11 (um 21 depois chega por `lerEvento`).
    id_servidor: ?u32,
    ues: controle.HostsUes,
    /// Quantos registros da sessão já foram lidos, para o limite de 32 (spec 03 §7.2).
    lidos: usize,
};

/// Manda o Login de propósito 5 com o alvo e lê até o 11, guardando o SID e os hosts UES de um
/// 21 que venha antes (spec 02 §8.7). Confere o RID do 11; o 44 e o 16 abortam (§8.5), e as
/// outras mensagens malformadas se descartam (`descartar`).
pub fn pedir(s: *sessao.Sessao, nome: []const u8, latencia: u32, alvo: u64, out: *Pedido) ErroIniciador!void {
    var buf: [controle.max_login]u8 = undefined;
    try s.enviar(try (controle.Login{ .nome = nome, .proposito = .{ .broker = .{ .latencia = latencia, .alvo = alvo } } }).montar(&buf));
    out.id_servidor = null;
    out.ues = .{};
    out.lidos = 0;
    while (out.lidos < max_registros) {
        out.lidos += 1;
        const bytes = try s.receber();
        const m = controle.lerDoServidor(bytes) catch |err| {
            try descartar(bytes, err);
            continue;
        };
        switch (m) {
            .login_complete => |lc| {
                out.id_servidor = lc.id_servidor;
                out.ues = lc.ues;
            },
            .new_connection => |nc| {
                if (nc.rid != alvo) return error.OfertaInvalida;
                out.oferta = .de(nc);
                return;
            },
            // O 44 aborta, traga o RID que trouxer (§8.5).
            .recusa => return error.Recusado,
            .encerrada => return error.Encerrado,
            else => {},
        }
    }
    return error.SemOferta;
}

/// Uma mensagem do broker na sessão de propósito 5, depois do 11, já com o CID conferido.
pub const Evento = union(enum) {
    /// Um 21 que chegou depois do 11.
    login: controle.LoginComplete,
    /// Op 6: os candidatos TCP do outro lado.
    tcp: controle.Candidatos,
    /// Op 29: os candidatos UDP locais do outro lado, com o nonce do aceitante.
    udp: struct { candidatos: controle.Candidatos, nonce: ?u16 },
    /// Op 7: o endpoint mapeado do outro lado (`null` se foi descartado, §8.6).
    mapeado: struct { endpoint: ?Io.net.IpAddress, nonce: ?u16 },
    /// Op 23 com o CID pendente.
    relay: Relay,
    /// Outro CID, ou uma mensagem que não é do broker: ignore.
    nada,
};

/// Lê a próxima mensagem da sessão de propósito 5 (spec 02 §8.5 e §8.6). Um segundo 11 é erro
/// (§8.3); o 44 e o 16 abortam. Uma mensagem malformada que não é nenhuma delas vira `.nada`.
pub fn lerEvento(s: *sessao.Sessao, cid: u64) ErroIniciador!Evento {
    const bytes = try s.receber();
    const m = controle.lerDoServidor(bytes) catch |err| {
        try descartar(bytes, err);
        return .nada;
    };
    if (m.cidBroker()) |c| if (c != cid and m != .new_connection) return .nada;
    return switch (m) {
        .login_complete => |lc| .{ .login = lc },
        .new_connection => error.OfertaInvalida,
        .candidatos_tcp => |c| .{ .tcp = c.candidatos },
        .candidatos_udp => |c| .{ .udp = .{ .candidatos = c.candidatos, .nonce = c.nonce } },
        .endpoint_mapeado => |e| .{ .mapeado = .{ .endpoint = e.endpoint, .nonce = e.nonce } },
        .oferta_relay => |o| .{ .relay = .de(o) },
        .recusa => error.Recusado,
        .encerrada => error.Encerrado,
        else => .nada,
    };
}

/// Uma mensagem da sessão de propósito 5 que não passou na leitura estrita. O 44 e o 16
/// abortam do mesmo jeito (o 44 sem o RID também é recusa), e o 11 malformado é erro; qualquer
/// outra se descarta sozinha, como um candidato inválido (§8.6): uma mensagem quebrada não
/// derruba a negociação inteira, e o relay segue de reserva. Fora do nível externo do TLV, não
/// se sabe nem o opcode, e a tentativa acaba.
fn descartar(bytes: []const u8, err: controle.ErroLeitura) ErroIniciador!void {
    const m = tlv.lerMensagem(bytes, .servidor) catch return err;
    switch (@as(controle.OpServidor, @fromBackingInt(m.op))) {
        .recusa => return error.Recusado,
        .encerrada => return error.Encerrado,
        .new_connection => return err,
        else => log.warn("o op {d} do broker veio malformado ({s}): descartado", .{ m.op, @errorName(err) }),
    }
}

/// O aceitante de uma oferta, no modo só relay (spec 03 §7.3 e §7.5). As mensagens chegam pela
/// anexação; quem chama decide se o RID é um peer elegível do roster (§8.3) e entrega aqui as
/// mensagens com o CID da oferta.
pub const Aceitante = struct {
    oferta: Oferta,
    relay: ?Relay = null,

    pub fn init(nc: controle.NewConnection) Aceitante {
        return .{ .oferta = .de(nc) };
    }

    /// O op 22 que pede o próprio ticket: o serviço oficial não o manda sem pedido (§8.5).
    pub fn montarPedidoRelay(ac: *const Aceitante, buf: *[controle.max_broker]u8) []u8 {
        return (controle.PedidoRelay{ .cid = ac.oferta.cid }).montar(buf) catch unreachable;
    }

    /// Entrega uma mensagem da anexação. Volta `true` quando chega o 23 com o CID da oferta (o
    /// primeiro vale; os repetidos trazem o mesmo ticket). Mensagem de outro CID não é desta oferta.
    pub fn entregar(ac: *Aceitante, m: *const controle.DoServidor) bool {
        if (m.cidBroker() != ac.oferta.cid) return false;
        switch (m.*) {
            .oferta_relay => |o| {
                if (ac.relay == null) ac.relay = .de(o);
                return true;
            },
            else => return false,
        }
    }
};

// --- Testes --------------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;
const channel = @import("channel.zig");
const rsa = @import("rsa.zig");
const peer = @import("peer.zig");

const rid_i: u64 = 5000001;
const rid_a: u64 = 10000001;
const cid_teste: u64 = 0x1122334455667788;
const cred_i = hex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf");
const cred_a = hex("e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
const segredo_teste = hex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");

// O que o servidor de teste manda: 21, 11, 23, 44 e 16.

fn escreverLoginComplete(w: *Io.Writer, id_servidor: u32) !void {
    var e = try tlv.Codificador.mensagem(w, .servidor, @backingInt(controle.OpServidor.login_complete));
    try e.int32(controle.tag.id_servidor, id_servidor);
}

fn escreverNewConnection(w: *Io.Writer, cid: u64, rid: u64, segredo: []const u8) !void {
    var e = try tlv.Codificador.mensagem(w, .servidor, @backingInt(controle.OpServidor.new_connection));
    try e.int64(controle.tag.cid, cid);
    try e.abrir(controle.tag.oferta_conexao);
    try e.int64(controle.tag.rid, rid);
    try e.blob(controle.tag.segredo, segredo);
    e.fechar();
}

fn escreverOfertaRelay(w: *Io.Writer, cid: u64, destino: Io.net.IpAddress, ticket: *const relay.Ticket) !void {
    var e = try tlv.Codificador.mensagem(w, .servidor, @backingInt(controle.OpServidor.oferta_relay));
    try e.int64(controle.tag.cid, cid);
    try e.abrir(controle.tag.oferta_relay);
    var b: [16]u8 = undefined;
    const ip = destino.ip4.bytes;
    try e.texto(controle.tag.host_relay, try std.fmt.bufPrint(&b, "{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }));
    try e.int32(controle.tag.porta_relay, destino.getPort());
    try e.binario(controle.tag.ticket, ticket);
    e.fechar();
}

fn escreverRecusa(w: *Io.Writer, alvo: u64) !void {
    var e = try tlv.Codificador.mensagem(w, .servidor, @backingInt(controle.OpServidor.recusa));
    try e.int64(controle.tag.rid, alvo);
}

fn escreverEncerrada(w: *Io.Writer) !void {
    _ = try tlv.Codificador.mensagem(w, .servidor, @backingInt(controle.OpServidor.encerrada));
}

/// Manda pela sessão uma mensagem montada por `f(w, args...)`.
fn mandar(s: *sessao.Sessao, f: anytype, args: anytype) !void {
    var buf: [4096]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try @call(.auto, f, .{&w} ++ args);
    try s.enviar(w.buffered());
}

/// Uma sessão do iniciador em memória, já depois do rekey: os registros do servidor vêm de
/// `msgs`, cifrados com a mesma chave; o que o cliente manda vai para `saida`.
const SessaoRoteiro = struct {
    entrada: [8192]u8 = undefined,
    saida: [4096]u8 = undefined,
    rx: [65536]u8 = undefined,
    tx: [65536]u8 = undefined,
    r: Io.Reader = undefined,
    w: Io.Writer = undefined,
    s: sessao.Sessao = undefined,

    const chave: [32]u8 = @splat(0x42);

    fn montar(ro: *SessaoRoteiro, msgs: []const []const u8) void {
        var we: Io.Writer = .fixed(&ro.entrada);
        var cc: channel.Channel = .init(chave);
        var rec: [2048]u8 = undefined;
        for (msgs) |m| channel.writeFrame(&we, cc.seal(m, &rec)) catch unreachable;
        ro.r = .fixed(we.buffered());
        ro.w = .fixed(&ro.saida);
        ro.s = .{ .r = &ro.r, .w = &ro.w, .canal = .init(chave), .rx = &ro.rx, .tx = &ro.tx, .limite = channel.max_frame };
    }

    /// As mensagens que o cliente mandou, decifradas, na ordem.
    fn enviadas(ro: *SessaoRoteiro, out: [][]const u8, buf: []u8) ![]const []const u8 {
        var r: Io.Reader = .fixed(ro.w.buffered());
        var cc: channel.Channel = .init(chave);
        var n: usize = 0;
        var usado: usize = 0;
        while (r.bufferedLen() > 0) : (n += 1) {
            const rec = try channel.readFrame(&r, buf[usado..]);
            usado += rec.len;
            out[n] = try cc.open(rec);
        }
        return out[0..n];
    }
};

/// Monta uma mensagem do servidor num buffer próprio.
fn msg(buf: []u8, f: anytype, args: anytype) []const u8 {
    var w: Io.Writer = .fixed(buf);
    @call(.auto, f, .{&w} ++ args) catch unreachable;
    return w.buffered();
}

test "iniciador: 11 e 21 em qualquer ordem, 22 com o CID e o 23 do CID pendente" {
    const ro = try testing.allocator.create(SessaoRoteiro);
    defer testing.allocator.destroy(ro);
    var b: [6][512]u8 = undefined;
    const destino: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 4 }, .port = 17302 } };
    const ticket: relay.Ticket = @splat(0x5a);
    const outro: relay.Ticket = @splat(0x77);
    ro.montar(&.{
        msg(&b[0], escreverNewConnection, .{ cid_teste, rid_a, &segredo_teste }),
        msg(&b[1], escreverLoginComplete, .{0xc1d}),
        // Candidatos e um 23 de outro CID: ignorados no modo só relay.
        &hex("00000004" ++ "01000320" ++ "00000006" ++ "00000008" ++ "020001c1" ++ "1122334455667788"),
        msg(&b[2], escreverOfertaRelay, .{ cid_teste + 1, destino, &outro }),
        msg(&b[3], escreverOfertaRelay, .{ cid_teste, destino, &ticket }),
    });
    var ini: Iniciado = undefined;
    try iniciar(&ro.s, "Bancada-07", 17, rid_a, &ini);
    try testing.expectEqual(@as(?u32, 0xc1d), ini.id_servidor);
    try testing.expectEqual(cid_teste, ini.oferta.cid);
    try testing.expectEqual(rid_a, ini.oferta.rid);
    try testing.expectEqualSlices(u8, &segredo_teste, ini.oferta.senha());
    try testing.expect(ini.relay.destino.eql(&destino));
    try testing.expectEqual(ticket, ini.relay.ticket);

    // Mandou o Login de propósito 5 (13.3, com outro nome) e só o op 22.
    var out: [4][]const u8 = undefined;
    var dec: [4096]u8 = undefined;
    const env = try ro.enviadas(&out, &dec);
    try testing.expectEqual(@as(usize, 2), env.len);
    var lb: [controle.max_login]u8 = undefined;
    try testing.expectEqualSlices(u8, try (controle.Login{ .nome = "Bancada-07", .proposito = .{ .broker = .{ .latencia = 17, .alvo = rid_a } } }).montar(&lb), env[0]);
    try testing.expectEqualSlices(u8, &hex("00000004" ++ "0100031f" ++ "00000016" ++ "00000008" ++ "020001c1" ++ "1122334455667788"), env[1]);
}

test "iniciador: recusa, encerramento, oferta de outro alvo, oferta repetida e silêncio" {
    const ro = try testing.allocator.create(SessaoRoteiro);
    defer testing.allocator.destroy(ro);
    var b: [3][512]u8 = undefined;
    var ini: Iniciado = undefined;
    const nc = msg(&b[0], escreverNewConnection, .{ cid_teste, rid_a, &segredo_teste });

    ro.montar(&.{ msg(&b[1], escreverLoginComplete, .{7}), msg(&b[2], escreverRecusa, .{rid_a}) });
    try testing.expectError(error.Recusado, iniciar(&ro.s, "I", 0, rid_a, &ini));
    ro.montar(&.{msg(&b[1], escreverEncerrada, .{})});
    try testing.expectError(error.Encerrado, iniciar(&ro.s, "I", 0, rid_a, &ini));
    ro.montar(&.{nc});
    try testing.expectError(error.OfertaInvalida, iniciar(&ro.s, "I", 0, rid_a + 1, &ini));
    ro.montar(&.{ nc, nc });
    try testing.expectError(error.OfertaInvalida, iniciar(&ro.s, "I", 0, rid_a, &ini));
    // Uma mensagem malformada aborta a tentativa.
    ro.montar(&.{&hex("00000004" ++ "01000320" ++ "0000000b" ++ "00000008" ++ "020001c1" ++ "0000000000000000")});
    try testing.expectError(error.ValorInvalido, iniciar(&ro.s, "I", 0, rid_a, &ini));
    // 32 registros sem o 23.
    var muitos: [max_registros][]const u8 = undefined;
    muitos[0] = nc;
    for (muitos[1..]) |*m| m.* = &hex("00000004" ++ "01000320" ++ "00000011");
    ro.montar(&muitos);
    try testing.expectError(error.SemOferta, iniciar(&ro.s, "I", 0, rid_a, &ini));
}

test "iniciador: uma mensagem malformada se descarta sozinha, menos o 11, o 44 e o 16" {
    const ro = try testing.allocator.create(SessaoRoteiro);
    defer testing.allocator.destroy(ro);
    var b: [1][512]u8 = undefined;
    const nc = msg(&b[0], escreverNewConnection, .{ cid_teste, rid_a, &segredo_teste });
    ro.montar(&.{
        // Antes do 11: um 21 com o ID do servidor 0 e um 29 sem o CID. Ficam de fora.
        &hex("00000004" ++ "01000320" ++ "00000015" ++ "00000004" ++ "0100025b" ++ "00000000"),
        &hex("00000004" ++ "01000320" ++ "0000001d"),
        nc,
        // Depois: um 7 com o CID 0 fica de fora; o 29 só com o CID (o do servidor oficial) e o
        // 7 sem o 0x1237 valem, sem candidato.
        &hex("00000004" ++ "01000320" ++ "00000007" ++ "00000008" ++ "020001c1" ++ "0000000000000000"),
        &hex("00000004" ++ "01000320" ++ "0000001d" ++ "00000008" ++ "020001c1" ++ "1122334455667788"),
        &hex("00000004" ++ "01000320" ++ "00000007" ++ "00000008" ++ "020001c1" ++ "1122334455667788"),
        // O 44 sem o RID ainda é recusa.
        &hex("00000004" ++ "01000320" ++ "0000002c"),
    });
    var p: Pedido = undefined;
    try pedir(&ro.s, "I", 0, rid_a, &p);
    try testing.expectEqual(@as(usize, 3), p.lidos);
    try testing.expectEqual(@as(?u32, null), p.id_servidor);
    try testing.expectEqual(Evento.nada, try lerEvento(&ro.s, cid_teste));
    const udp = (try lerEvento(&ro.s, cid_teste)).udp;
    try testing.expectEqual(@as(usize, 0), udp.candidatos.lista().len);
    try testing.expectEqual(@as(?u16, null), udp.nonce);
    const mp = (try lerEvento(&ro.s, cid_teste)).mapeado;
    try testing.expectEqual(@as(?Io.net.IpAddress, null), mp.endpoint);
    try testing.expectError(error.Recusado, lerEvento(&ro.s, cid_teste));

    // Antes do 11: o 44 sem o RID é recusa, e o 16 com o motivo de 8 bytes, encerramento.
    var ini: Iniciado = undefined;
    ro.montar(&.{&hex("00000004" ++ "01000320" ++ "0000002c")});
    try testing.expectError(error.Recusado, iniciar(&ro.s, "I", 0, rid_a, &ini));
    ro.montar(&.{&hex("00000004" ++ "01000320" ++ "00000010" ++ "00000008" ++ "010001d2" ++ "0000000000000001")});
    try testing.expectError(error.Encerrado, iniciar(&ro.s, "I", 0, rid_a, &ini));
    // Um 11 malformado depois do primeiro é erro, como o repetido.
    ro.montar(&.{ nc, &hex("00000004" ++ "01000320" ++ "0000000b" ++ "00000008" ++ "020001c1" ++ "1122334455667788") });
    try testing.expectError(error.Ausente, iniciar(&ro.s, "I", 0, rid_a, &ini));
}

const ip_192_168_15_20 = "0031" ++ "0039" ++ "0032" ++ "002e" ++ "0031" ++ "0036" ++ "0038" ++ "002e" ++ "0031" ++ "0035" ++ "002e" ++ "0032" ++ "0030" ++ "0001";
const ip_198_51_100_77 = "0031" ++ "0039" ++ "0038" ++ "002e" ++ "0035" ++ "0031" ++ "002e" ++ "0031" ++ "0030" ++ "0030" ++ "002e" ++ "0037" ++ "0037" ++ "0001";

fn escreverLoginCompleteUes(w: *Io.Writer, id_servidor: u32) !void {
    var e = try tlv.Codificador.mensagem(w, .servidor, @backingInt(controle.OpServidor.login_complete));
    try e.int32(controle.tag.id_servidor, id_servidor);
    try e.abrir(controle.tag.hosts_ues);
    try e.asciiz(controle.tag.host_ues, "198.51.100.7");
    try e.asciiz(controle.tag.host_ues, "198.51.100.8");
    e.fechar();
}

test "iniciador completo (§13.13): o 21 com os hosts UES, o 11, e depois 6, 29, 7 e 23 do CID" {
    const ro = try testing.allocator.create(SessaoRoteiro);
    defer testing.allocator.destroy(ro);
    var b: [8][512]u8 = undefined;
    const destino: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 4 }, .port = 17302 } };
    const ticket: relay.Ticket = @splat(0x5a);
    // O 6 de §13.13: a lista local e o endereço observado que o servidor injetou.
    const op6 = hex("00000004" ++ "01000320" ++ "00000006" ++ "00000008" ++ "020001c1" ++ "1122334455667788" ++
        "00000070" ++ "00001236" ++
        "00000030" ++ "0000127d" ++ "0000001c" ++ "030001c2" ++ ip_192_168_15_20 ++ "00000004" ++ "010001c3" ++ "00009cbb" ++
        "00000030" ++ "0000127d" ++ "0000001c" ++ "030001c2" ++ ip_198_51_100_77 ++ "00000004" ++ "010001c3" ++ "00009cbb");
    // O corpo do 28 de §13.13, repassado byte a byte como 29.
    const corpo28 = hex("00000030" ++ "0000127d" ++ "0000001c" ++ "030001c2" ++ ip_192_168_15_20 ++ "00000004" ++ "010001c3" ++ "0000c738" ++
        "00000004" ++ "0100020a" ++ "00002b67");
    ro.montar(&.{
        msg(&b[0], escreverLoginCompleteUes, .{7}),
        msg(&b[1], escreverNewConnection, .{ cid_teste, rid_a, &segredo_teste }),
        // Um 6 de outro CID: ignorado.
        &hex("00000004" ++ "01000320" ++ "00000006" ++ "00000008" ++ "020001c1" ++ "1122334455667789"),
        &op6,
        msg(&b[2], escreverCandidatosUdp, .{&corpo28}),
        msg(&b[3], escreverEndpointRemoto, .{ &hex(ip_198_51_100_77), 61001, 0x2b67 }),
        msg(&b[4], escreverOfertaRelay, .{ cid_teste, destino, &ticket }),
        // Um segundo 11 na mesma sessão é erro (§8.3); o 44 aborta.
        msg(&b[5], escreverNewConnection, .{ cid_teste, rid_a, &segredo_teste }),
        msg(&b[6], escreverRecusa, .{rid_a}),
    });
    var p: Pedido = undefined;
    try pedir(&ro.s, "Bancada-07", 17, rid_a, &p);
    try testing.expectEqual(@as(?u32, 7), p.id_servidor);
    try testing.expectEqual(@as(usize, 2), p.lidos);
    try testing.expectEqual(@as(usize, 2), p.ues.lista().len);
    try testing.expectEqual([4]u8{ 198, 51, 100, 8 }, p.ues.lista()[1]);
    try testing.expectEqual(cid_teste, p.oferta.cid);

    try testing.expectEqual(Evento.nada, try lerEvento(&ro.s, cid_teste));
    const tcp = (try lerEvento(&ro.s, cid_teste)).tcp;
    try testing.expectEqual(@as(usize, 2), tcp.lista().len);
    try testing.expect(tcp.lista()[0].eql(&try Io.net.IpAddress.parse("192.168.15.20", 40123)));
    try testing.expect(tcp.lista()[1].eql(&try Io.net.IpAddress.parse("198.51.100.77", 40123)));
    const udp = (try lerEvento(&ro.s, cid_teste)).udp;
    try testing.expectEqual(@as(?u16, 0x2b67), udp.nonce);
    try testing.expect(udp.candidatos.lista()[0].eql(&try Io.net.IpAddress.parse("192.168.15.20", 51000)));
    const mp = (try lerEvento(&ro.s, cid_teste)).mapeado;
    try testing.expectEqual(@as(?u16, 0x2b67), mp.nonce);
    try testing.expect(mp.endpoint.?.eql(&try Io.net.IpAddress.parse("198.51.100.77", 61001)));
    try testing.expectEqual(ticket, (try lerEvento(&ro.s, cid_teste)).relay.ticket);
    try testing.expectError(error.OfertaInvalida, lerEvento(&ro.s, cid_teste));
    try testing.expectError(error.Recusado, lerEvento(&ro.s, cid_teste));
}

test "aceitante: o 22 com o CID da oferta e o 23 dela" {
    const nc = (try controle.lerDoServidor(&hex("00000004" ++ "01000320" ++ "0000000b" ++ "00000008" ++ "020001c1" ++ "1122334455667788" ++
        "00000038" ++ "00001235" ++ "00000008" ++ "020001e1" ++ "00000000004c4b41" ++
        "00000020" ++ "0a0001cd" ++ "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"))).new_connection;
    var ac: Aceitante = .init(nc);
    try testing.expectEqual(rid_i, ac.oferta.rid);
    var b: [controle.max_broker]u8 = undefined;
    try testing.expectEqualSlices(u8, &hex("00000004" ++ "0100031f" ++ "00000016" ++ "00000008" ++ "020001c1" ++ "1122334455667788"), ac.montarPedidoRelay(&b));

    var m: [512]u8 = undefined;
    const destino: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 17302 } };
    const t1: relay.Ticket = @splat(1);
    const t2: relay.Ticket = @splat(2);
    const de_outro = try controle.lerDoServidor(msg(&m, escreverOfertaRelay, .{ cid_teste + 1, destino, &t1 }));
    try testing.expect(!ac.entregar(&de_outro));
    try testing.expect(!ac.entregar(&try controle.lerDoServidor(&hex("00000004" ++ "01000320" ++ "00000011"))));
    const certo = try controle.lerDoServidor(msg(&m, escreverOfertaRelay, .{ cid_teste, destino, &t2 }));
    try testing.expect(ac.entregar(&certo));
    try testing.expectEqual(t2, ac.relay.?.ticket);
    // Um 23 repetido não troca o ticket guardado.
    const repetido = try controle.lerDoServidor(msg(&m, escreverOfertaRelay, .{ cid_teste, destino, &t1 }));
    try testing.expect(ac.entregar(&repetido));
    try testing.expectEqual(t2, ac.relay.?.ticket);
}

// --- O broker de teste, por TCP em loopback ------------------------------------------------

/// Uma sessão de controle aceita pelo servidor de teste, com os buffers fora da pilha.
const ConexaoServidor = struct {
    stream: Io.net.Stream,
    leitor: Io.net.Stream.Reader,
    escritor: Io.net.Stream.Writer,
    buf_r: [4096]u8,
    buf_w: [4096]u8,
    rx: [65536]u8,
    tx: [65536]u8,
    s: sessao.Sessao,
    proposito: rsa.Purpose,
    id: u64,
};

const AuthBroker = struct {
    fn segredo(_: *anyopaque, proposito: rsa.Purpose, id: u64) ?sessao.Segredo {
        return switch (proposito) {
            .attach => if (id == rid_a) .{ .senha = &cred_a } else null,
            .broker => if (id == rid_i) .{ .senha = &cred_i } else null,
            .register => null,
        };
    }
};

/// O que o broker de teste faz com os candidatos (spec 05 §12.3).
const Repasse = struct {
    /// Op 2 → op 6: repassa a lista, troca os endereços por um que recusa a conexão, ou nunca
    /// manda o 6.
    tcp: enum { repassar, quebrar, nao } = .repassar,
    /// Op 28 → op 29 e op 3 → op 7.
    udp: bool = true,
};

/// Os candidatos TCP de um lado, já como entradas 0x127D (spec 05 §12.3, lista filtrada).
const ListaTcp = struct {
    buf: [2048]u8 = undefined,
    len: usize = 0,
    enviada: bool = false,
};

/// Um servidor de propósito 4 e 5 mínimo (spec 05 §12): o aceitante entra pela anexação; o
/// iniciador pede a conexão pelo propósito 5 e recebe o 21 e o 11, e o aceitante o 11. Depois,
/// os registros de broker dos dois lados (§12.3): o 2 vira 6 para quem pediu, o 28 vira 29, o 3
/// vira 7 com o nonce do aceitante, e o 22 gera o par de tickets no relay; cada lado recebe o seu
/// 23, e o aceitante recebe o dele também quando o iniciador pede.
const BrokerTeste = struct {
    io: Io,
    escuta: Io.net.Server,
    rel: *relay.Servidor,
    /// Sem aceitante online, o pedido do iniciador é recusado com o 44.
    com_aceitante: bool,
    repasse: Repasse = .{},
    pronto: Io.Event = .unset,
    /// Os envios às duas sessões saem um de cada vez.
    trava: Io.Mutex = .init,
    tickets: ?[2]relay.Ticket = null,
    ticket_a_enviado: bool = false,
    /// Lado 0: a sessão de propósito 5 do iniciador; lado 1: a anexação do aceitante.
    sessoes: [2]?*sessao.Sessao = .{ null, null },
    pediu_tcp: [2]bool = .{ false, false },
    listas: [2]?ListaTcp = .{ null, null },
    nonces: [2]?u32 = .{ null, null },

    fn aceitarSessao(b: *BrokerTeste) !*ConexaoServidor {
        const io = b.io;
        const c = try testing.allocator.create(ConexaoServidor);
        errdefer testing.allocator.destroy(c);
        c.stream = try b.escuta.accept(io);
        errdefer c.stream.close(io);
        c.leitor = c.stream.reader(io, &c.buf_r);
        c.escritor = c.stream.writer(io, &c.buf_w);
        const chave: rsa.PrivateKey = .{ .public = try .init(&rsa.teste.n), .d = &rsa.teste.d };
        var salt: [16]u8 = undefined;
        io.random(&salt);
        var nada: u8 = 0;
        const ac = try sessao.aceitarServidor(&c.leitor.interface, &c.escritor.interface, &c.rx, &c.tx, &chave, .{ .ptr = &nada, .segredo = AuthBroker.segredo }, &salt, .random(io));
        c.s = ac.sessao;
        c.proposito = ac.proposito;
        c.id = ac.id;
        return c;
    }

    fn fechar(b: *BrokerTeste, c: *ConexaoServidor) void {
        c.stream.close(b.io);
        testing.allocator.destroy(c);
    }

    /// Um registro de broker do lado `lado`, com o CID da conexão (§12.3). Os outros se ignoram.
    fn registro(b: *BrokerTeste, lado: u1, bytes: []const u8) !void {
        const m = tlv.lerMensagem(bytes, .cliente) catch return;
        const cid = (m.raiz.obrigatorio(controle.tag.cid) catch return).int64() catch return;
        if (cid != cid_teste) return;
        try b.trava.lock(b.io);
        defer b.trava.unlock(b.io);
        switch (@as(controle.OpCliente, @fromBackingInt(m.op))) {
            .candidatos_tcp => try b.op2(lado, m.raiz),
            .candidatos_udp => if (b.repasse.udp) try b.op28(lado, m.raiz),
            .endpoint_mapeado => if (b.repasse.udp) try b.op3(lado, m.raiz),
            .pedido_relay => try b.pedidoRelay(lado),
            else => {},
        }
    }

    /// O 2: marca que o lado pediu e guarda a lista dele; manda o 6 em cada direção em que o
    /// destino pediu e a origem anunciou e ainda não foi enviada.
    fn op2(b: *BrokerTeste, lado: u1, raiz: tlv.Conteiner) !void {
        b.pediu_tcp[lado] = true;
        if (b.repasse.tcp != .nao) if (try raiz.um(controle.tag.listeners_tcp)) |r| {
            var l: ListaTcp = .{};
            var w: Io.Writer = .fixed(&l.buf);
            var e: tlv.Codificador = .init(&w);
            if (b.repasse.tcp == .quebrar) {
                // Um endereço onde ninguém escuta: o TCP direto falha na hora.
                try e.abrir(controle.tag.candidato);
                try e.texto(controle.tag.ip_candidato, "127.0.0.1");
                try e.int32(controle.tag.porta_candidato, 1);
                e.fechar();
            } else {
                var it = (try r.conteiner()).todos(controle.tag.candidato);
                var n: usize = 0;
                while (it.next()) |x| : (n += 1) if (n < controle.max_candidatos) try e.registro(x.tag, x.valor);
            }
            l.len = w.buffered().len;
            b.listas[lado] = l;
        };
        for ([_][2]u1{ .{ 0, 1 }, .{ 1, 0 } }) |par| {
            const de, const para = par;
            const l = &(b.listas[de] orelse continue);
            if (!b.pediu_tcp[para] or l.enviada) continue;
            const s = b.sessoes[para] orelse continue;
            try mandar(s, escreverCandidatosTcp, .{l.buf[0..l.len]});
            l.enviada = true;
        }
    }

    /// O 28: guarda o nonce e repassa o corpo byte a byte como 29.
    fn op28(b: *BrokerTeste, lado: u1, raiz: tlv.Conteiner) !void {
        const corpo = (try raiz.um(controle.tag.candidatos_udp)) orelse return;
        if (try (try corpo.conteiner()).um(controle.tag.nonce)) |r| {
            const n = try r.int32();
            if (n != 0) b.nonces[lado] = n;
        }
        const s = b.sessoes[1 - lado] orelse return;
        try mandar(s, escreverCandidatosUdp, .{corpo.valor});
    }

    /// O 3: guarda o nonce e manda o 7 ao outro lado com o IP, a porta e o nonce do aceitante.
    fn op3(b: *BrokerTeste, lado: u1, raiz: tlv.Conteiner) !void {
        const c = try ((try raiz.um(controle.tag.endpoint_mapeado)) orelse return).conteiner();
        if (try c.um(controle.tag.nonce)) |r| {
            const n = try r.int32();
            if (n != 0) b.nonces[lado] = n;
        }
        const ip = (try c.um(controle.tag.ip_mapeado)) orelse return;
        const porta = try ((try c.um(controle.tag.porta_mapeada)) orelse return).int32();
        const s = b.sessoes[1 - lado] orelse return;
        try mandar(s, escreverEndpointRemoto, .{ ip.valor, porta, b.nonces[1] });
    }

    /// O 22 de um lado: o par de tickets na primeira vez, e o 23 ao lado que pediu; se foi o
    /// iniciador, também ao aceitante que ainda não recebeu o seu.
    fn pedidoRelay(b: *BrokerTeste, lado: u1) !void {
        const t = b.tickets orelse try b.rel.emitir();
        b.tickets = t;
        const destino = b.rel.endereco();
        if (lado == 0) if (b.sessoes[0]) |s| try mandar(s, escreverOfertaRelay, .{ cid_teste, destino, &t[0] });
        if (lado == 1 or !b.ticket_a_enviado) if (b.sessoes[1]) |s| {
            try mandar(s, escreverOfertaRelay, .{ cid_teste, destino, &t[1] });
            b.ticket_a_enviado = true;
        };
    }

    /// O laço da anexação do aceitante depois do 11.
    fn lerAceitante(b: *BrokerTeste, a: *sessao.Sessao) void {
        while (true) b.registro(1, a.receber() catch return) catch return;
    }

    fn rodar(b: *BrokerTeste) !void {
        var ca: ?*ConexaoServidor = null;
        defer if (ca) |c| b.fechar(c);
        if (b.com_aceitante) {
            ca = try b.aceitarSessao();
            try testing.expectEqual(rsa.Purpose.attach, ca.?.proposito);
            const login = try tlv.lerMensagem(try ca.?.s.receber(), .cliente);
            try testing.expectEqual(@as(u32, 20), login.op);
            try mandar(&ca.?.s, escreverLoginComplete, .{7});
            b.pronto.set(b.io);
        }

        const ci = try b.aceitarSessao();
        defer b.fechar(ci);
        try testing.expectEqual(rsa.Purpose.broker, ci.proposito);
        const login = try tlv.lerMensagem(try ci.s.receber(), .cliente);
        try testing.expectEqual(@as(u32, 20), login.op);
        const alvo = try (try login.raiz.obrigatorio(controle.tag.rid_alvo)).int64();
        // Alvo sem anexação pronta: o 44 é a primeira mensagem, sem 21, e a sessão fecha (§12.1).
        if (ca == null or alvo != ca.?.id) return mandar(&ci.s, escreverRecusa, .{alvo});

        const a = &ca.?.s;
        try mandar(&ci.s, escreverLoginComplete, .{7});
        try mandar(&ci.s, escreverNewConnection, .{ cid_teste, alvo, &segredo_teste });
        try mandar(a, escreverNewConnection, .{ cid_teste, ci.id, &segredo_teste });
        {
            try b.trava.lock(b.io);
            defer b.trava.unlock(b.io);
            b.sessoes = .{ &ci.s, a };
        }
        var leitor_a = try b.io.concurrent(lerAceitante, .{ b, a });
        defer leitor_a.await(b.io);
        defer {
            // Daqui em diante o iniciador não recebe mais nada.
            b.trava.lockUncancelable(b.io);
            b.sessoes[0] = null;
            b.trava.unlock(b.io);
        }

        // A sessão do iniciador vive até ele fechá-la, junto com o canal.
        while (true) b.registro(0, ci.s.receber() catch break) catch break;
    }
};

fn escreverCandidatosTcp(w: *Io.Writer, entradas: []const u8) !void {
    var e = try tlv.Codificador.mensagem(w, .servidor, @backingInt(controle.OpServidor.candidatos_tcp));
    try e.int64(controle.tag.cid, cid_teste);
    try e.registro(controle.tag.candidatos_tcp, entradas);
}

fn escreverCandidatosUdp(w: *Io.Writer, corpo: []const u8) !void {
    var e = try tlv.Codificador.mensagem(w, .servidor, @backingInt(controle.OpServidor.candidatos_udp));
    try e.int64(controle.tag.cid, cid_teste);
    try e.registro(controle.tag.candidatos_udp_remotos, corpo);
}

fn escreverEndpointRemoto(w: *Io.Writer, ip: []const u8, porta: u32, nonce: ?u32) !void {
    var e = try tlv.Codificador.mensagem(w, .servidor, @backingInt(controle.OpServidor.endpoint_mapeado));
    try e.int64(controle.tag.cid, cid_teste);
    try e.abrir(controle.tag.endpoint_remoto);
    try e.registro(controle.tag.ip_mapeado, ip);
    try e.int32(controle.tag.porta_mapeada, porta);
    if (nonce) |n| try e.int32(controle.tag.nonce, n);
    e.fechar();
}

/// Uma sessão de cliente por TCP, com os buffers fora da pilha.
const ConexaoCliente = struct {
    stream: Io.net.Stream,
    leitor: Io.net.Stream.Reader,
    escritor: Io.net.Stream.Writer,
    buf_r: [4096]u8,
    buf_w: [4096]u8,
    rx: [65536]u8,
    tx: [65536]u8,
    s: sessao.Sessao,

    fn abrir(io: Io, destino: Io.net.IpAddress, proposito: rsa.Purpose, id: u64, senha: []const u8) !*ConexaoCliente {
        const c = try testing.allocator.create(ConexaoCliente);
        errdefer testing.allocator.destroy(c);
        c.stream = try destino.connect(io, .{ .mode = .stream });
        errdefer c.stream.close(io);
        c.leitor = c.stream.reader(io, &c.buf_r);
        c.escritor = c.stream.writer(io, &c.buf_w);
        const chave = try rsa.PublicKey.init(&rsa.teste.n);
        const sorteio = sessao.Sorteio.novo(io, &chave);
        c.s = try sessao.abrirCliente(&c.leitor.interface, &c.escritor.interface, &c.rx, &c.tx, &chave, proposito, id, senha, &sorteio);
        return c;
    }

    fn fechar(c: *ConexaoCliente, io: Io) void {
        c.stream.close(io);
        testing.allocator.destroy(c);
    }
};

/// Os buffers do canal de peer de um lado.
const BuffersPeer = struct {
    con: relay.Conexao,
    rx: [peer.max_registro]u8,
    tx: [peer.max_registro]u8,
};

const vip_i = [4]u8{ 26, 10, 20, 30 };
const vip_a = [4]u8{ 26, 40, 50, 60 };

/// O aceitante: anexação, a oferta, o próprio 22, o 23, o relay e o canal como respondedor.
fn aceitanteE2e(io: Io, destino: Io.net.IpAddress) !void {
    const c = try ConexaoCliente.abrir(io, destino, .attach, rid_a, &cred_a);
    defer c.fechar(io);
    var lb: [controle.max_login]u8 = undefined;
    try c.s.enviar(try (controle.Login{ .nome = "Aceitante", .proposito = .{ .attach = .{ .latencia = 1 } } }).montar(&lb));

    var ac: ?Aceitante = null;
    while (true) {
        const m = try controle.lerDoServidor(try c.s.receber());
        if (ac) |*x| {
            if (x.entregar(&m)) break;
        } else if (m == .new_connection) {
            // O RID é o iniciador, que no roster seria um peer elegível.
            try testing.expectEqual(rid_i, m.new_connection.rid);
            ac = .init(m.new_connection);
            var b: [controle.max_broker]u8 = undefined;
            try c.s.enviar(ac.?.montarPedidoRelay(&b));
        }
    }

    const bp = try testing.allocator.create(BuffersPeer);
    defer testing.allocator.destroy(bp);
    try bp.con.abrir(io, ac.?.relay.?.destino, &ac.?.relay.?.ticket, .fromSeconds(10));
    defer bp.con.fechar(io);
    const lado: peer.Lado = .{ .rid_proprio = rid_a, .rid_outro = ac.?.oferta.rid, .mac = peer.macDoVip(vip_a), .senha = ac.?.oferta.senha() };
    var canal = try peer.aceitar(bp.con.reader(), bp.con.writer(), &bp.rx, &bp.tx, lado, &peer.Sorteio.novo(io));
    var q = (try canal.receber()).?.quadros;
    try testing.expectEqualSlices(u8, "quadro do iniciador, de 32 bytes", q.next().?);
    try canal.enviarQuadro("quadro do aceitante, de 32 bytes");
    try testing.expectEqual(@as(?peer.Mensagem, null), try canal.receber());
}

/// O broker de teste, um relay de teste e um servidor de controle no mesmo loopback.
const Montagem = struct {
    rel: relay.Servidor,
    laco_relay: Io.Future(Io.Cancelable!void),
    b: BrokerTeste,

    fn iniciar(m: *Montagem, io: Io, com_aceitante: bool) !void {
        try m.rel.iniciar(io, try .parse("127.0.0.1", 0));
        m.laco_relay = try io.concurrent(relay.Servidor.rodar, .{&m.rel});
        const onde = try Io.net.IpAddress.parse("127.0.0.1", 0);
        m.b = .{ .io = io, .escuta = try onde.listen(io, .{ .reuse_address = true }), .rel = &m.rel, .com_aceitante = com_aceitante };
    }

    fn parar(m: *Montagem, io: Io) void {
        m.laco_relay.cancel(io) catch {};
        m.rel.parar();
        m.b.escuta.deinit(io);
    }
};

test "broker de ponta a ponta: 11 e tickets aos dois lados, relay, canal de peer e fim" {
    const io = testing.io;
    const m = try testing.allocator.create(Montagem);
    defer testing.allocator.destroy(m);
    try m.iniciar(io, true);
    defer m.parar(io);
    const servidor = m.b.escuta.socket.address;
    var fb = try io.concurrent(BrokerTeste.rodar, .{&m.b});
    defer fb.cancel(io) catch {};

    var fa = try io.concurrent(aceitanteE2e, .{ io, servidor });
    defer fa.cancel(io) catch {};
    try m.b.pronto.wait(io);

    // O iniciador: propósito 5, o Login com o alvo, o 11 e o 23.
    const c = try ConexaoCliente.abrir(io, servidor, .broker, rid_i, &cred_i);
    var ini: Iniciado = undefined;
    try iniciar(&c.s, "Iniciador", 3, rid_a, &ini);
    try testing.expectEqual(@as(?u32, 7), ini.id_servidor);
    try testing.expectEqualSlices(u8, &segredo_teste, ini.oferta.senha());

    const bp = try testing.allocator.create(BuffersPeer);
    defer testing.allocator.destroy(bp);
    try bp.con.abrir(io, ini.relay.destino, &ini.relay.ticket, .fromSeconds(10));
    const lado: peer.Lado = .{ .rid_proprio = rid_i, .rid_outro = ini.oferta.rid, .mac = peer.macDoVip(vip_i), .senha = ini.oferta.senha() };
    var canal = try peer.abrir(bp.con.reader(), bp.con.writer(), &bp.rx, &bp.tx, lado, &peer.Sorteio.novo(io));
    try testing.expectEqual(peer.macDoVip(vip_a), canal.mac_peer);
    try canal.enviarQuadro("quadro do iniciador, de 32 bytes");
    var q = (try canal.receber()).?.quadros;
    try testing.expectEqualSlices(u8, "quadro do aceitante, de 32 bytes", q.next().?);

    // O fim: o canal e, junto, a sessão de propósito 5.
    bp.con.fechar(io);
    c.fechar(io);
    try fa.await(io);
    try fb.await(io);
}

test "broker: alvo sem anexação pronta, o 44 antes de tudo" {
    const io = testing.io;
    const m = try testing.allocator.create(Montagem);
    defer testing.allocator.destroy(m);
    try m.iniciar(io, false);
    defer m.parar(io);
    var fb = try io.concurrent(BrokerTeste.rodar, .{&m.b});
    defer fb.cancel(io) catch {};

    const c = try ConexaoCliente.abrir(io, m.b.escuta.socket.address, .broker, rid_i, &cred_i);
    defer c.fechar(io);
    var ini: Iniciado = undefined;
    try testing.expectError(error.Recusado, iniciar(&c.s, "Iniciador", 0, rid_a, &ini));
    try fb.await(io);
}

// --- A malha disca pelo broker -------------------------------------------------------------

const malha = @import("malha.zig");
const anexacao = @import("anexacao.zig");
const ethernet = @import("ethernet.zig");

/// O aceitante deste teste: recebe o anúncio gratuito da malha e pergunta pelo VIP dela.
fn aceitanteMalha(io: Io, destino: Io.net.IpAddress) !void {
    const c = try ConexaoCliente.abrir(io, destino, .attach, rid_a, &cred_a);
    defer c.fechar(io);
    var lb: [controle.max_login]u8 = undefined;
    try c.s.enviar(try (controle.Login{ .nome = "Aceitante", .proposito = .{ .attach = .{ .latencia = 1 } } }).montar(&lb));
    var ac: ?Aceitante = null;
    while (true) {
        const m = try controle.lerDoServidor(try c.s.receber());
        if (ac) |*x| {
            if (x.entregar(&m)) break;
        } else if (m == .new_connection) {
            ac = .init(m.new_connection);
            var b: [controle.max_broker]u8 = undefined;
            try c.s.enviar(ac.?.montarPedidoRelay(&b));
        }
    }
    const bp = try testing.allocator.create(BuffersPeer);
    defer testing.allocator.destroy(bp);
    try bp.con.abrir(io, ac.?.relay.?.destino, &ac.?.relay.?.ticket, .fromSeconds(10));
    defer bp.con.fechar(io);
    const lado: peer.Lado = .{ .rid_proprio = rid_a, .rid_outro = ac.?.oferta.rid, .mac = peer.macDoVip(vip_a), .senha = ac.?.oferta.senha() };
    var canal = try peer.aceitar(bp.con.reader(), bp.con.writer(), &bp.rx, &bp.tx, lado, &peer.Sorteio.novo(io));
    const eu_i: ethernet.No = .{ .mac = ethernet.macDoVip(vip_i), .vip = vip_i };
    const eu_a: ethernet.No = .{ .mac = ethernet.macDoVip(vip_a), .vip = vip_a };
    var q = (try canal.receber()).?.quadros;
    try testing.expectEqualSlices(u8, &ethernet.arpAnuncio(eu_i), q.next().?);
    try canal.enviarQuadro(&ethernet.arpPedido(eu_a, vip_i));
}

const Coletor = struct {
    trava: Io.Mutex = .init,
    ultimo: [64]u8 = undefined,
    len: usize = 0,
    chegou: Io.Event = .unset,

    fn escrever(p: *anyopaque, q: []const u8) void {
        const c: *Coletor = @ptrCast(@alignCast(p));
        c.trava.lockUncancelable(testing.io);
        defer c.trava.unlock(testing.io);
        c.len = @min(q.len, c.ultimo.len);
        @memcpy(c.ultimo[0..c.len], q[0..c.len]);
        c.chegou.set(testing.io);
    }
};

test "malha de ponta a ponta, só relay: disca o peer elegível pelo propósito 5, relay, canal e um quadro de volta" {
    const io = testing.io;
    const m = try testing.allocator.create(Montagem);
    defer testing.allocator.destroy(m);
    try m.iniciar(io, true);
    defer m.parar(io);
    const servidor = m.b.escuta.socket.address;
    var fb = try io.concurrent(BrokerTeste.rodar, .{&m.b});
    defer fb.cancel(io) catch {};
    var fa = try io.concurrent(aceitanteMalha, .{ io, servidor });
    defer fa.cancel(io) catch {};
    try m.b.pronto.wait(io);

    // O roster: o aceitante online, numa rede aprovada para os dois.
    var md: anexacao.Modelo = .init(testing.allocator);
    defer md.deinit();
    const ar = md.arena.allocator();
    const nid: [16]u8 = @splat(7);
    try md.redes.append(ar, .{ .nid = nid, .nome = "Oficina", .papel = .membro });
    try md.peers.append(ar, .{ .rid = rid_a, .nome = "Aceitante", .vip = vip_a, .servidor = .{ 127, 0, 0, 1 }, .presenca = .online });
    try md.associacoes.append(ar, .{ .rid = rid_a, .nid = nid, .papel = .membro });
    var mt: Io.Mutex = .init;

    var coletor: Coletor = .{};
    var ml: malha.Malha = .{
        .io = io,
        .gpa = testing.allocator,
        .rid = rid_i,
        .nome = "Iniciador",
        .credencial = &cred_i,
        .chave = try rsa.PublicKey.init(&rsa.teste.n),
        .modelo = &md,
        .modelo_trava = &mt,
        .porta = servidor.getPort(),
        .local = .{ .ctx = &coletor, .escrever = Coletor.escrever },
        // O aceitante deste teste só sabe do relay.
        .so_relay = true,
    };
    defer ml.deinit();
    // Uma anexação de mentira: a malha só confere que ela existe.
    ml.anexacao = @ptrFromInt(@alignOf(anexacao.Anexacao));
    ml.eu = .{ .mac = ethernet.macDoVip(vip_i), .vip = vip_i };
    var laco = try io.concurrent(malha.Malha.rodar, .{&ml});
    defer laco.cancel(io) catch {};

    // O pedido ARP do aceitante chega à interface da malha.
    try relay.comPrazo(io, .fromSeconds(20), Io.Event.wait, .{ &coletor.chegou, io });
    const eu_a: ethernet.No = .{ .mac = ethernet.macDoVip(vip_a), .vip = vip_a };
    try testing.expectEqualSlices(u8, &ethernet.arpPedido(eu_a, vip_i), coletor.ultimo[0..coletor.len]);
    try fa.await(io);
}

// --- Duas malhas pelo broker: TCP direto e o relay como reserva ------------------------------

/// Um roster com um peer online, numa rede aprovada para os dois.
fn rosterCom(md: *anexacao.Modelo, rid: u64, vip: [4]u8) !void {
    const ar = md.arena.allocator();
    const nid: [16]u8 = @splat(7);
    try md.redes.append(ar, .{ .nid = nid, .nome = "Oficina", .papel = .membro });
    try md.peers.append(ar, .{ .rid = rid, .nome = "Peer", .vip = vip, .servidor = .{ 127, 0, 0, 1 }, .presenca = .online });
    try md.associacoes.append(ar, .{ .rid = rid, .nid = nid, .papel = .membro });
}

/// Um lado como malha de verdade: o modelo, a malha e a interface de mentira.
const LadoMalha = struct {
    md: anexacao.Modelo,
    mt: Io.Mutex,
    ml: malha.Malha,
    coletor: Coletor,

    fn iniciar(l: *LadoMalha, io: Io, rid: u64, cred: []const u8, vip: [4]u8, rid_peer: u64, vip_peer: [4]u8, porta: u16) !void {
        l.md = .init(testing.allocator);
        l.mt = .init;
        l.coletor = .{};
        try rosterCom(&l.md, rid_peer, vip_peer);
        l.ml = .{
            .io = io,
            .gpa = testing.allocator,
            .rid = rid,
            .nome = "Malha",
            .credencial = cred,
            .chave = try rsa.PublicKey.init(&rsa.teste.n),
            .modelo = &l.md,
            .modelo_trava = &l.mt,
            .porta = porta,
            .local = .{ .ctx = &l.coletor, .escrever = Coletor.escrever },
        };
        l.ml.eu = .{ .mac = ethernet.macDoVip(vip), .vip = vip };
    }

    /// O anúncio gratuito do peer (§9.2) chegou à interface, e o canal saiu pela rota esperada.
    fn conferir(l: *LadoMalha, io: Io, vip_peer: [4]u8, rota: malha.Rota) !void {
        try relay.comPrazo(io, .fromSeconds(30), Io.Event.wait, .{ &l.coletor.chegou, io });
        const eu_peer: ethernet.No = .{ .mac = ethernet.macDoVip(vip_peer), .vip = vip_peer };
        try testing.expectEqualSlices(u8, &ethernet.arpAnuncio(eu_peer), l.coletor.ultimo[0..l.coletor.len]);
        var v: [4]malha.Vinculo = undefined;
        const vs = l.ml.vinculos(&v);
        try testing.expectEqual(@as(usize, 1), vs.len);
        try testing.expectEqual(rota, vs[0].rota);
    }
};

/// O aceitante: a anexação do teste (sem o `rodar` dela, só os envios) e um laço que entrega à
/// malha as mensagens de broker que chegam por ela, como o `ao_broker` da anexação faria.
const AceitanteMalha = struct {
    c: *ConexaoCliente,
    a: anexacao.Anexacao,
    lado: LadoMalha,

    fn iniciar(x: *AceitanteMalha, io: Io, servidor: Io.net.IpAddress) !void {
        x.c = try ConexaoCliente.abrir(io, servidor, .attach, rid_a, &cred_a);
        errdefer x.c.fechar(io);
        var lb: [controle.max_login]u8 = undefined;
        try x.c.s.enviar(try (controle.Login{ .nome = "Aceitante", .proposito = .{ .attach = .{ .latencia = 1 } } }).montar(&lb));
        try x.lado.iniciar(io, rid_a, &cred_a, vip_a, rid_i, vip_i, servidor.getPort());
        x.lado.ml.discar = false;
        x.a = .{ .io = io, .s = &x.c.s, .modelo = &x.lado.md, .trava = &x.lado.mt };
        x.lado.ml.online(&x.a, vip_a);
        x.lado.ml.definirRota(x.c.stream.socket.address);
    }

    fn ouvir(x: *AceitanteMalha) void {
        while (true) {
            const m = controle.lerDoServidor(x.c.s.receber() catch return) catch return;
            switch (m) {
                .new_connection, .oferta_relay, .candidatos_tcp, .endpoint_mapeado, .candidatos_udp => x.lado.ml.aoBroker(&m),
                else => {},
            }
        }
    }
};

/// O iniciador disca o aceitante, os dois malhas de verdade, e o canal tem de sair por `rota`.
fn deMalhaParaMalha(repasse: Repasse, rota: malha.Rota) !void {
    const io = testing.io;
    const m = try testing.allocator.create(Montagem);
    defer testing.allocator.destroy(m);
    try m.iniciar(io, true);
    defer m.parar(io);
    m.b.repasse = repasse;
    const servidor = m.b.escuta.socket.address;
    var fb = try io.concurrent(BrokerTeste.rodar, .{&m.b});
    defer fb.cancel(io) catch {};

    const a = try testing.allocator.create(AceitanteMalha);
    defer testing.allocator.destroy(a);
    try a.iniciar(io, servidor);
    defer a.lado.md.deinit();
    defer a.c.fechar(io);
    defer a.lado.ml.deinit();
    var fo = try io.concurrent(AceitanteMalha.ouvir, .{a});
    defer fo.cancel(io);
    try m.b.pronto.wait(io);

    const i = try testing.allocator.create(LadoMalha);
    defer testing.allocator.destroy(i);
    try i.iniciar(io, rid_i, &cred_i, vip_i, rid_a, vip_a, servidor.getPort());
    defer i.md.deinit();
    defer i.ml.deinit();
    // Uma anexação de mentira: o iniciador só confere que ela existe.
    i.ml.anexacao = @ptrFromInt(@alignOf(anexacao.Anexacao));
    var laco = try io.concurrent(malha.Malha.rodar, .{&i.ml});
    defer laco.cancel(io) catch {};

    try i.conferir(io, vip_a, rota);
    try a.lado.conferir(io, vip_i, rota);

    // O fim: os canais caem, a sessão de propósito 5 fecha junto, e o broker de teste sai
    // quando a anexação do aceitante fecha.
    laco.cancel(io) catch {};
    i.ml.offline();
    a.lado.ml.offline();
}

test "malha de ponta a ponta por TCP direto: o broker repassa o 2 como 6 e o canal sai direto" {
    // A std do Zig 0.17 ainda não manda UDP (nem fecha um `accept` pendente) direito no
    // Windows: lá o larperd fica só no relay (larperd.zig, `so_relay`), e este caminho não roda.
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try deMalhaParaMalha(.{ .tcp = .repassar, .udp = false }, .tcp);
}

test "malha de ponta a ponta por UDP direto: o 28 vira 29, punch, ENET e o canal sai direto" {
    // A std do Zig 0.17 ainda não manda UDP (nem fecha um `accept` pendente) direito no
    // Windows: lá o larperd fica só no relay (larperd.zig, `so_relay`), e este caminho não roda.
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try deMalhaParaMalha(.{ .tcp = .nao, .udp = true }, .udp);
}

test "malha de ponta a ponta: o TCP direto falha e o relay assume" {
    try deMalhaParaMalha(.{ .tcp = .quebrar, .udp = false }, .relay);
}

// --- A falha da tentativa: no tempo certo, e sem deixar tarefas para trás -----------------

fn aceitanteMudo(io: Io, destino: Io.net.IpAddress) !void {
    const c = try ConexaoCliente.abrir(io, destino, .attach, rid_a, &cred_a);
    defer c.fechar(io);
    var lb: [controle.max_login]u8 = undefined;
    try c.s.enviar(try (controle.Login{ .nome = "Mudo", .proposito = .{ .attach = .{ .latencia = 1 } } }).montar(&lb));
    while (true) _ = c.s.receber() catch return;
}

test "malha: com todos os caminhos falhos, o iniciador desiste quando a janela fecha, não no fim do orçamento" {
    const io = testing.io;
    const m = try testing.allocator.create(Montagem);
    defer testing.allocator.destroy(m);
    try m.iniciar(io, true);
    defer m.parar(io);
    // O relay fecha quem espera o par depois de 200 ms: o caminho relay falha logo.
    m.rel.prazo_par = .fromMilliseconds(200);
    const servidor = m.b.escuta.socket.address;
    var fb = try io.concurrent(BrokerTeste.rodar, .{&m.b});
    defer fb.cancel(io) catch {};
    var fa = try io.concurrent(aceitanteMudo, .{ io, servidor });
    defer fa.cancel(io) catch {};
    try m.b.pronto.wait(io);

    const i = try testing.allocator.create(LadoMalha);
    defer testing.allocator.destroy(i);
    try i.iniciar(io, rid_i, &cred_i, vip_i, rid_a, vip_a, servidor.getPort());
    defer i.md.deinit();
    defer i.ml.deinit();
    i.ml.udp = false;
    i.ml.anexacao = @ptrFromInt(@alignOf(anexacao.Anexacao));
    const t0 = Io.Timestamp.now(io, .awake);
    var laco = try io.concurrent(malha.Malha.rodar, .{&i.ml});
    defer laco.cancel(io) catch {};
    while (true) {
        try io.sleep(.fromMilliseconds(100), .awake);
        i.ml.trava.lockUncancelable(io);
        const f = if (i.ml.tentativas.get(rid_a)) |t| t.falhas else 0;
        i.ml.trava.unlock(io);
        if (f >= 1) break;
    }
    const dt = t0.durationTo(Io.Timestamp.now(io, .awake));
    // A janela de candidatos fecha 12 s depois do 23 (§7.2); o orçamento inteiro é de 45 s.
    try testing.expect(dt.toMilliseconds() < 20_000);
}

/// Um broker que manda o 21 e o 11, lê o op 2 e fecha: o envio seguinte do iniciador falha.
fn brokerFechaAposOp2(b: *BrokerTeste) !void {
    const ci = try b.aceitarSessao();
    defer b.fechar(ci);
    const login = try tlv.lerMensagem(try ci.s.receber(), .cliente);
    const alvo = try (try login.raiz.obrigatorio(controle.tag.rid_alvo)).int64();
    try mandar(&ci.s, escreverLoginComplete, .{7});
    try mandar(&ci.s, escreverNewConnection, .{ cid_teste, alvo, &segredo_teste });
    _ = try ci.s.receber();
}

test "malha: o op 22 falha depois de as tarefas UDP saírem, e a negociação acaba inteira" {
    const io = testing.io;
    const onde = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var b: BrokerTeste = .{ .io = io, .escuta = try onde.listen(io, .{ .reuse_address = true }), .rel = undefined, .com_aceitante = false };
    defer b.escuta.deinit(io);
    const servidor = b.escuta.socket.address;
    var fb = try io.concurrent(brokerFechaAposOp2, .{&b});
    defer fb.cancel(io) catch {};

    const i = try testing.allocator.create(LadoMalha);
    defer testing.allocator.destroy(i);
    try i.iniciar(io, rid_i, &cred_i, vip_i, rid_a, vip_a, servidor.getPort());
    defer i.md.deinit();
    defer i.ml.deinit();
    i.ml.anexacao = @ptrFromInt(@alignOf(anexacao.Anexacao));
    var laco = try io.concurrent(malha.Malha.rodar, .{&i.ml});
    defer laco.cancel(io) catch {};
    while (true) {
        try io.sleep(.fromMilliseconds(50), .awake);
        i.ml.trava.lockUncancelable(io);
        const f = if (i.ml.tentativas.get(rid_a)) |t| t.falhas else 0;
        i.ml.trava.unlock(io);
        if (f >= 1) break;
    }
    // As tarefas UDP foram canceladas antes de a negociação ser liberada: nada sobra nem quebra.
    try io.sleep(.fromMilliseconds(500), .awake);
    i.ml.trava.lockUncancelable(io);
    defer i.ml.trava.unlock(io);
    try testing.expectEqual(@as(usize, 0), i.ml.negs.items.len);
}
