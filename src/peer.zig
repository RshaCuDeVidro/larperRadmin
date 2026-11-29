//! O canal entre peers (spec 03 §5 e §8): o SH em claro, um CChannel novo e a abertura do
//! serviço (marcador, GUID, S1, S2 e S3); depois, as mensagens da fase de dados: quadros
//! Ethernet (kind 0) e keepalive (kinds 3 e 7), que também mede o RTT.
//!
//! Funciona sobre qualquer `*std.Io.Reader`/`*std.Io.Writer` que leve os registros como frames
//! `u32be ‖ payload` (§5.1): o TCP direto depois do preâmbulo, ou o relay depois do pareamento.
//! A interface virtual não é daqui: o canal entrega e recebe os quadros como bytes.
//!
//! Os papéis são por conexão de transporte (§2.5). O abridor (no relay, o iniciador) é o
//! cliente SH, com a identidade do respondedor, e manda marcador, GUID, S1 e S3. O respondedor
//! (o aceitante) é o servidor SH, com o próprio RID, e responde o S2. A senha dos dois é o
//! segredo do NewConnection.
//!
//! Não há mensagem de encerramento (§8.5): o canal acaba quando o transporte fecha. Qualquer
//! falha de formato, de prova ou de decifração fecha aquela conexão (§5.7, §8.6).
const std = @import("std");
const Io = std.Io;
const channel = @import("channel.zig");
const sh = @import("sh.zig");
const tlv = @import("tlv.zig");

/// O maior registro de peer, no fio sem o comprimento (§5.1). `rx` e `tx` precisam disso.
pub const max_registro = 65536;
/// O maior plaintext cujo registro cifrado ainda cabe em `max_registro`.
pub const max_plaintext = 65527;
/// O passo 1 da abertura: 0xDEADBEEF em u32le (§5.4).
pub const marcador = [4]u8{ 0xef, 0xbe, 0xad, 0xde };
pub const tamanho_guid = 16;
/// O salt do SH-2, novo a cada handshake (§5.2).
pub const tamanho_salt = 16;
/// A versão de serviço oferecida, e a menor aceita (§5.4).
pub const versao_servico = 8;
pub const min_versao = 5;

/// Prazos e intervalos recomendados (ESCOLHA, §5.6, §8.3 e §8.4): o respondedor espera o SH-1
/// por 25 s; cada registro do handshake, 10 s; um keepalive a cada 15 s; o canal fecha depois
/// de 65 s sem receber nada; o ping fica sem resposta depois de 3 s.
pub const prazo_sh1: Io.Duration = .fromSeconds(25);
pub const prazo_registro: Io.Duration = .fromSeconds(10);
pub const intervalo_keepalive: Io.Duration = .fromSeconds(15);
pub const prazo_inatividade: Io.Duration = .fromSeconds(65);
pub const prazo_ping: Io.Duration = .fromMilliseconds(3000);

/// As tags de S1, S2 e S3 (§5.4).
pub const tag = struct {
    /// Versão de serviço (u32).
    pub const versao: u32 = 0x01000302;
    /// MAC (6 bytes).
    pub const mac: u32 = 0x09000304;
    pub const rid: u32 = 0x020001E1;
    /// Status (u64): 0 = aceito.
    pub const status: u32 = 0x02000303;
};

pub const Mac = [6]u8;

/// O MAC de um nó (§9.1): `02 1A ‖ VIP`. É o que se anuncia em S1 e S2.
pub fn macDoVip(vip: [4]u8) Mac {
    return .{ 0x02, 0x1a } ++ vip;
}

/// Unicast: o bit 0 do primeiro byte é 0 (§5.4).
pub fn macUnicast(m: Mac) bool {
    return m[0] & 1 == 0;
}

/// Quem é quem numa conexão.
pub const Lado = struct {
    rid_proprio: u64,
    /// O outro lado do CID (o RID do NewConnection).
    rid_outro: u64,
    /// O MAC próprio, unicast (`macDoVip`).
    mac: Mac,
    /// O segredo do NewConnection, bytes crus como vieram. Precisa durar até o handshake acabar.
    senha: []const u8,
};

/// O que um lado sorteia por handshake. Os testes passam valores fixos.
pub const Sorteio = struct {
    /// O expoente SH: `a` no abridor, `b` no respondedor.
    secreto: sh.Secret,
    /// O GUID do passo 2 (só o abridor usa).
    guid: [tamanho_guid]u8,
    /// O salt do SH-2 (só o respondedor usa).
    salt: [tamanho_salt]u8,

    pub fn novo(io: Io) Sorteio {
        var s: Sorteio = .{ .secreto = .random(io), .guid = undefined, .salt = undefined };
        io.random(&s.guid);
        // GUID versão 4 na disposição de memória do Windows (§5.4): o nibble alto do byte 7
        // vale 4 e os dois bits altos do byte 8 valem 10.
        s.guid[7] = (s.guid[7] & 0x0f) | 0x40;
        s.guid[8] = (s.guid[8] & 0x3f) | 0x80;
        io.random(&s.salt);
        return s;
    }
};

pub const ErroHandshake = error{
    /// O SH-1 pede outra identidade que não o RID próprio (§5.2).
    IdentidadeErrada,
    /// O passo 1 não é `EF BE AD DE` (§5.4).
    MarcadorErrado,
    /// O passo 2 não tem 16 bytes.
    GuidErrado,
    /// S1, S2 ou S3 fora do formato: TLV inválido, campo ausente, repetido ou de outro tamanho.
    ServicoMalformado,
    /// min(versão, 8) < 5.
    VersaoInvalida,
    /// O MAC anunciado (ou o próprio) é de grupo.
    MacInvalido,
    /// O RID do S1 não é o outro lado do CID (§5.5).
    RidErrado,
    /// S2 com status ≠ 0: o peer recusou o serviço (os valores são [?]).
    ServicoRecusado,
    /// S3 com status ≠ 0 ou com outra versão que não a escolhida.
    ConfirmacaoErrada,
} || sh.Error || channel.OpenError || Io.Reader.Error || Io.Writer.Error || error{BadFrame};

pub const ErroDados = error{
    /// Registro sem o kind (menos de 2 bytes).
    RegistroCurto,
    /// Kind 0 malformado (§8.2): sem entradas, entrada truncada, flags ≠ 0 ou comprimento fora
    /// de 14..65535. O registro inteiro é recusado.
    QuadrosMalformados,
    /// Keepalive com tamanho ≠ 6 (§8.3).
    KeepaliveMalformado,
} || channel.OpenError || Io.Reader.Error || error{BadFrame};

pub const ErroEnvio = error{
    /// Nenhum quadro, quadro fora de 14..65535 bytes, ou um registro que não cabe em
    /// `max_registro` (ou em `tx`). Recusado antes de cifrar, para não dessincronizar o IV (§5.3).
    QuadroInvalido,
} || Io.Writer.Error;

// --- Handshake (§5) ------------------------------------------------------------------------

/// O abridor: SH como cliente, com a identidade do respondedor; marcador, GUID e S1 sem esperar;
/// confere o S2 e manda o S3. Volta com o canal estabelecido (§5.4). `rx` e `tx` precisam de
/// `max_registro` bytes e ficam com o canal.
pub fn abrir(r: *Io.Reader, w: *Io.Writer, rx: []u8, tx: []u8, lado: Lado, sorteio: *const Sorteio) ErroHandshake!Canal {
    std.debug.assert(rx.len >= max_registro and tx.len >= max_registro);
    if (!macUnicast(lado.mac)) return error.MacInvalido;
    // Fase 1: o SH em claro (§5.2).
    var cli = try sh.Client.init(lado.rid_outro, lado.senha, sorteio.secreto);
    var b1: [20]u8 = undefined;
    try enviarClaro(w, cli.hello(&b1));
    var b3: [sh.prime_length + 12]u8 = undefined;
    try enviarClaro(w, try cli.group(try receberClaro(r, rx), &b3));
    var b5: [32]u8 = undefined;
    try enviarClaro(w, try cli.public(try receberClaro(r, rx), &b5));
    const chave = try cli.finish(try receberClaro(r, rx));

    // Fase 2: um CChannel novo, IVs zerados, os 32 primeiros bytes da chave (§5.3).
    var c: Canal = .{ .r = r, .w = w, .cc = .init(chave[0..32].*), .rx = rx, .tx = tx, .mac_peer = undefined, .versao = undefined };

    // Fase 3: os passos 1 a 3 em sequência, sem esperar resposta (§5.4).
    try c.selar(&marcador);
    try c.selar(&sorteio.guid);
    var b_s1: [42]u8 = undefined;
    try c.selar(montarS1(lado, &b_s1));
    try w.flush();
    const s2 = try lerS2(try c.abrirRegistro());
    c.mac_peer = s2.mac;
    c.versao = @min(s2.versao, versao_servico);
    var b_s3: [28]u8 = undefined;
    try c.selar(montarS3(c.versao, &b_s3));
    try w.flush();
    return c;
}

/// O respondedor: SH como servidor por senha, exigindo o próprio RID no SH-1; confere marcador,
/// GUID e S1 (com o RID do outro lado do CID), responde o S2 e confere o S3 (§5.4). O prazo do
/// SH-1 (25 s, §5.6) é de quem chama, por exemplo com `relay.comPrazo`.
pub fn aceitar(r: *Io.Reader, w: *Io.Writer, rx: []u8, tx: []u8, lado: Lado, sorteio: *const Sorteio) ErroHandshake!Canal {
    std.debug.assert(rx.len >= max_registro and tx.len >= max_registro);
    if (!macUnicast(lado.mac)) return error.MacInvalido;
    // O mesmo mínimo que o cliente SH exige (spec 01 §8.5).
    if (lado.senha.len < 6) return error.WeakPassword;
    var srv = sh.Server.init(sorteio.secreto);
    if (try srv.hello(try receberClaro(r, rx)) != lado.rid_proprio) return error.IdentidadeErrada;
    var b2: [8 + (4 + sh.prime_length) + (4 + 1) + (4 + tamanho_salt)]u8 = undefined;
    try enviarClaro(w, try srv.offerPassword(lado.senha, &sorteio.salt, &b2));
    var b4: [sh.prime_length + 12]u8 = undefined;
    try enviarClaro(w, try srv.public(try receberClaro(r, rx), &b4));
    var b6: [32]u8 = undefined;
    const fim = try srv.finish(try receberClaro(r, rx), &b6);
    try enviarClaro(w, fim.reply);

    var c: Canal = .{ .r = r, .w = w, .cc = .init(fim.key[0..32].*), .rx = rx, .tx = tx, .mac_peer = undefined, .versao = undefined };
    if (!std.mem.eql(u8, try c.abrirRegistro(), &marcador)) return error.MarcadorErrado;
    // Do GUID, só o tamanho é conferido (§5.4).
    if ((try c.abrirRegistro()).len != tamanho_guid) return error.GuidErrado;
    const s1 = try lerS1(try c.abrirRegistro());
    if (s1.rid != lado.rid_outro) return error.RidErrado;
    c.mac_peer = s1.mac;
    c.versao = @min(s1.versao, versao_servico);
    var b_s2: [42]u8 = undefined;
    try c.selar(montarS2(c.versao, lado.mac, &b_s2));
    try w.flush();
    const s3 = try lerS3(try c.abrirRegistro());
    if (s3.status != 0 or s3.versao != c.versao) return error.ConfirmacaoErrada;
    return c;
}

fn enviarClaro(w: *Io.Writer, msg: []const u8) Io.Writer.Error!void {
    try channel.writeFrame(w, msg);
    try w.flush();
}

fn receberClaro(r: *Io.Reader, rx: []u8) (Io.Reader.Error || error{BadFrame})![]u8 {
    return channel.readFrame(r, rx[0..@min(rx.len, max_registro)]);
}

/// S1, o pedido de serviço: versão 8, o MAC e o RID do abridor, nesta ordem (§5.4).
fn montarS1(lado: Lado, buf: *[42]u8) []const u8 {
    var w: Io.Writer = .fixed(buf);
    var e: tlv.Codificador = .init(&w);
    e.int32(tag.versao, versao_servico) catch unreachable;
    e.binario(tag.mac, &lado.mac) catch unreachable;
    e.int64(tag.rid, lado.rid_proprio) catch unreachable;
    return w.buffered();
}

/// S2, a resposta: status 0, a versão escolhida e o MAC do respondedor.
fn montarS2(versao: u32, mac: Mac, buf: *[42]u8) []const u8 {
    var w: Io.Writer = .fixed(buf);
    var e: tlv.Codificador = .init(&w);
    e.int64(tag.status, 0) catch unreachable;
    e.int32(tag.versao, versao) catch unreachable;
    e.binario(tag.mac, &mac) catch unreachable;
    return w.buffered();
}

/// S3, a confirmação: status 0 e a versão aceita.
fn montarS3(versao: u32, buf: *[28]u8) []const u8 {
    var w: Io.Writer = .fixed(buf);
    var e: tlv.Codificador = .init(&w);
    e.int64(tag.status, 0) catch unreachable;
    e.int32(tag.versao, versao) catch unreachable;
    return w.buffered();
}

/// Versão e MAC de S1 e S2: min(versão, 8) ≥ 5 e MAC unicast (§5.4).
fn conferirVersaoMac(versao: u32, mac: Mac) ErroHandshake!void {
    if (@min(versao, versao_servico) < min_versao) return error.VersaoInvalida;
    if (!macUnicast(mac)) return error.MacInvalido;
}

const S1 = struct { versao: u32, mac: Mac, rid: u64 };

fn lerS1(p: []const u8) ErroHandshake!S1 {
    const s1 = lerTlvS1(p) catch return error.ServicoMalformado;
    try conferirVersaoMac(s1.versao, s1.mac);
    return s1;
}

fn lerTlvS1(p: []const u8) tlv.ErroLeitura!S1 {
    const c = try tlv.Conteiner.init(p);
    return .{
        .versao = try (try c.obrigatorio(tag.versao)).int32(),
        .mac = try (try c.obrigatorio(tag.mac)).binario(6),
        .rid = try (try c.obrigatorio(tag.rid)).int64(),
    };
}

fn lerS2(p: []const u8) ErroHandshake!struct { versao: u32, mac: Mac } {
    const c = tlv.Conteiner.init(p) catch return error.ServicoMalformado;
    const status, const versao, const mac = lerTlvS2(c) catch return error.ServicoMalformado;
    // Status ≠ 0 é recusa do peer; os valores são [?].
    if (status != 0) return error.ServicoRecusado;
    try conferirVersaoMac(versao, mac);
    return .{ .versao = versao, .mac = mac };
}

fn lerTlvS2(c: tlv.Conteiner) tlv.ErroLeitura!struct { u64, u32, Mac } {
    return .{
        try (try c.obrigatorio(tag.status)).int64(),
        try (try c.obrigatorio(tag.versao)).int32(),
        try (try c.obrigatorio(tag.mac)).binario(6),
    };
}

const S3 = struct { status: u64, versao: u32 };

fn lerS3(p: []const u8) ErroHandshake!S3 {
    return lerTlvS3(p) catch error.ServicoMalformado;
}

fn lerTlvS3(p: []const u8) tlv.ErroLeitura!S3 {
    const c = try tlv.Conteiner.init(p);
    return .{ .status = try (try c.obrigatorio(tag.status)).int64(), .versao = try (try c.obrigatorio(tag.versao)).int32() };
}

// --- Fase de dados (§8) ---------------------------------------------------------------------

/// O kind, o `u16be` no começo de todo registro da fase de dados (§8.1).
pub const Kind = enum(u16) {
    quadros = 0,
    keepalive = 3,
    resposta = 7,
    /// Transferência direta de arquivos entre dois larperRadmin (peers oficiais ignoram §8.1).
    arquivo = 0x4c46,
    _,
};

/// Um quadro Ethernet no envelope: de 14 a 65535 bytes, sem FCS (§8.2). O limite de 1514 da
/// camada de dados (§9.7) é de quem entrega à interface.
pub const min_quadro = 14;
pub const max_quadro = 65535;
/// O cabeçalho de cada quadro no kind 0: flags e comprimento, `u32le` cada.
pub const cabecalho_quadro = 8;

/// Um canal estabelecido. Um envio e uma leitura podem correr em tarefas diferentes (cada
/// sentido do CChannel tem o seu IV, o seu buffer e o seu lado do transporte), mas dois envios
/// ao mesmo tempo precisam de uma trava de quem chama.
pub const Canal = struct {
    r: *Io.Reader,
    w: *Io.Writer,
    cc: channel.Channel,
    rx: []u8,
    tx: []u8,
    /// O MAC que o peer anunciou no S1 ou no S2: a origem de todo quadro dele (§5.5, §9.6).
    mac_peer: Mac,
    /// A versão de serviço combinada, de 5 a 8 (§5.4).
    versao: u32,
    /// A sequência do último keepalive pedido: começa em 1 e não passa por 0 (§8.3).
    seq: u32 = 0,

    /// Cifra `plain` num registro e o põe no Writer (sem `flush`).
    fn selar(c: *Canal, plain: []const u8) Io.Writer.Error!void {
        try channel.writeFrame(c.w, c.cc.seal(plain, c.tx));
    }

    /// O próximo registro, decifrado no lugar em `rx` (válido até a próxima leitura).
    fn abrirRegistro(c: *Canal) (channel.OpenError || Io.Reader.Error || error{BadFrame})![]u8 {
        return c.cc.open(try channel.readFrame(c.r, c.rx[0..@min(c.rx.len, max_registro)]));
    }

    /// Um registro kind 0 com um quadro (§8.2).
    pub fn enviarQuadro(c: *Canal, quadro: []const u8) ErroEnvio!void {
        return c.enviarQuadros(&.{quadro});
    }

    /// Um registro `kind 0x4c46` (extensão larperRadmin para envio de arquivos pelo túnel).
    pub fn enviarArquivo(c: *Canal, payload: []const u8) ErroEnvio!void {
        const len = 2 + payload.len;
        if (payload.len == 0 or len > max_plaintext or channel.sealedLen(len) > c.tx.len) return error.QuadroInvalido;
        std.mem.writeInt(u16, c.tx[0..2], @backingInt(Kind.arquivo), .big);
        @memcpy(c.tx[2..][0..payload.len], payload);
        try channel.writeFrame(c.w, c.cc.sealInPlace(c.tx, len));
        try c.w.flush();
    }

    /// Um registro kind 0 com vários quadros, na ordem. Tudo é conferido antes de cifrar.
    pub fn enviarQuadros(c: *Canal, quadros: []const []const u8) ErroEnvio!void {
        if (quadros.len == 0) return error.QuadroInvalido;
        var len: usize = 2;
        for (quadros) |q| {
            if (q.len < min_quadro or q.len > max_quadro) return error.QuadroInvalido;
            len += cabecalho_quadro + q.len;
        }
        if (len > max_plaintext or channel.sealedLen(len) > c.tx.len) return error.QuadroInvalido;
        const p = c.tx[0..len];
        std.mem.writeInt(u16, p[0..2], @backingInt(Kind.quadros), .big);
        var i: usize = 2;
        for (quadros) |q| {
            std.mem.writeInt(u32, p[i..][0..4], 0, .little);
            std.mem.writeInt(u32, p[i + 4 ..][0..4], @intCast(q.len), .little);
            @memcpy(p[i + cabecalho_quadro ..][0..q.len], q);
            i += cabecalho_quadro + q.len;
        }
        try channel.writeFrame(c.w, c.cc.sealInPlace(c.tx, len));
        try c.w.flush();
    }

    /// Um pedido de keepalive (kind 3) com a próxima sequência, que volta para `Ping` (§8.3).
    pub fn pedirKeepalive(c: *Canal) Io.Writer.Error!u32 {
        c.seq = c.proximaSequencia();
        try c.enviarKeepalive(.keepalive, c.seq);
        return c.seq;
    }

    /// A sequência que o próximo `pedirKeepalive` vai usar: quem mede começa o `Ping` antes de
    /// mandar, para uma resposta rápida não chegar antes da medição existir.
    pub fn proximaSequencia(c: *const Canal) u32 {
        return if (c.seq == std.math.maxInt(u32)) 1 else c.seq + 1;
    }

    /// A resposta (kind 7) a um pedido, com a mesma sequência. Mande assim que o pedido chegar.
    pub fn responderKeepalive(c: *Canal, seq: u32) Io.Writer.Error!void {
        try c.enviarKeepalive(.resposta, seq);
    }

    fn enviarKeepalive(c: *Canal, kind: Kind, seq: u32) Io.Writer.Error!void {
        var p: [6]u8 = undefined;
        std.mem.writeInt(u16, p[0..2], @backingInt(kind), .big);
        std.mem.writeInt(u32, p[2..6], seq, .big);
        try c.selar(&p);
        try c.w.flush();
    }

    /// O próximo registro. `null`: o outro lado fechou o transporte entre dois registros, que é o
    /// encerramento normal (§8.5). Um erro fecha o canal (§8.6); um kind desconhecido não.
    pub fn receber(c: *Canal) ErroDados!?Mensagem {
        _ = c.r.peekByte() catch |e| switch (e) {
            error.EndOfStream => return null,
            error.ReadFailed => return error.ReadFailed,
        };
        return try decodificar(try c.abrirRegistro());
    }
};

/// Um registro da fase de dados, já decifrado e validado.
pub const Mensagem = union(enum) {
    /// Kind 0: os quadros, na ordem, válidos até a próxima leitura (§8.2). Cada um ainda passa
    /// pela validação da camada de dados (§9.6), que descarta só o quadro.
    quadros: Quadros,
    /// Kind 3: responda já com `responderKeepalive` e a mesma sequência (§8.3).
    keepalive: u32,
    /// Kind 7: a resposta a um pedido; entregue ao `Ping` (§8.4).
    resposta: u32,
    /// Kind 0x4c46: bloco de transferência de arquivo entre dois larperRadmin.
    arquivo: []const u8,
    /// Outro kind: ignore. O registro já foi decifrado, então o IV segue íntegro (§8.1).
    desconhecido: u16,
};

/// Decodifica o plaintext de um registro da fase de dados (§8.1 a §8.3).
pub fn decodificar(p: []const u8) error{ RegistroCurto, QuadrosMalformados, KeepaliveMalformado }!Mensagem {
    if (p.len < 2) return error.RegistroCurto;
    const kind: Kind = @fromBackingInt(std.mem.readInt(u16, p[0..2], .big));
    switch (kind) {
        .quadros => {
            // O registro inteiro é validado antes de qualquer quadro ser entregue.
            var q: Quadros = .{ .resto = p[2..] };
            if (q.resto.len == 0) return error.QuadrosMalformados;
            while (try q.proximo()) |_| {}
            return .{ .quadros = .{ .resto = p[2..] } };
        },
        .keepalive, .resposta => {
            if (p.len != 6) return error.KeepaliveMalformado;
            const seq = std.mem.readInt(u32, p[2..6], .big);
            return if (kind == .keepalive) .{ .keepalive = seq } else .{ .resposta = seq };
        },
        .arquivo => return .{ .arquivo = p[2..] },
        _ => return .{ .desconhecido = @backingInt(kind) },
    }
}

/// Os quadros de um kind 0 já validado.
pub const Quadros = struct {
    resto: []const u8,

    pub fn next(q: *Quadros) ?[]const u8 {
        return q.proximo() catch unreachable;
    }

    /// Cada entrada: pelo menos 22 bytes restantes, flags 0 e comprimento de 14 a 65535 dentro
    /// do registro (§8.2).
    fn proximo(q: *Quadros) error{QuadrosMalformados}!?[]const u8 {
        if (q.resto.len == 0) return null;
        if (q.resto.len < cabecalho_quadro + min_quadro) return error.QuadrosMalformados;
        const flags = std.mem.readInt(u32, q.resto[0..4], .little);
        const len = std.mem.readInt(u32, q.resto[4..8], .little);
        if (flags != 0 or len < min_quadro or len > max_quadro or len > q.resto.len - cabecalho_quadro)
            return error.QuadrosMalformados;
        const quadro = q.resto[cabecalho_quadro..][0..len];
        q.resto = q.resto[cabecalho_quadro + len ..];
        return quadro;
    }
};

/// A medição de RTT pelo keepalive (§8.4): um pedido com sequência nova, e o RTT quando chega a
/// resposta com a mesma sequência. No máximo uma medição pendente; sem resposta em 3 s, a
/// medição conta como atrasada.
///
/// O que se acumula é a fração dos últimos 20 pedidos medidos que ficaram sem resposta no prazo
/// e o jitter (média móvel exponencial da diferença entre RTTs seguidos). Nos transportes
/// confiáveis (TCP direto, relay e o ENET confiável) um keepalive não se perde no caminho: um
/// "perdido" aqui é um canal que travou ou atrasou mais de 3 s, não perda de pacotes IP.
pub const Ping = struct {
    pendente: ?struct { seq: u32, desde: Io.Timestamp } = null,
    /// Os últimos 20 pedidos medidos (`true` = respondido no prazo).
    janela: [20]bool = @splat(true),
    amostras: u32 = 0,
    pos: usize = 0,
    ultimo_rtt_ms: ?u32 = null,
    /// A média do jitter, em ms; `null` até haver dois RTTs.
    jitter_ms: ?f32 = null,

    fn registrar(p: *Ping, ok: bool) void {
        p.janela[p.pos] = ok;
        p.pos = (p.pos + 1) % p.janela.len;
        if (p.amostras < p.janela.len) p.amostras += 1;
    }

    /// Começa a medir o pedido `seq`, mandado em `agora`, se não há outra medição pendente.
    pub fn iniciar(p: *Ping, seq: u32, agora: Io.Timestamp) bool {
        if (p.pendente != null) return false;
        p.pendente = .{ .seq = seq, .desde = agora };
        return true;
    }

    /// A resposta `seq` chegou em `agora`: o RTT, se for a da medição pendente e dentro do prazo.
    /// Respostas com outra sequência não contam.
    pub fn resposta(p: *Ping, seq: u32, agora: Io.Timestamp) ?Io.Duration {
        const m = p.pendente orelse return null;
        if (m.seq != seq) return null;
        p.pendente = null;
        const rtt = m.desde.durationTo(agora);
        if (rtt.nanoseconds > prazo_ping.nanoseconds) {
            p.registrar(false);
            return null;
        }
        p.registrar(true);
        const ms: u32 = @intCast(@max(1, rtt.toMilliseconds()));
        if (p.ultimo_rtt_ms) |prev| {
            const diff: f32 = @floatFromInt(if (ms >= prev) ms - prev else prev - ms);
            p.jitter_ms = if (p.jitter_ms) |j| j + (diff - j) * 0.25 else diff;
        }
        p.ultimo_rtt_ms = ms;
        return rtt;
    }

    /// Passou do prazo sem resposta: descarta a medição e diz que expirou.
    pub fn expirou(p: *Ping, agora: Io.Timestamp) bool {
        const m = p.pendente orelse return false;
        if (m.desde.durationTo(agora).nanoseconds <= prazo_ping.nanoseconds) return false;
        p.pendente = null;
        p.registrar(false);
        return true;
    }

    /// Dos últimos pedidos medidos, os que ficaram sem resposta no prazo, em por-mil (0 a 1000).
    pub fn perdaPorMil(p: *const Ping) u16 {
        if (p.amostras == 0) return 0;
        var perdidos: u32 = 0;
        for (p.janela[0..p.amostras]) |ok| if (!ok) {
            perdidos += 1;
        };
        return @intCast(@min(1000, (perdidos * 1000 + p.amostras / 2) / p.amostras));
    }

    /// Jitter estimado em ms.
    pub fn jitterMs(p: *const Ping) u32 {
        return @intFromFloat(@round(@max(0, p.jitter_ms orelse 0)));
    }
};

// --- Testes (spec 03 apêndice A) ----------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

/// As entradas de A: RIDs, VIPs, segredo, salt, expoentes e GUID.
const a = struct {
    const rid_i: u64 = 5000001;
    const rid_a: u64 = 10000001;
    const mac_i = macDoVip(.{ 26, 10, 20, 30 });
    const mac_a = macDoVip(.{ 26, 40, 50, 60 });
    const segredo = hex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
    const salt = hex("a1a2a3a4a5a6a7a8a9aaabacadaeafb0");
    const exp_i = hex("29fe43a0d1eefa83200e4a6ffcf3f7f3aae474a70125141cb38f14c40ce8e83b");
    const exp_a = hex("f7200a389f9add395a7bf016959e6a440c44ef524326221a33c492cce8968e96");
    const guid = hex("00112233445566778899aabbccddeeff");

    const sh1 = hex("1000000400000001200000088196980000000000");
    const sh5 = hex("10000004" ++ "00000005" ++ "70000014" ++ "0bb4d3982d748c4381f09a81dc15457b88ba7602");
    const sh6 = hex("10000004" ++ "00000006" ++ "70000014" ++ "d6879e70479619cd8f256b21c9d8bb96935a01f8");
    const chave = hex("ea6cf58326f4535f91d8b55edf5883e9e09ab7720710d05b6ef9388632b8e0997f20bbec5097fb88");

    // A.5: os registros cifrados, nos dois sentidos.
    const ct_marcador = hex("aa6a9bc089b2e04504bc351d840d571e");
    const ct_guid = hex("b02b591a38f4a2d3fa342582e4a08473" ++ "973c7dc4ab23bd985a497208245e9868");
    const ct_s1 = hex("1100e234d07acdf19d716e8e8cd66fca" ++ "159622b0508db312cb4c3bb577ecc8ac" ++
        "bfdb0090510fcfe8e0e85e06bff7bbba" ++ "32d32797429e56cd7b904d1be0734080");
    const ct_s3 = hex("fc2d9da08b09fbdccda55816c563c607" ++ "613322623ca913d26b7a9dcbd0a61005" ++ "8848a208219fb6666e83ff647bcf77e7");
    const ct_arp_i = hex("4bd5b2296a81aff1e032f9f8073a8300" ++ "3ec8db2318e92b98711fe94e4ff6ecbd" ++
        "d899dec457d7b231786643955ee9f480" ++ "87607855da73643dd25829439a0cfad0");
    const ct_s2 = hex("ddd3127fb20c0334c4a23b7bcc4b1272" ++ "d6931148804837fb32543bed6a67e744" ++
        "4ca81a0ebbfd2791a95f33cc286b58fb" ++ "a87b86f31c09178ac6e1419d435e4bb6");
    const ct_keepalive = hex("2c4aa805fbc106e0d7ffe6a7e28db8e8");

    // A.4 e A.6: os plaintexts.
    const s1 = hex("000000040100030200000008" ++ "0000000609000304021a1a0a141e" ++ "00000008020001e100000000004c4b41");
    const s2 = hex("00000008020003030000000000000000" ++ "000000040100030200000008" ++ "0000000609000304021a1a28323c");
    const s3 = hex("00000008020003030000000000000000" ++ "000000040100030200000008");
    const arp_a = hex("ffffffffffff021a1a28323c08060001080006040002" ++ "021a1a28323c1a28323cffffffffffff1a28323c");
    /// O ARP gratuito do iniciador, montado como em §9.2 (A.5 só traz a cifra dele).
    const arp_i = hex("ffffffffffff021a1a0a141e08060001080006040002" ++ "021a1a0a141e1a0a141effffffffffff1a0a141e");
    const kind0_arp_a = hex("0000" ++ "00000000" ++ "2a000000") ++ arp_a;
    const arp_req = hex("ffffffffffff021a1a0a141e08060001080006040001" ++ "021a1a0a141e1a0a141e0000000000001a28323c");
    const arp_resp = hex("021a1a0a141e021a1a28323c08060001080006040002" ++ "021a1a28323c1a28323c021a1a0a141e1a0a141e");
    const kind0_dois = hex("0000") ++ hex("00000000" ++ "2a000000") ++ arp_req ++ hex("00000000" ++ "2a000000") ++ arp_resp;

    const lado_i: Lado = .{ .rid_proprio = rid_i, .rid_outro = rid_a, .mac = mac_i, .senha = &segredo };
    const lado_a: Lado = .{ .rid_proprio = rid_a, .rid_outro = rid_i, .mac = mac_a, .senha = &segredo };
    const sorteio_i: Sorteio = .{ .secreto = .fromBytes(&exp_i), .guid = guid, .salt = undefined };
    const sorteio_a: Sorteio = .{ .secreto = .fromBytes(&exp_a), .guid = undefined, .salt = salt };
};

fn sha256(b: []const u8) [32]u8 {
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(b, &d, .{});
    return d;
}

/// A transcrição SH de A.3, das máquinas SH puras, com cada mensagem conferida.
const Transcricao = struct {
    m1: [20]u8,
    m2: [229]u8,
    m3: [204]u8,
    m4: [204]u8,
    m5: [32]u8,
    m6: [32]u8,

    fn gerar() !Transcricao {
        var t: Transcricao = undefined;
        var cli = try sh.Client.init(a.rid_a, &a.segredo, .fromBytes(&a.exp_i));
        var srv = sh.Server.init(.fromBytes(&a.exp_a));
        t.m1 = cli.hello(&t.m1)[0..20].*;
        try testing.expectEqual(a.rid_a, try srv.hello(&t.m1));
        var b2: [sh.max_message]u8 = undefined;
        t.m2 = (try srv.offerPassword(&a.segredo, &a.salt, &b2))[0..229].*;
        var b3: [sh.prime_length + 12]u8 = undefined;
        t.m3 = (try cli.group(&t.m2, &b3))[0..204].*;
        var b4: [sh.prime_length + 12]u8 = undefined;
        t.m4 = (try srv.public(&t.m3, &b4))[0..204].*;
        var b5: [32]u8 = undefined;
        t.m5 = (try cli.public(&t.m4, &b5))[0..32].*;
        var b6: [32]u8 = undefined;
        const fim = try srv.finish(&t.m5, &b6);
        t.m6 = fim.reply[0..32].*;
        try testing.expectEqual(a.chave, fim.key);
        try testing.expectEqual(a.chave, try cli.finish(&t.m6));
        return t;
    }
};

/// Os frames de `msgs`, concatenados.
fn frames(buf: []u8, msgs: []const []const u8) []u8 {
    var w: Io.Writer = .fixed(buf);
    for (msgs) |m| channel.writeFrame(&w, m) catch unreachable;
    return w.buffered();
}

test "A.3: o SH do canal de peer" {
    const t = try Transcricao.gerar();
    try testing.expectEqualSlices(u8, &a.sh1, &t.m1);
    try testing.expectEqual(hex("dd3b0a273c72801303de53f70a5371f789a2bb72f98e2ee59a6343e000925ba1"), sha256(&t.m2));
    try testing.expectEqualSlices(u8, &hex("1000000400000003600000c00e01f71c"), t.m3[0..16]);
    try testing.expectEqual(hex("470d53131a95e3ac0c63e65a9480588463436ec6437949755b3958041974ab08"), sha256(&t.m3));
    try testing.expectEqualSlices(u8, &hex("1000000400000004600000c067aa60d1"), t.m4[0..16]);
    try testing.expectEqual(hex("353a1df0da5f349e1890795eb39ab9e44d119fbcd5b71a9bb10d725de66b7a39"), sha256(&t.m4));
    try testing.expectEqualSlices(u8, &a.sh5, &t.m5);
    try testing.expectEqualSlices(u8, &a.sh6, &t.m6);
}

test "A.4 e A.5: o abridor byte a byte, e o primeiro dado de cada lado" {
    const t = try Transcricao.gerar();
    var bin: [2048]u8 = undefined;
    const entrada = frames(&bin, &.{ &t.m2, &t.m4, &t.m6, &a.ct_s2, &a.ct_keepalive });
    var r: Io.Reader = .fixed(entrada);
    var saida: [2048]u8 = undefined;
    var w: Io.Writer = .fixed(&saida);
    var rx: [max_registro]u8 = undefined;
    var tx: [max_registro]u8 = undefined;
    var c = try abrir(&r, &w, &rx, &tx, a.lado_i, &a.sorteio_i);
    try testing.expectEqual(a.mac_a, c.mac_peer);
    try testing.expectEqual(@as(u32, 8), c.versao);
    // O ARP gratuito do iniciador, o quinto registro do sentido abridor → respondedor.
    try c.enviarQuadro(&a.arp_i);
    var bex: [2048]u8 = undefined;
    const esperado = frames(&bex, &.{ &t.m1, &t.m3, &t.m5, &a.ct_marcador, &a.ct_guid, &a.ct_s1, &a.ct_s3, &a.ct_arp_i });
    try testing.expectEqualSlices(u8, esperado, w.buffered());
    // O respondedor mandou o keepalive de sequência 1.
    try testing.expectEqual(@as(?Mensagem, .{ .keepalive = 1 }), try c.receber());
    try testing.expectEqual(@as(?Mensagem, null), try c.receber());
}

test "A.4 e A.5: o respondedor byte a byte" {
    const t = try Transcricao.gerar();
    var bin: [2048]u8 = undefined;
    const entrada = frames(&bin, &.{ &t.m1, &t.m3, &t.m5, &a.ct_marcador, &a.ct_guid, &a.ct_s1, &a.ct_s3, &a.ct_arp_i });
    var r: Io.Reader = .fixed(entrada);
    var saida: [2048]u8 = undefined;
    var w: Io.Writer = .fixed(&saida);
    var rx: [max_registro]u8 = undefined;
    var tx: [max_registro]u8 = undefined;
    var c = try aceitar(&r, &w, &rx, &tx, a.lado_a, &a.sorteio_a);
    try testing.expectEqual(a.mac_i, c.mac_peer);
    try testing.expectEqual(@as(u32, 8), c.versao);
    try testing.expectEqual(@as(u32, 1), try c.pedirKeepalive());
    var bex: [2048]u8 = undefined;
    const esperado = frames(&bex, &.{ &t.m2, &t.m4, &t.m6, &a.ct_s2, &a.ct_keepalive });
    try testing.expectEqualSlices(u8, esperado, w.buffered());
    // O ARP gratuito do iniciador chega como um kind 0 com um quadro.
    var q = (try c.receber()).?.quadros;
    try testing.expectEqualSlices(u8, &a.arp_i, q.next().?);
    try testing.expectEqual(@as(?[]const u8, null), q.next());
}

test "A.4: S1, S2 e S3 em claro" {
    var b42: [42]u8 = undefined;
    try testing.expectEqualSlices(u8, &a.s1, montarS1(a.lado_i, &b42));
    try testing.expectEqualSlices(u8, &a.s2, montarS2(8, a.mac_a, &b42));
    var b28: [28]u8 = undefined;
    try testing.expectEqualSlices(u8, &a.s3, montarS3(8, &b28));
    const s1 = try lerS1(&a.s1);
    try testing.expectEqual(a.rid_i, s1.rid);
    try testing.expectEqual(a.mac_i, s1.mac);
    try testing.expectEqual(a.mac_a, (try lerS2(&a.s2)).mac);
    try testing.expectEqual(@as(u32, 8), (try lerS3(&a.s3)).versao);
}

test "A.6: mensagens de dados em claro" {
    try testing.expectEqual(Mensagem{ .keepalive = 1 }, try decodificar(&hex("000300000001")));
    try testing.expectEqual(Mensagem{ .resposta = 1 }, try decodificar(&hex("000700000001")));
    try testing.expectEqual(Mensagem{ .keepalive = 0x01020304 }, try decodificar(&hex("000301020304")));
    try testing.expectEqual(@as(usize, 52), a.kind0_arp_a.len);
    var q = (try decodificar(&a.kind0_arp_a)).quadros;
    try testing.expectEqualSlices(u8, &a.arp_a, q.next().?);
    try testing.expectEqual(@as(?[]const u8, null), q.next());
    try testing.expectEqual(@as(usize, 102), a.kind0_dois.len);
    var q2 = (try decodificar(&a.kind0_dois)).quadros;
    try testing.expectEqualSlices(u8, &a.arp_req, q2.next().?);
    try testing.expectEqualSlices(u8, &a.arp_resp, q2.next().?);
    try testing.expectEqual(@as(?[]const u8, null), q2.next());

    // O que o canal monta é o mesmo plaintext: decifrado do outro lado, bate com A.6.
    var tx: [256]u8 = undefined;
    var saida: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&saida);
    var vazio: Io.Reader = .fixed("");
    var c: Canal = .{ .r = &vazio, .w = &w, .cc = .init(a.chave[0..32].*), .rx = &.{}, .tx = &tx, .mac_peer = a.mac_a, .versao = 8 };
    try c.enviarQuadros(&.{ &a.arp_req, &a.arp_resp });
    try c.responderKeepalive(1);
    var outro: channel.Channel = .init(a.chave[0..32].*);
    var r: Io.Reader = .fixed(w.buffered());
    var rec: [256]u8 = undefined;
    try testing.expectEqualSlices(u8, &a.kind0_dois, try outro.open(try channel.readFrame(&r, &rec)));
    try testing.expectEqualSlices(u8, &hex("000700000001"), try outro.open(try channel.readFrame(&r, &rec)));
}

test "kind 0 e keepalive malformados" {
    const quadro: [14]u8 = @splat(0xab);
    const ent = hex("00000000" ++ "0e000000") ++ quadro;
    for ([_]struct { p: []const u8, err: anyerror }{
        .{ .p = "", .err = error.RegistroCurto },
        .{ .p = &hex("00"), .err = error.RegistroCurto },
        .{ .p = &hex("0000"), .err = error.QuadrosMalformados }, // sem entradas
        .{ .p = &(hex("0000") ++ ent[0..21].*), .err = error.QuadrosMalformados }, // 21 bytes
        .{ .p = &(hex("0000" ++ "01000000" ++ "0e000000") ++ quadro), .err = error.QuadrosMalformados }, // flags
        .{ .p = &(hex("0000" ++ "00000000" ++ "0d000000") ++ quadro), .err = error.QuadrosMalformados }, // 13
        .{ .p = &(hex("0000" ++ "00000000" ++ "0f000000") ++ quadro), .err = error.QuadrosMalformados }, // passa do fim
        .{ .p = &(hex("0000" ++ "00000000" ++ "00000100") ++ quadro), .err = error.QuadrosMalformados }, // > 65535
        .{ .p = &(hex("0000") ++ ent ++ hex("00000000")), .err = error.QuadrosMalformados }, // sobra no fim
        .{ .p = &(hex("0000") ++ ent ++ ent[0..21].*), .err = error.QuadrosMalformados }, // segunda truncada
        .{ .p = &hex("0003000001"), .err = error.KeepaliveMalformado },
        .{ .p = &hex("00070000000100"), .err = error.KeepaliveMalformado },
    }) |caso| try testing.expectError(caso.err, decodificar(caso.p));
    // Uma entrada válida passa; kind desconhecido não fecha nada.
    try testing.expect((try decodificar(&(hex("0000") ++ ent))) == .quadros);
    try testing.expectEqual(Mensagem{ .desconhecido = 9 }, try decodificar(&hex("0009")));
    try testing.expectEqual(Mensagem{ .desconhecido = 0xffff }, try decodificar(&hex("ffff0102")));

    // O envio recusa antes de cifrar, sem gastar o IV.
    var tx: [max_registro]u8 = undefined;
    var saida: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&saida);
    var vazio: Io.Reader = .fixed("");
    var c: Canal = .{ .r = &vazio, .w = &w, .cc = .init(a.chave[0..32].*), .rx = &.{}, .tx = &tx, .mac_peer = a.mac_a, .versao = 8 };
    const iv = c.cc.iv_enc;
    try testing.expectError(error.QuadroInvalido, c.enviarQuadros(&.{}));
    try testing.expectError(error.QuadroInvalido, c.enviarQuadro(quadro[0..13]));
    const grande = try testing.allocator.alloc(u8, max_plaintext - 2 - cabecalho_quadro + 1);
    defer testing.allocator.free(grande);
    try testing.expectError(error.QuadroInvalido, c.enviarQuadro(grande));
    try testing.expectError(error.QuadroInvalido, c.enviarQuadros(&.{ grande[0..40000], grande[0..40000] }));
    try testing.expectEqual(iv, c.cc.iv_enc);
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
    // O maior quadro que cabe num registro sai num registro de exatamente `max_registro`.
    var grande_saida: [max_registro + 4]u8 = undefined;
    var wg: Io.Writer = .fixed(&grande_saida);
    c.w = &wg;
    try c.enviarQuadro(grande[0 .. grande.len - 1]);
    try testing.expectEqual(@as(usize, max_registro + 4), wg.buffered().len);
}

/// Um canal de teste com a chave de A.3 e um transporte em memória com os registros `plains`,
/// cifrados por um CChannel do outro lado.
fn canalCom(plains: []const []const u8, entrada: []u8, rx: []u8, r: *Io.Reader, w: *Io.Writer) Canal {
    var outro: channel.Channel = .init(a.chave[0..32].*);
    var we: Io.Writer = .fixed(entrada);
    var rec: [256]u8 = undefined;
    for (plains) |p| channel.writeFrame(&we, outro.seal(p, &rec)) catch unreachable;
    r.* = .fixed(we.buffered());
    return .{ .r = r, .w = w, .cc = .init(a.chave[0..32].*), .rx = rx, .tx = &.{}, .mac_peer = a.mac_a, .versao = 8 };
}

test "receber: erros que fecham o canal e o fim do transporte" {
    var entrada: [1024]u8 = undefined;
    var rx: [max_registro]u8 = undefined;
    var r: Io.Reader = undefined;
    var saida: [16]u8 = undefined;
    var w: Io.Writer = .fixed(&saida);

    var c = canalCom(&.{ &hex("0003000001"), &hex("0009"), &hex("000700000002") }, &entrada, &rx, &r, &w);
    try testing.expectError(error.KeepaliveMalformado, c.receber());
    // Depois de um registro recusado o canal fecharia; aqui, só se confere que o IV andou.
    try testing.expectEqual(Mensagem{ .desconhecido = 9 }, (try c.receber()).?);
    try testing.expectEqual(Mensagem{ .resposta = 2 }, (try c.receber()).?);
    try testing.expectEqual(@as(?Mensagem, null), try c.receber());

    // Registro adulterado: falha de decifração.
    c = canalCom(&.{&hex("000300000001")}, &entrada, &rx, &r, &w);
    entrada[4 + 3] ^= 1;
    try testing.expect(std.meta.isError(c.receber()));

    // Frame vazio, frame maior que `max_registro` e o fim no meio de um registro.
    var zero: Io.Reader = .fixed(&hex("00000000"));
    c.r = &zero;
    try testing.expectError(error.BadFrame, c.receber());
    var enorme: Io.Reader = .fixed(&hex("00010001"));
    c.r = &enorme;
    try testing.expectError(error.BadFrame, c.receber());
    var cortado: Io.Reader = .fixed(&hex("00000010" ++ "aabbcc"));
    c.r = &cortado;
    try testing.expectError(error.EndOfStream, c.receber());
}

test "ping: uma medição por vez, a sequência certa e o prazo de 3 s" {
    var p: Ping = .{};
    const t0: Io.Timestamp = .fromNanoseconds(1_000_000_000);
    try testing.expect(p.iniciar(7, t0));
    try testing.expect(!p.iniciar(8, t0));
    try testing.expectEqual(@as(?Io.Duration, null), p.resposta(8, t0.addDuration(.fromMilliseconds(5))));
    try testing.expectEqual(@as(?Io.Duration, .fromMilliseconds(12)), p.resposta(7, t0.addDuration(.fromMilliseconds(12))));
    try testing.expectEqual(@as(?Io.Duration, null), p.resposta(7, t0));
    try testing.expect(p.iniciar(9, t0));
    try testing.expect(!p.expirou(t0.addDuration(.fromMilliseconds(3000))));
    try testing.expect(p.expirou(t0.addDuration(.fromMilliseconds(3001))));
    try testing.expectEqual(@as(?Io.Duration, null), p.resposta(9, t0.addDuration(.fromMilliseconds(3002))));
    try testing.expect(p.iniciar(10, t0));
    try testing.expectEqual(@as(?Io.Duration, null), p.resposta(10, t0.addDuration(.fromMilliseconds(3500))));

    var vazio: Io.Reader = .fixed("");
    var saida: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&saida);
    var tx: [32]u8 = undefined;
    var c: Canal = .{ .r = &vazio, .w = &w, .cc = .init(a.chave[0..32].*), .rx = &.{}, .tx = &tx, .mac_peer = a.mac_a, .versao = 8 };
    try testing.expectEqual(@as(u32, 1), try c.pedirKeepalive());
    try testing.expectEqual(@as(u32, 2), try c.pedirKeepalive());
    c.seq = std.math.maxInt(u32);
    try testing.expectEqual(@as(u32, 1), try c.pedirKeepalive());
}

/// Um handshake em memória: as mensagens do outro lado já cifradas (ou em claro, no SH).
const Roteiro = struct {
    entrada: [4096]u8 = undefined,
    saida: [4096]u8 = undefined,
    rx: [max_registro]u8 = undefined,
    tx: [max_registro]u8 = undefined,
    r: Io.Reader = undefined,
    w: Io.Writer = undefined,

    /// `sh` em claro e depois os `plains`, cifrados por quem fala com a chave de A.3.
    fn montar(ro: *Roteiro, sh_msgs: []const []const u8, plains: []const []const u8) void {
        var we: Io.Writer = .fixed(&ro.entrada);
        for (sh_msgs) |m| channel.writeFrame(&we, m) catch unreachable;
        var cc: channel.Channel = .init(a.chave[0..32].*);
        var rec: [256]u8 = undefined;
        for (plains) |p| channel.writeFrame(&we, cc.seal(p, &rec)) catch unreachable;
        ro.r = .fixed(we.buffered());
        ro.w = .fixed(&ro.saida);
    }

    fn aceitar_(ro: *Roteiro, lado: Lado) ErroHandshake!Canal {
        return aceitar(&ro.r, &ro.w, &ro.rx, &ro.tx, lado, &a.sorteio_a);
    }

    fn abrir_(ro: *Roteiro, lado: Lado) ErroHandshake!Canal {
        return abrir(&ro.r, &ro.w, &ro.rx, &ro.tx, lado, &a.sorteio_i);
    }
};

/// Um S1 com versão, MAC e RID dados (campos `null` ficam de fora).
fn s1Com(buf: []u8, versao: ?u32, mac: ?[]const u8, rid: ?u64) []const u8 {
    var w: Io.Writer = .fixed(buf);
    var e: tlv.Codificador = .init(&w);
    if (versao) |v| e.int32(tag.versao, v) catch unreachable;
    if (mac) |m| e.binario(tag.mac, m) catch unreachable;
    if (rid) |x| e.int64(tag.rid, x) catch unreachable;
    return w.buffered();
}

test "respondedor: identidade, senha, marcador, GUID, S1 e S3 errados fecham a conexão" {
    const t = try Transcricao.gerar();
    const sh_ok: []const []const u8 = &.{ &t.m1, &t.m3, &t.m5 };
    const ro = try testing.allocator.create(Roteiro);
    defer testing.allocator.destroy(ro);
    var b: [5][42]u8 = undefined;

    // SH-1 com outra identidade: nem chega a mandar o SH-2.
    ro.montar(sh_ok, &.{});
    var lado = a.lado_a;
    lado.rid_proprio = 10000002;
    try testing.expectError(error.IdentidadeErrada, ro.aceitar_(lado));
    try testing.expectEqual(@as(usize, 0), ro.w.buffered().len);

    // Outra senha: o M1 não confere e não sai o SH-6.
    ro.montar(sh_ok, &.{});
    lado = a.lado_a;
    lado.senha = "outra senha de conexão";
    try testing.expectError(error.BadProof, ro.aceitar_(lado));
    try testing.expectError(error.WeakPassword, ro.aceitar_(.{ .rid_proprio = a.rid_a, .rid_outro = a.rid_i, .mac = a.mac_a, .senha = "12345" }));

    const casos = [_]struct { plains: []const []const u8, err: anyerror }{
        .{ .plains = &.{&hex("efbeadde00")}, .err = error.MarcadorErrado },
        .{ .plains = &.{&hex("deadbeef")}, .err = error.MarcadorErrado },
        .{ .plains = &.{ &marcador, a.guid[0..15] }, .err = error.GuidErrado },
        .{ .plains = &.{ &marcador, &a.guid, s1Com(&b[0], 8, &a.mac_i, a.rid_i + 1) }, .err = error.RidErrado },
        .{ .plains = &.{ &marcador, &a.guid, s1Com(&b[1], 4, &a.mac_i, a.rid_i) }, .err = error.VersaoInvalida },
        .{ .plains = &.{ &marcador, &a.guid, s1Com(&b[2], 8, &hex("031a1a0a141e"), a.rid_i) }, .err = error.MacInvalido },
        .{ .plains = &.{ &marcador, &a.guid, s1Com(&b[3], 8, &hex("021a1a0a14"), a.rid_i) }, .err = error.ServicoMalformado },
        .{ .plains = &.{ &marcador, &a.guid, s1Com(&b[4], 8, null, a.rid_i) }, .err = error.ServicoMalformado },
        .{ .plains = &.{ &marcador, &a.guid, &a.s1, &hex("00000008020003030000000000000001" ++ "000000040100030200000008") }, .err = error.ConfirmacaoErrada },
        .{ .plains = &.{ &marcador, &a.guid, &a.s1, &hex("00000008020003030000000000000000" ++ "000000040100030200000007") }, .err = error.ConfirmacaoErrada },
        .{ .plains = &.{ &marcador, &a.guid, &a.s1, &hex("00000008020003030000000000000000") }, .err = error.ServicoMalformado },
    };
    for (casos) |caso| {
        ro.montar(sh_ok, caso.plains);
        try testing.expectError(caso.err, ro.aceitar_(a.lado_a));
    }

    // S1 com versão 9: escolhe 8. Com versão 5: escolhe 5, e o S3 tem de confirmar 5.
    var b5: [28]u8 = undefined;
    ro.montar(sh_ok, &.{ &marcador, &a.guid, s1Com(&b[0], 9, &a.mac_i, a.rid_i), &a.s3 });
    try testing.expectEqual(@as(u32, 8), (try ro.aceitar_(a.lado_a)).versao);
    ro.montar(sh_ok, &.{ &marcador, &a.guid, s1Com(&b[0], 5, &a.mac_i, a.rid_i), montarS3(5, &b5) });
    try testing.expectEqual(@as(u32, 5), (try ro.aceitar_(a.lado_a)).versao);
}

test "abridor: S2 recusado ou malformado, SH-6 errado e recusa SH" {
    const t = try Transcricao.gerar();
    const sh_ok: []const []const u8 = &.{ &t.m2, &t.m4, &t.m6 };
    const ro = try testing.allocator.create(Roteiro);
    defer testing.allocator.destroy(ro);
    var b: [64]u8 = undefined;

    const casos = [_]struct { plains: []const []const u8, err: anyerror }{
        .{ .plains = &.{&hex("00000008020003030000000000000001" ++ "000000040100030200000008" ++ "0000000609000304021a1a28323c")}, .err = error.ServicoRecusado },
        .{ .plains = &.{&hex("00000008020003030000000000000000" ++ "000000040100030200000004" ++ "0000000609000304021a1a28323c")}, .err = error.VersaoInvalida },
        .{ .plains = &.{&hex("00000008020003030000000000000000" ++ "000000040100030200000008" ++ "0000000609000304ff1a1a28323c")}, .err = error.MacInvalido },
        .{ .plains = &.{&hex("00000004020003030000000000000000" ++ "000000040100030200000008")}, .err = error.ServicoMalformado },
        .{ .plains = &.{s1Com(&b, 8, &a.mac_a, null)}, .err = error.ServicoMalformado },
    };
    for (casos) |caso| {
        ro.montar(sh_ok, caso.plains);
        try testing.expectError(caso.err, ro.abrir_(a.lado_i));
    }

    // S2 com versão 6: o S3 confirma 6.
    ro.montar(sh_ok, &.{&hex("00000008020003030000000000000000" ++ "000000040100030200000006" ++ "0000000609000304021a1a28323c")});
    try testing.expectEqual(@as(u32, 6), (try ro.abrir_(a.lado_i)).versao);

    // M2 adulterado: o abridor não aceita a chave.
    var m6 = t.m6;
    m6[31] ^= 1;
    ro.montar(&.{ &t.m2, &t.m4, &m6 }, &.{});
    try testing.expectError(error.BadProof, ro.abrir_(a.lado_i));
    // O respondedor manda a mensagem de falha no lugar do SH-2.
    ro.montar(&.{&sh.reject}, &.{});
    try testing.expectError(error.Rejected, ro.abrir_(a.lado_i));
    // O MAC próprio tem de ser unicast.
    var lado = a.lado_i;
    lado.mac[0] = 0x01;
    try testing.expectError(error.MacInvalido, ro.abrir_(lado));
}

test "sorteio: GUID versão 4 na disposição do Windows" {
    for (0..16) |_| {
        const s = Sorteio.novo(testing.io);
        try testing.expectEqual(@as(u8, 0x40), s.guid[7] & 0xf0);
        try testing.expectEqual(@as(u8, 0x80), s.guid[8] & 0xc0);
    }
    try testing.expectEqual(Mac{ 0x02, 0x1a, 0x1a, 0x0a, 0x14, 0x1e }, macDoVip(.{ 26, 10, 20, 30 }));
}

// --- De ponta a ponta: dois peers pelo relay, em loopback ----------------------------------

const relay = @import("relay.zig");

/// Os buffers de um lado do canal (`max_registro` cada), fora da pilha.
const Buffers = struct {
    rx: [max_registro]u8,
    tx: [max_registro]u8,
};

/// O aceitante: relay com o ticket dele, handshake como respondedor, o quadro do iniciador, o
/// próprio quadro, a resposta ao keepalive e o fim que o relay propaga.
fn aceitanteE2e(io: Io, destino: Io.net.IpAddress, ticket: *const relay.Ticket, segredo: []const u8) !void {
    const con = try testing.allocator.create(relay.Conexao);
    defer testing.allocator.destroy(con);
    const buf = try testing.allocator.create(Buffers);
    defer testing.allocator.destroy(buf);
    try con.abrir(io, destino, ticket, .fromSeconds(10));
    defer con.fechar(io);

    var lado = a.lado_a;
    lado.senha = segredo;
    var c = try aceitar(con.reader(), con.writer(), &buf.rx, &buf.tx, lado, &Sorteio.novo(io));
    try testing.expectEqual(a.mac_i, c.mac_peer);
    var q = (try c.receber()).?.quadros;
    try testing.expectEqualSlices(u8, &a.arp_i, q.next().?);
    try c.enviarQuadro(&a.arp_a);
    const pedido = (try c.receber()).?.keepalive;
    try c.responderKeepalive(pedido);
    try testing.expectEqual(@as(?Mensagem, null), try c.receber());
}

test "de ponta a ponta: dois peers pelo relay, handshake, um quadro em cada sentido, ping e fim" {
    const io = testing.io;
    var srv: relay.Servidor = undefined;
    try srv.iniciar(io, try .parse("127.0.0.1", 0));
    var laco = try io.concurrent(relay.Servidor.rodar, .{&srv});
    defer {
        laco.cancel(io) catch {};
        srv.parar();
    }
    const tickets = try srv.emitir();
    // A senha de conexão comum, como o servidor sortearia para o NewConnection.
    var segredo: [32]u8 = undefined;
    io.random(&segredo);

    var aceitante = try io.concurrent(aceitanteE2e, .{ io, srv.endereco(), &tickets[1], &segredo });
    defer _ = aceitante.cancel(io) catch {};

    const con = try testing.allocator.create(relay.Conexao);
    defer testing.allocator.destroy(con);
    const buf = try testing.allocator.create(Buffers);
    defer testing.allocator.destroy(buf);
    try con.abrir(io, srv.endereco(), &tickets[0], .fromSeconds(10));

    var lado = a.lado_i;
    lado.senha = &segredo;
    var c = try abrir(con.reader(), con.writer(), &buf.rx, &buf.tx, lado, &Sorteio.novo(io));
    try testing.expectEqual(a.mac_a, c.mac_peer);
    try testing.expectEqual(@as(u32, versao_servico), c.versao);
    try c.enviarQuadro(&a.arp_i);
    var q = (try c.receber()).?.quadros;
    try testing.expectEqualSlices(u8, &a.arp_a, q.next().?);

    // O RTT pelo keepalive.
    var ping: Ping = .{};
    const seq = try c.pedirKeepalive();
    try testing.expect(ping.iniciar(seq, .now(io, .awake)));
    const resp = (try c.receber()).?.resposta;
    try testing.expect(ping.resposta(resp, .now(io, .awake)) != null);

    // O encerramento é o fim do transporte (§8.5): o relay fecha o outro lado.
    con.fechar(io);
    try aceitante.await(io);
}

test "Ping: pedidos sem resposta no prazo e jitter" {
    var p: Ping = .{};
    const t0: Io.Timestamp = .{ .nanoseconds = 1_000_000_000 };
    // Ping 1: 20 ms
    try testing.expect(p.iniciar(1, t0));
    try testing.expect(p.resposta(1, .{ .nanoseconds = t0.nanoseconds + 20_000_000 }) != null);
    // Ping 2: 40 ms (jitter inicial = |40 - 20| = 20 ms)
    try testing.expect(p.iniciar(2, .{ .nanoseconds = t0.nanoseconds + 100_000_000 }));
    try testing.expect(p.resposta(2, .{ .nanoseconds = t0.nanoseconds + 140_000_000 }) != null);
    try testing.expectEqual(@as(u16, 0), p.perdaPorMil());
    try testing.expectEqual(@as(u32, 20), p.jitterMs());
    // Ping 3: expira (> 3 s) -> 1 perdido em 3 = 333 por mil
    try testing.expect(p.iniciar(3, .{ .nanoseconds = t0.nanoseconds + 200_000_000 }));
    try testing.expect(p.expirou(.{ .nanoseconds = t0.nanoseconds + 4_000_000_000 }));
    try testing.expectEqual(@as(u16, 333), p.perdaPorMil());
}

test "Ping: o jitter não recomeça quando a média passa por zero" {
    var p: Ping = .{};
    var t: i96 = 1_000_000_000;
    for ([_]u32{ 20, 20, 40 }, 1..) |rtt, seq| {
        try testing.expect(p.iniciar(@intCast(seq), .{ .nanoseconds = t }));
        try testing.expect(p.resposta(@intCast(seq), .{ .nanoseconds = t + @as(i96, rtt) * 1_000_000 }) != null);
        t += 100_000_000;
    }
    // |20 − 20| = 0 inicia a média em 0; |40 − 20| = 20 entra com peso 1/4: 5 ms, não 20.
    try testing.expectEqual(@as(u32, 5), p.jitterMs());
}

test "proximaSequencia: a que o pedido seguinte usa, sem passar por 0" {
    var vazio: Io.Reader = .fixed("");
    var saida: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&saida);
    var tx: [32]u8 = undefined;
    var c: Canal = .{ .r = &vazio, .w = &w, .cc = .init(a.chave[0..32].*), .rx = &.{}, .tx = &tx, .mac_peer = a.mac_a, .versao = 8 };
    try testing.expectEqual(@as(u32, 1), c.proximaSequencia());
    try testing.expectEqual(c.proximaSequencia(), try c.pedirKeepalive());
    c.seq = std.math.maxInt(u32);
    try testing.expectEqual(@as(u32, 1), c.proximaSequencia());
}
