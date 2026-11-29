//! O ENET do caminho UDP direto (spec 04 §6 e §7): uma variante da geração antiga da ENet, com o
//! checksum próprio (`crc.zig`) sempre ligado no começo do cabeçalho. Leva os registros do canal
//! de peer, uma mensagem confiável no canal 0 por registro (§7.2).
//!
//! O conector (o iniciador) manda o CONNECT; o servidor (o aceitante) responde VERIFY_CONNECT
//! (§6.7). Depois, mensagens confiáveis e ordenadas no canal 0, com ACK por comando, retransmissão
//! fixa de 400 ms, janela de 256 números e fragmentação acima de MTU − 32 (§6.8 a §6.11).
//!
//! Uma tarefa (o pump) lê o socket, confirma, remonta, entrega e retransmite. Os adaptadores
//! `reader()` e `writer()` dão os registros como frames `u32be ‖ registro`, para o `peer.zig` rodar
//! igual ao TCP: o leitor põe o prefixo em cada mensagem entregue e o escritor tira o prefixo de
//! cada frame e o manda como uma mensagem.
const std = @import("std");
const Io = std.Io;
const crc = @import("crc.zig");

/// O cabeçalho do datagrama: checksum, peerID e sentTime; 6 bytes sem o sentTime (§6.2).
pub const tamanho_cabecalho = 8;
pub const tamanho_cabecalho_curto = 6;
/// O bit de `peerID` que diz que há sentTime.
pub const com_tempo: u16 = 0x8000;
/// O `peerID` "ainda não conhecido" (no fio, 0xFFFF com o bit de tempo).
pub const sem_id: u16 = 0x7FFF;
/// O ID que este lado anuncia no CONNECT e no VERIFY, e espera no cabeçalho (§6.6: 0).
pub const id_proprio: u16 = 0;
pub const canal_controle: u8 = 0xFF;
pub const canal_dados: u8 = 0;
/// O bit 7 do byte de comando: confiável, exige ACK (§6.4).
pub const bit_confiavel: u8 = 0x80;
pub const max_comandos = 32;
/// O MTU proposto e o mínimo (§6.7 e §9).
pub const mtu_padrao: u16 = 1400;
pub const mtu_minimo: u16 = 576;
/// Os valores fixos do CONNECT e do VERIFY (§6.6).
pub const janela_enet: u32 = 32768;
pub const num_canais: u32 = 1;
pub const throttle = [3]u32{ 5000, 2, 2 };
/// Envio: 256 números de sequência em voo; recepção: 512 de janela, 256 guardadas, 16 remontagens
/// de até 128 fragmentos; mensagem de até 65536 bytes (§6.9 a §6.11, todos [I]).
pub const janela_envio = 256;
pub const janela_recepcao = 512;
pub const max_guardadas = 256;
pub const max_remontagens = 16;
pub const max_fragmentos = 128;
pub const max_mensagem = 65536;
/// A parte fixa de um SEND_FRAGMENT; com o cabeçalho, os 32 bytes de `F = MTU − 32` (§6.11).
pub const tamanho_fragmento = 24;
/// O tamanho fixo de cada comando, com o cabeçalho de comando e sem os dados (§6.5).
pub const tamanhos = [12]u8{ 0, 8, 40, 36, 8, 4, 6, 8, 24, 8, 12, 16 };
/// O maior datagrama que este lado monta: o MTU proposto.
pub const max_datagrama = mtu_padrao;

pub const Tipo = enum(u8) {
    acknowledge = 1,
    connect = 2,
    verify_connect = 3,
    disconnect = 4,
    ping = 5,
    send_reliable = 6,
    send_unreliable = 7,
    send_fragment = 8,
    send_unsequenced = 9,
    bandwidth_limit = 10,
    throttle_configure = 11,
    _,
};

/// Prazos do canal, em ms (§6.9 e §6.12, todos [I]). Os testes encurtam.
pub const Prazos = struct {
    /// Retransmissão fixa, sem backoff.
    retransmissao_ms: i64 = 400,
    /// Transmissões de um comando antes de o canal cair, se o peer não estiver ativo.
    max_transmissoes: u32 = 20,
    /// "Peer ativo": mandou algo válido nesse intervalo.
    ativo_ms: i64 = 5000,
    /// Um comando pendente há esse tempo derruba o canal.
    limite_comando_ms: i64 = 35_000,
    /// Sem nenhum datagrama válido do peer nesse tempo, o canal cai.
    vida_ms: i64 = 35_000,
    /// Envio recusado por falta de buffer: vence de novo nesse tempo (§6.13).
    reenvio_cheio_ms: i64 = 10,
};

// --- Datagrama e comandos (§6.2 a §6.6) -----------------------------------------------------

pub const Cabecalho = struct {
    /// Os 15 bits de ID: o que o receptor atribuiu a quem manda.
    peer_id: u16,
    /// O relógio do remetente em ms, módulo 65536, se veio.
    tempo: ?u16,
};

pub const ErroDatagrama = error{
    /// Menos de 8 bytes: descarte em silêncio (§6.2).
    Curto,
    /// Checksum errado: descarte em silêncio.
    ChecksumErrado,
};

pub const ErroComando = error{
    /// Só o cabeçalho, sem comando (§6.2: de 1 a 32).
    SemComandos,
    /// Tipo 0 ou 12–15, ou bits 4–6 do byte de comando ligados.
    ComandoInvalido,
    /// A parte fixa não cabe no datagrama.
    ComandoTruncado,
    /// Os dados não cabem no datagrama.
    DadosTruncados,
    /// Bytes sobrando depois de 32 comandos.
    ComandosDemais,
    /// Comando confiável num datagrama sem sentTime [C].
    ConfiavelSemTempo,
};

/// Um comando já delimitado, sem semântica.
pub const Comando = struct {
    tipo: Tipo,
    confiavel: bool,
    canal: u8,
    seq: u16,
    /// A parte fixa, com o cabeçalho de comando (`tamanhos[tipo]` bytes).
    fixo: []const u8,
    /// Os dados depois da parte fixa (SEND_RELIABLE, SEND_FRAGMENT e os não usados 7 e 9).
    dados: []const u8,

    fn u16Em(c: Comando, off: usize) u16 {
        return std.mem.readInt(u16, c.fixo[off..][0..2], .big);
    }

    fn u32Em(c: Comando, off: usize) u32 {
        return std.mem.readInt(u32, c.fixo[off..][0..4], .big);
    }
};

/// Confere o tamanho mínimo e o checksum (com o campo zerado, §6.3) e separa o cabeçalho.
pub fn lerCabecalho(d: []const u8) ErroDatagrama!struct { Cabecalho, []const u8 } {
    if (d.len < tamanho_cabecalho) return error.Curto;
    var c: crc.Crc = .{};
    c.atualizar(&.{ 0, 0, 0, 0 });
    c.atualizar(d[4..]);
    if (c.final() != std.mem.readInt(u32, d[0..4], .big)) return error.ChecksumErrado;
    const pid = std.mem.readInt(u16, d[4..6], .big);
    if (pid & com_tempo != 0) return .{ .{ .peer_id = pid & sem_id, .tempo = std.mem.readInt(u16, d[6..8], .big) }, d[8..] };
    return .{ .{ .peer_id = pid, .tempo = null }, d[tamanho_cabecalho_curto..] };
}

/// Delimita todos os comandos do datagrama antes de tratar qualquer um (§6.5).
pub fn lerComandos(cab: Cabecalho, corpo: []const u8, out: *[max_comandos]Comando) ErroComando![]Comando {
    if (corpo.len == 0) return error.SemComandos;
    var resto = corpo;
    var n: usize = 0;
    while (resto.len > 0) : (n += 1) {
        if (n == max_comandos) return error.ComandosDemais;
        if (resto.len < 4) return error.ComandoTruncado;
        const b = resto[0];
        // O 0x40 (unsequenced) não é usado, e 0x30 não tem significado: recusados [leitura estrita].
        if (b & 0x70 != 0) return error.ComandoInvalido;
        const t = b & 0x0f;
        if (t == 0 or t >= tamanhos.len) return error.ComandoInvalido;
        const fixo = tamanhos[t];
        if (resto.len < fixo) return error.ComandoTruncado;
        const dl: usize = switch (t) {
            6 => std.mem.readInt(u16, resto[4..6], .big),
            7, 8, 9 => std.mem.readInt(u16, resto[6..8], .big),
            else => 0,
        };
        if (resto.len - fixo < dl) return error.DadosTruncados;
        const confiavel = b & bit_confiavel != 0;
        if (confiavel and cab.tempo == null) return error.ConfiavelSemTempo;
        out[n] = .{
            .tipo = @fromBackingInt(t),
            .confiavel = confiavel,
            .canal = resto[1],
            .seq = std.mem.readInt(u16, resto[2..4], .big),
            .fixo = resto[0..fixo],
            .dados = resto[fixo..][0..dl],
        };
        resto = resto[fixo + dl ..];
    }
    return out[0..n];
}

/// Monta um datagrama em `buf`: o cabeçalho (8 bytes com `tempo`, 6 sem) e os comandos, com o
/// checksum calculado sobre tudo com o campo zerado (§6.3).
pub fn montarDatagrama(buf: []u8, peer_id: u16, tempo: ?u16, comandos: []const u8) []u8 {
    const h: usize = if (tempo != null) tamanho_cabecalho else tamanho_cabecalho_curto;
    const d = buf[0 .. h + comandos.len];
    @memset(d[0..4], 0);
    std.mem.writeInt(u16, d[4..6], if (tempo != null) peer_id | com_tempo else peer_id, .big);
    if (tempo) |t| std.mem.writeInt(u16, d[6..8], t, .big);
    @memcpy(d[h..], comandos);
    std.mem.writeInt(u32, d[0..4], crc.checksum(d), .big);
    return d;
}

/// Os campos de CONNECT e VERIFY_CONNECT (§6.6).
pub const Parametros = struct {
    /// O ID que o outro lado põe no `peerID` dos datagramas para nós.
    peer_id: u16 = id_proprio,
    mtu: u16 = mtu_padrao,
    janela: u32 = janela_enet,
    canais: u32 = num_canais,
    banda_entrada: u32 = 0,
    banda_saida: u32 = 0,
    throttle: [3]u32 = throttle,

    fn escrever(p: Parametros, b: []u8) void {
        std.mem.writeInt(u16, b[4..6], p.peer_id, .big);
        std.mem.writeInt(u16, b[6..8], p.mtu, .big);
        std.mem.writeInt(u32, b[8..12], p.janela, .big);
        std.mem.writeInt(u32, b[12..16], p.canais, .big);
        std.mem.writeInt(u32, b[16..20], p.banda_entrada, .big);
        std.mem.writeInt(u32, b[20..24], p.banda_saida, .big);
        for (p.throttle, 0..) |v, i| std.mem.writeInt(u32, b[24 + 4 * i ..][0..4], v, .big);
    }

    fn ler(c: Comando) Parametros {
        return .{
            .peer_id = c.u16Em(4),
            .mtu = c.u16Em(6),
            .janela = c.u32Em(8),
            .canais = c.u32Em(12),
            .banda_entrada = c.u32Em(16),
            .banda_saida = c.u32Em(20),
            .throttle = .{ c.u32Em(24), c.u32Em(28), c.u32Em(32) },
        };
    }

    /// `channelCount = 1`, o throttle 5000/2/2 e o ID < 0x7FFF (§6.7).
    fn validos(p: Parametros) bool {
        return p.canais == num_canais and std.mem.eql(u32, &p.throttle, &throttle) and p.peer_id < sem_id;
    }
};

/// CONNECT (0x82, canal 0xFF, seq 1), 40 bytes.
pub fn montarConnect(p: Parametros, connect_id: u32) [40]u8 {
    var b: [40]u8 = undefined;
    b[0..4].* = .{ bit_confiavel | @backingInt(Tipo.connect), canal_controle, 0, 1 };
    p.escrever(&b);
    std.mem.writeInt(u32, b[36..40], connect_id, .big);
    return b;
}

/// VERIFY_CONNECT (0x83, canal 0xFF, seq 1), 36 bytes: o CONNECT sem o connectID.
pub fn montarVerify(p: Parametros) [36]u8 {
    var b: [36]u8 = undefined;
    b[0..4].* = .{ bit_confiavel | @backingInt(Tipo.verify_connect), canal_controle, 0, 1 };
    p.escrever(&b);
    return b;
}

/// ACK de (canal, seq), com o eco exato do sentTime do datagrama que trouxe o comando (§6.6).
/// O `reliableSequenceNumber` do próprio ACK vai 0, como nos clientes compatíveis.
pub fn montarAck(canal: u8, seq: u16, tempo_recebido: u16) [8]u8 {
    var b: [8]u8 = .{ @backingInt(Tipo.acknowledge), canal, 0, 0, 0, 0, 0, 0 };
    std.mem.writeInt(u16, b[4..6], seq, .big);
    std.mem.writeInt(u16, b[6..8], tempo_recebido, .big);
    return b;
}

/// SEND_RELIABLE (0x86, canal 0) com os dados.
pub fn montarConfiavel(buf: []u8, seq: u16, dados: []const u8) []u8 {
    const c = buf[0 .. tamanhos[6] + dados.len];
    c[0..4].* = .{ bit_confiavel | @backingInt(Tipo.send_reliable), canal_dados, 0, 0 };
    std.mem.writeInt(u16, c[2..4], seq, .big);
    std.mem.writeInt(u16, c[4..6], @intCast(dados.len), .big);
    @memcpy(c[6..], dados);
    return c;
}

/// Os campos de um SEND_FRAGMENT (§6.6).
pub const Fragmento = struct {
    seq: u16,
    inicio: u16,
    total_fragmentos: u32,
    numero: u32,
    total: u32,
    offset: u32,

    /// O fragmento `i` de uma mensagem de `total` bytes começando em `inicio`, com `f` bytes por
    /// fragmento (§6.11). Devolve também o tamanho dele.
    pub fn de(inicio: u16, total: u32, f: u32, i: u32) struct { Fragmento, u32 } {
        const n = (total + f - 1) / f;
        const off = i * f;
        return .{ .{ .seq = inicio +% @as(u16, @truncate(i)), .inicio = inicio, .total_fragmentos = n, .numero = i, .total = total, .offset = off }, @min(f, total - off) };
    }

    fn ler(c: Comando) Fragmento {
        return .{ .seq = c.seq, .inicio = c.u16Em(4), .total_fragmentos = c.u32Em(8), .numero = c.u32Em(12), .total = c.u32Em(16), .offset = c.u32Em(20) };
    }

    /// As validações do passo 2 de §6.11, com `tamanho` = dataLength.
    fn valido(f: Fragmento, tamanho: usize) bool {
        return f.total_fragmentos >= 1 and f.total_fragmentos <= max_fragmentos and
            f.numero < f.total_fragmentos and
            f.total >= 1 and f.total <= max_mensagem and
            f.offset <= f.total and tamanho <= f.total - f.offset and
            f.seq == f.inicio +% @as(u16, @truncate(f.numero));
    }
};

/// SEND_FRAGMENT (0x88, canal 0) com os dados.
pub fn montarFragmento(buf: []u8, f: Fragmento, dados: []const u8) []u8 {
    const c = buf[0 .. tamanho_fragmento + dados.len];
    c[0..2].* = .{ bit_confiavel | @backingInt(Tipo.send_fragment), canal_dados };
    std.mem.writeInt(u16, c[2..4], f.seq, .big);
    std.mem.writeInt(u16, c[4..6], f.inicio, .big);
    std.mem.writeInt(u16, c[6..8], @intCast(dados.len), .big);
    std.mem.writeInt(u32, c[8..12], f.total_fragmentos, .big);
    std.mem.writeInt(u32, c[12..16], f.numero, .big);
    std.mem.writeInt(u32, c[16..20], f.total, .big);
    std.mem.writeInt(u32, c[20..24], f.offset, .big);
    @memcpy(c[24..], dados);
    return c;
}

/// Quantos comandos uma mensagem de `len` bytes ocupa com este MTU (§6.11).
pub fn comandosPara(len: usize, mtu: u16) u32 {
    const f: usize = mtu - (tamanho_cabecalho + tamanho_fragmento);
    return if (len <= f) 1 else @intCast((len + f - 1) / f);
}

// --- O canal -------------------------------------------------------------------------------

pub const Papel = enum { conector, servidor };

pub const Estado = enum {
    /// Conector: esperando o VERIFY. Servidor: esperando o CONNECT.
    aguardando,
    /// Servidor: mandou o VERIFY e espera o ACK dele (já aceita dados).
    verificando,
    conectado,
    fechado,
};

/// Como o canal acabou: `normal` com o DISCONNECT do peer (o que já foi entregue ainda é lido);
/// `erro` em qualquer outro caso (o leitor volta com erro na hora).
pub const Fim = enum { nenhum, normal, erro };

pub const Opcoes = struct {
    prazos: Prazos = .{},
    /// Chamado pelo pump com cada datagrama de 7 bytes (punch) vindo do destino (spec 04 §5.3).
    ao_punch: ?*const fn (ctx: *anyopaque, dados: []const u8) void = null,
    ctx_punch: *anyopaque = undefined,
    /// Gancho de teste: devolve true para não mandar o datagrama (perda simulada).
    descartar: ?*const fn (ctx: *anyopaque, dados: []const u8) bool = null,
    ctx_descartar: *anyopaque = undefined,
};

/// Um comando confiável enviado e ainda sem ACK (§6.9).
const Pendente = struct {
    canal: u8,
    seq: u16,
    /// Os bytes do comando, sem o cabeçalho do datagrama.
    comando: []u8,
    entrada_ms: i64,
    ultima_ms: i64,
    transmissoes: u32,
};

/// Uma mensagem completa fora de ordem, esperando a vez (§6.10). Uma fragmentada ocupa a posição
/// `inicio` e avança `avanco` = número de fragmentos.
const Guardada = struct { inicio: u16, avanco: u16, dados: []u8 };

/// Uma mensagem fragmentada em remontagem (§6.11).
const Remontagem = struct {
    inicio: u16,
    total_fragmentos: u32,
    total: u32,
    buf: []u8,
    recebido: [max_fragmentos]bool = @splat(false),
    offsets: [max_fragmentos]u32 = undefined,
    tamanhos: [max_fragmentos]u32 = undefined,
    n: u32 = 0,
};

pub const ErroEnvio = error{ Fechado, MensagemInvalida, Canceled };

/// Um canal ENET com um endpoint. Fica no lugar (o pump e os adaptadores apontam para cá).
pub const Conexao = struct {
    io: Io,
    gpa: std.mem.Allocator,
    sock: Io.net.Socket,
    /// O endpoint escolhido, como o socket o endereça.
    destino: Io.net.IpAddress,
    papel: Papel,
    op: Opcoes,

    trava: Io.Mutex = .init,
    /// Avisa toda mudança: estado, mensagem entregue, janela aberta.
    mudou: Io.Condition = .init,
    estado: Estado = .aguardando,
    fim: Fim = .nenhum,
    /// Por que caiu (para o log de quem chama).
    motivo: ?anyerror = null,
    inicio_ms: i64,
    connect_id: u32,
    /// O ID que o outro lado anunciou: vai no `peerID` de tudo o que mandamos.
    peer_id: u16 = sem_id,
    connect_visto: bool = false,
    connect_id_remoto: u32 = 0,
    mtu: u16 = mtu_padrao,
    /// O último número usado no canal 0 (o primeiro comando de dados tem seq 1, §6.8).
    seq_dados: u16 = 0,
    pendentes: std.ArrayList(Pendente) = .empty,
    /// A última seq entregue em ordem (§6.10).
    entregue: u16 = 0,
    guardadas: std.ArrayList(Guardada) = .empty,
    remontagens: std.ArrayList(*Remontagem) = .empty,
    /// As mensagens entregues e ainda não lidas, na ordem.
    fila: std.ArrayList([]u8) = .empty,
    ultimo_rx_ms: i64,
    pump: ?Io.Future(Io.Cancelable!void) = null,

    leitor: Io.Reader,
    escritor: Io.Writer,
    /// A mensagem que o leitor está devolvendo, e quanto dela (com o prefixo) já saiu.
    atual: ?[]u8 = null,
    pos: usize = 0,
    buf_leitor: [4096]u8,
    buf_escritor: [4 + max_mensagem]u8,
    rx: [4096]u8,

    /// Prepara o canal sem o pump (os testes alimentam `processar` direto).
    pub fn preparar(c: *Conexao, io: Io, gpa: std.mem.Allocator, sock: Io.net.Socket, destino: Io.net.IpAddress, papel: Papel, op: Opcoes) void {
        const agora = agoraMs(io);
        var id: [4]u8 = undefined;
        io.random(&id);
        c.* = .{
            .io = io,
            .gpa = gpa,
            .sock = sock,
            .destino = destino,
            .papel = papel,
            .op = op,
            .inicio_ms = agora,
            .connect_id = std.mem.readInt(u32, &id, .big),
            .ultimo_rx_ms = agora,
            .leitor = .{ .vtable = &.{ .stream = lerStream }, .buffer = &c.buf_leitor, .seek = 0, .end = 0 },
            .escritor = .{ .vtable = &.{ .drain = escreverDrain, .flush = escreverFlush }, .buffer = &c.buf_escritor },
            .buf_leitor = undefined,
            .buf_escritor = undefined,
            .rx = undefined,
        };
    }

    /// Prepara e põe o pump para rodar; o conector já manda o CONNECT (§6.7). O socket continua de
    /// quem chama. Feche com `fechar`.
    pub fn iniciar(c: *Conexao, io: Io, gpa: std.mem.Allocator, sock: Io.net.Socket, destino: Io.net.IpAddress, papel: Papel, op: Opcoes) (Io.ConcurrentError || error{OutOfMemory})!void {
        c.preparar(io, gpa, sock, destino, papel, op);
        errdefer c.fechar();
        if (papel == .conector) {
            c.trava.lockUncancelable(io);
            defer c.trava.unlock(io);
            const pedido = montarConnect(.{ .peer_id = id_proprio, .mtu = mtu_padrao }, c.connect_id);
            try c.enfileirar(canal_controle, 1, &pedido);
        }
        c.pump = try io.concurrent(rodar, .{c});
    }

    /// Espera o canal ficar pronto até `limite`: o conector, CONNECTED; o servidor, o CONNECT
    /// recebido (§6.7: ele já aceita dados antes do ACK do VERIFY).
    pub fn esperar(c: *Conexao, limite: Io.Clock.Timestamp) error{ Timeout, Canceled, Fechado }!void {
        try c.trava.lock(c.io);
        defer c.trava.unlock(c.io);
        while (c.estado == .aguardando) try c.mudou.waitTimeout(c.io, &c.trava, .{ .deadline = limite });
        if (c.estado == .fechado) return error.Fechado;
    }

    pub fn reader(c: *Conexao) *Io.Reader {
        return &c.leitor;
    }

    pub fn writer(c: *Conexao) *Io.Writer {
        return &c.escritor;
    }

    /// Derruba o canal: leitor e escritor voltam com erro. Sem DISCONNECT no fio (§6.15).
    pub fn derrubar(c: *Conexao) void {
        c.trava.lockUncancelable(c.io);
        defer c.trava.unlock(c.io);
        c.cair(.erro, error.Derrubado);
    }

    /// Derruba, para o pump e devolve a memória. O socket é de quem chama.
    pub fn fechar(c: *Conexao) void {
        c.derrubar();
        if (c.pump) |*f| {
            f.cancel(c.io) catch {};
            c.pump = null;
        }
        // Pode ser chamado de novo: as listas voltam a vazias.
        for (c.pendentes.items) |p| c.gpa.free(p.comando);
        c.pendentes.deinit(c.gpa);
        c.pendentes = .empty;
        for (c.guardadas.items) |g| c.gpa.free(g.dados);
        c.guardadas.deinit(c.gpa);
        c.guardadas = .empty;
        for (c.remontagens.items) |r| {
            c.gpa.free(r.buf);
            c.gpa.destroy(r);
        }
        c.remontagens.deinit(c.gpa);
        c.remontagens = .empty;
        for (c.fila.items) |m| c.gpa.free(m);
        c.fila.deinit(c.gpa);
        c.fila = .empty;
        if (c.atual) |m| c.gpa.free(m);
        c.atual = null;
    }

    /// Com a trava: marca o fim (o primeiro motivo vale) e acorda todo mundo.
    fn cair(c: *Conexao, fim: Fim, motivo: anyerror) void {
        if (c.estado == .fechado) return;
        c.estado = .fechado;
        c.fim = fim;
        c.motivo = motivo;
        c.mudou.broadcast(c.io);
    }

    fn tempo(c: *const Conexao) u16 {
        return @truncate(@as(u64, @bitCast(agoraMs(c.io) - c.inicio_ms)));
    }

    // --- Envio ---------------------------------------------------------------------------

    /// Manda um comando num datagrama próprio, com o sentTime de agora.
    fn transmitir(c: *Conexao, comando: []const u8) Io.net.Socket.SendError!void {
        var buf: [tamanho_cabecalho + max_datagrama]u8 = undefined;
        const d = montarDatagrama(&buf, c.peer_id, c.tempo(), comando);
        if (c.op.descartar) |f| if (f(c.op.ctx_descartar, d)) return;
        try c.sock.send(c.io, &c.destino, d);
    }

    /// Com a trava: guarda um comando confiável na tabela de pendências e o manda já.
    fn enfileirar(c: *Conexao, canal: u8, seq: u16, comando: []const u8) error{OutOfMemory}!void {
        const copia = try c.gpa.dupe(u8, comando);
        errdefer c.gpa.free(copia);
        const agora = agoraMs(c.io);
        try c.pendentes.append(c.gpa, .{ .canal = canal, .seq = seq, .comando = copia, .entrada_ms = agora, .ultima_ms = agora, .transmissoes = 0 });
        c.enviarPendente(&c.pendentes.items[c.pendentes.items.len - 1], agora);
    }

    /// Uma transmissão de um pendente. Sem buffer no kernel não conta e vence de novo em 10 ms
    /// (§6.13); outro erro de socket derruba o canal.
    fn enviarPendente(c: *Conexao, p: *Pendente, agora: i64) void {
        c.transmitir(p.comando) catch |e| switch (e) {
            error.SystemResources => {
                p.ultima_ms = agora - c.op.prazos.retransmissao_ms + c.op.prazos.reenvio_cheio_ms;
                return;
            },
            error.Canceled => {
                // Quem foi cancelado vê o cancelamento no próximo ponto; a retransmissão cobre.
                c.io.recancel();
                return;
            },
            else => return c.cair(.erro, e),
        };
        p.transmissoes += 1;
        p.ultima_ms = agora;
    }

    /// ACK imediato, num datagrama próprio. Best effort (§6.13).
    fn confirmar(c: *Conexao, canal: u8, seq: u16, tempo_recebido: u16) void {
        const ack = montarAck(canal, seq, tempo_recebido);
        c.transmitir(&ack) catch |e| if (e == error.Canceled) c.io.recancel();
    }

    /// Os números do canal 0 em voo: do pendente mais antigo até o último usado (§6.9).
    fn emVoo(c: *const Conexao) u32 {
        for (c.pendentes.items) |p| if (p.canal == canal_dados) return @as(u32, c.seq_dados -% p.seq) + 1;
        return 0;
    }

    /// Manda uma mensagem (um registro) no canal 0: um SEND_RELIABLE, ou SEND_FRAGMENTs acima de
    /// `MTU − 32`. Com a janela cheia, espera abrir espaço: o registro já está cifrado, e descartá-lo
    /// dessincronizaria a cadeia CBC do peer (§7.3), então bloquear é a escolha segura [I].
    pub fn enviarMensagem(c: *Conexao, msg: []const u8) ErroEnvio!void {
        if (msg.len == 0 or msg.len > max_mensagem) return error.MensagemInvalida;
        c.trava.lockUncancelable(c.io);
        defer c.trava.unlock(c.io);
        var k: u32 = undefined;
        while (true) {
            if (c.estado == .fechado) return error.Fechado;
            k = comandosPara(msg.len, c.mtu);
            if (c.estado != .aguardando and c.emVoo() + k <= janela_envio) break;
            c.mudou.wait(c.io, &c.trava) catch {
                c.io.recancel();
                return error.Canceled;
            };
        }
        var buf: [max_datagrama]u8 = undefined;
        const inicio = c.seq_dados +% 1;
        c.seq_dados +%= @truncate(k);
        if (k == 1) {
            c.enfileirar(canal_dados, inicio, montarConfiavel(&buf, inicio, msg)) catch return c.falhaMemoria();
            return;
        }
        const f: u32 = c.mtu - (tamanho_cabecalho + tamanho_fragmento);
        for (0..k) |i| {
            const fr, const n = Fragmento.de(inicio, @intCast(msg.len), f, @intCast(i));
            const cmd = montarFragmento(&buf, fr, msg[fr.offset..][0..n]);
            c.enfileirar(canal_dados, fr.seq, cmd) catch return c.falhaMemoria();
            if (c.estado == .fechado) return error.Fechado;
        }
    }

    fn falhaMemoria(c: *Conexao) ErroEnvio {
        c.cair(.erro, error.OutOfMemory);
        return error.Fechado;
    }

    /// Com a trava: tira a pendência (canal, seq). ACK de chave desconhecida não faz nada.
    fn remover(c: *Conexao, canal: u8, seq: u16) bool {
        for (c.pendentes.items, 0..) |p, i| if (p.canal == canal and p.seq == seq) {
            c.gpa.free(p.comando);
            _ = c.pendentes.orderedRemove(i);
            c.mudou.broadcast(c.io);
            return true;
        };
        return false;
    }

    // --- Tempos (§6.9 e §6.12) -----------------------------------------------------------

    /// Com a trava: liveness, limites das pendências e retransmissões vencidas.
    fn verificarTempos(c: *Conexao) void {
        if (c.estado == .fechado) return;
        const agora = agoraMs(c.io);
        const pz = c.op.prazos;
        if (agora - c.ultimo_rx_ms > pz.vida_ms) return c.cair(.erro, error.PeerSilencioso);
        for (c.pendentes.items) |*p| {
            if (agora - p.ultima_ms < pz.retransmissao_ms) continue;
            if (agora - p.entrada_ms >= pz.limite_comando_ms) return c.cair(.erro, error.SemConfirmacao);
            if (p.transmissoes >= pz.max_transmissoes and agora - c.ultimo_rx_ms > pz.ativo_ms) return c.cair(.erro, error.SemConfirmacao);
            c.enviarPendente(p, agora);
            if (c.estado == .fechado) return;
        }
    }

    /// Com a trava: quanto o pump pode esperar no socket (até a próxima retransmissão). Sem nada
    /// pendente, um intervalo de retransmissão: um envio que chegue durante a espera não acorda o
    /// pump, e a primeira retransmissão dele não pode atrasar mais que isso.
    fn espera(c: *const Conexao) i64 {
        if (c.pendentes.items.len == 0) return c.op.prazos.retransmissao_ms;
        const agora = agoraMs(c.io);
        var e: i64 = 100;
        for (c.pendentes.items) |p| e = @min(e, p.ultima_ms + c.op.prazos.retransmissao_ms - agora);
        return @max(e, 0);
    }

    // --- O pump --------------------------------------------------------------------------

    fn rodar(c: *Conexao) Io.Cancelable!void {
        while (true) {
            var ms = blk: {
                c.trava.lockUncancelable(c.io);
                defer c.trava.unlock(c.io);
                if (c.estado == .fechado) return;
                break :blk c.espera();
            };
            // Lê tudo o que estiver na fila do socket (até 64) antes dos prazos (§6.12).
            for (0..64) |_| {
                const msg = c.sock.receiveTimeout(c.io, &c.rx, .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } }) catch |e| switch (e) {
                    error.Canceled => return error.Canceled,
                    error.Timeout => break,
                    // Um ICMP de um punch antigo não derruba o canal.
                    error.PortUnreachable, error.ConnectionResetByPeer => break,
                    else => {
                        c.trava.lockUncancelable(c.io);
                        defer c.trava.unlock(c.io);
                        c.cair(.erro, e);
                        return;
                    },
                };
                ms = 0;
                if (msg.flags.trunc) continue;
                const origem = normalizar(msg.from);
                if (!origem.eql(&normalizar(c.destino))) continue;
                if (msg.data.len == 7) {
                    if (c.op.ao_punch) |f| f(c.op.ctx_punch, msg.data);
                    continue;
                }
                c.trava.lockUncancelable(c.io);
                defer c.trava.unlock(c.io);
                c.processar(msg.data);
            }
            c.trava.lockUncancelable(c.io);
            defer c.trava.unlock(c.io);
            c.verificarTempos();
        }
    }

    // --- Recepção (§6.14) ----------------------------------------------------------------

    /// Com a trava: um datagrama do endpoint escolhido. Curto ou com checksum errado: descarta.
    /// `peerID` que não é o nosso (nem 0x7FFF no servidor): descarta. Malformado: derruba [I].
    pub fn processar(c: *Conexao, d: []const u8) void {
        if (c.estado == .fechado) return;
        const cab, const corpo = lerCabecalho(d) catch return;
        if (cab.peer_id != id_proprio and !(c.papel == .servidor and cab.peer_id == sem_id)) return;
        var buf: [max_comandos]Comando = undefined;
        const cmds = lerComandos(cab, corpo, &buf) catch |e| return c.cair(.erro, e);
        c.ultimo_rx_ms = agoraMs(c.io);
        for (cmds) |cmd| {
            c.tratar(cmd, cab.tempo) catch |e| return c.cair(.erro, e);
            if (c.estado == .fechado) return;
        }
    }

    fn tratar(c: *Conexao, cmd: Comando, tempo_rx: ?u16) !void {
        switch (cmd.tipo) {
            .acknowledge => {
                const seq = cmd.u16Em(4);
                if (c.remover(cmd.canal, seq) and c.papel == .servidor and cmd.canal == canal_controle and seq == 1 and c.estado == .verificando) {
                    c.estado = .conectado;
                    c.mudou.broadcast(c.io);
                }
                return;
            },
            .connect => try c.connect(cmd),
            .verify_connect => try c.verify(cmd),
            .disconnect => {
                if (cmd.canal != canal_controle) return error.CanalErrado;
                return c.cair(.normal, error.Desconectado);
            },
            .ping, .bandwidth_limit, .throttle_configure => {
                // Confirma e ignora; não são ordenados (§6.8).
                if (cmd.canal != canal_controle) return error.CanalErrado;
            },
            .send_reliable => {
                if (cmd.canal != canal_dados or !cmd.confiavel) return error.ComandoNaoUsado;
                // Uma mensagem vazia não é registro de peer (§6.11: 1 ≤ L) [leitura estrita].
                if (cmd.dados.len == 0) return error.MensagemVazia;
                // Antes do CONNECT o servidor não conhece o peer: sem ACK, o remetente repete.
                if (c.papel == .servidor and !c.connect_visto) return;
                if (!c.receberConfiavel(cmd.seq, cmd.dados)) return;
            },
            .send_fragment => {
                if (cmd.canal != canal_dados or !cmd.confiavel) return error.ComandoNaoUsado;
                if (c.papel == .servidor and !c.connect_visto) return;
                if (!try c.receberFragmento(cmd)) return;
            },
            .send_unreliable, .send_unsequenced => return error.ComandoNaoUsado,
            _ => return error.ComandoInvalido,
        }
        if (cmd.confiavel) c.confirmar(cmd.canal, cmd.seq, tempo_rx.?);
    }

    /// CONNECT no servidor (§6.7).
    fn connect(c: *Conexao, cmd: Comando) !void {
        if (c.papel != .servidor) return error.ConnectNoConector;
        if (!cmd.confiavel or cmd.canal != canal_controle or cmd.seq != 1) return error.ConnectInvalido;
        const p = Parametros.ler(cmd);
        if (!p.validos()) return error.ConnectInvalido;
        const id = cmd.u32Em(36);
        if (c.connect_visto) {
            // Repetido: só reconfirma; com outro ID ou outro connectID, é erro [I].
            if (p.peer_id != c.peer_id or id != c.connect_id_remoto) return error.ConnectDiferente;
            return;
        }
        c.connect_visto = true;
        c.peer_id = p.peer_id;
        c.connect_id_remoto = id;
        c.mtu = @min(mtu_padrao, @max(mtu_minimo, p.mtu));
        // O VERIFY sai antes do ACK do CONNECT, em datagramas separados.
        const v = montarVerify(.{ .peer_id = id_proprio, .mtu = c.mtu, .throttle = p.throttle });
        try c.enfileirar(canal_controle, 1, &v);
        if (c.estado == .aguardando) c.estado = .verificando;
        c.mudou.broadcast(c.io);
    }

    /// VERIFY_CONNECT no conector (§6.7).
    fn verify(c: *Conexao, cmd: Comando) !void {
        if (c.papel != .conector) return error.VerifyNoServidor;
        if (!cmd.confiavel or cmd.canal != canal_controle or cmd.seq != 1) return error.VerifyInvalido;
        const p = Parametros.ler(cmd);
        if (!p.validos()) return error.VerifyInvalido;
        // Repetido (o ACK anterior se perdeu): só reconfirma.
        if (c.estado != .aguardando) return;
        c.peer_id = p.peer_id;
        c.mtu = @min(c.mtu, @max(mtu_minimo, p.mtu));
        _ = c.remover(canal_controle, 1);
        c.estado = .conectado;
        c.mudou.broadcast(c.io);
    }

    fn temEspaco(c: *const Conexao) bool {
        return c.guardadas.items.len < max_guardadas and c.fila.items.len < max_guardadas;
    }

    fn guardada(c: *const Conexao, inicio: u16) bool {
        for (c.guardadas.items) |g| if (g.inicio == inicio) return true;
        return false;
    }

    /// Um SEND_RELIABLE (§6.10). Devolve se confirma.
    fn receberConfiavel(c: *Conexao, seq: u16, dados: []const u8) bool {
        const d = seq -% c.entregue;
        if (d == 0 or d > 0x8000) return true;
        if (d > janela_recepcao) return false;
        if (d != 1) {
            if (c.guardada(seq)) return true;
            if (!c.temEspaco()) return false;
        }
        const copia = c.gpa.dupe(u8, dados) catch return false;
        if (d == 1) {
            c.entregar(copia, 1) catch {
                c.gpa.free(copia);
                return false;
            };
            return true;
        }
        c.guardadas.append(c.gpa, .{ .inicio = seq, .avanco = 1, .dados = copia }) catch {
            c.gpa.free(copia);
            return false;
        };
        return true;
    }

    /// A mensagem da próxima posição: vai para a fila, `entregue` avança e as guardadas que vêm
    /// em seguida saem em cadeia. A fila fica com `msg`.
    fn entregar(c: *Conexao, msg: []u8, avanco: u16) error{OutOfMemory}!void {
        try c.fila.append(c.gpa, msg);
        c.entregue +%= avanco;
        cadeia: while (true) {
            for (c.guardadas.items, 0..) |g, i| if (g.inicio == c.entregue +% 1) {
                c.fila.append(c.gpa, g.dados) catch break :cadeia;
                c.entregue +%= g.avanco;
                _ = c.guardadas.swapRemove(i);
                continue :cadeia;
            };
            break;
        }
        // O que ficou para trás de `entregue` não sai mais (§6.11, passo 7).
        var i: usize = 0;
        while (i < c.guardadas.items.len) {
            const d = c.guardadas.items[i].inicio -% c.entregue;
            if (d == 0 or d > 0x8000) {
                c.gpa.free(c.guardadas.items[i].dados);
                _ = c.guardadas.swapRemove(i);
            } else i += 1;
        }
        i = 0;
        while (i < c.remontagens.items.len) {
            const r = c.remontagens.items[i];
            const d = r.inicio -% c.entregue;
            if (d == 0 or d > 0x8000) {
                c.gpa.free(r.buf);
                c.gpa.destroy(r);
                _ = c.remontagens.swapRemove(i);
            } else i += 1;
        }
        c.mudou.broadcast(c.io);
    }

    /// Um SEND_FRAGMENT (§6.11). Devolve se confirma; erro de protocolo derruba o canal.
    fn receberFragmento(c: *Conexao, cmd: Comando) error{ FragmentoInvalido, OutOfMemory }!bool {
        const f = Fragmento.ler(cmd);
        const d = f.inicio -% c.entregue;
        if (d == 0 or d > 0x8000 or c.guardada(f.inicio)) return true;
        if (!f.valido(cmd.dados.len)) return error.FragmentoInvalido;
        if (d > janela_recepcao) return false;
        const r = for (c.remontagens.items) |x| {
            if (x.inicio == f.inicio) break x;
        } else blk: {
            if (c.remontagens.items.len >= max_remontagens and d != 1) return false;
            const novo = c.gpa.create(Remontagem) catch return false;
            novo.* = .{ .inicio = f.inicio, .total_fragmentos = f.total_fragmentos, .total = f.total, .buf = c.gpa.alloc(u8, f.total) catch {
                c.gpa.destroy(novo);
                return false;
            } };
            c.remontagens.append(c.gpa, novo) catch {
                c.gpa.free(novo.buf);
                c.gpa.destroy(novo);
                return false;
            };
            break :blk novo;
        };
        if (r.total_fragmentos != f.total_fragmentos or r.total != f.total) return error.FragmentoInvalido;
        // Fragmento repetido não sobrescreve: é duplicata, confirma.
        if (r.recebido[f.numero]) return true;
        @memcpy(r.buf[f.offset..][0..cmd.dados.len], cmd.dados);
        r.recebido[f.numero] = true;
        r.offsets[f.numero] = f.offset;
        r.tamanhos[f.numero] = @intCast(cmd.dados.len);
        r.n += 1;
        if (r.n < r.total_fragmentos) return true;
        // Completa: na ordem dos índices, sem buraco nem sobreposição.
        var soma: u32 = 0;
        for (0..r.total_fragmentos) |i| {
            if (r.offsets[i] != soma) return error.FragmentoInvalido;
            soma += r.tamanhos[i];
        }
        if (soma != r.total) return error.FragmentoInvalido;
        const avanco: u16 = @intCast(r.total_fragmentos);
        if (d != 1 and !c.temEspaco()) {
            // Sem espaço: os fragmentos ficam e o último não é confirmado (passo 6).
            r.recebido[f.numero] = false;
            r.n -= 1;
            return false;
        }
        for (c.remontagens.items, 0..) |x, i| if (x == r) {
            _ = c.remontagens.swapRemove(i);
            break;
        };
        defer c.gpa.destroy(r);
        if (d == 1) {
            c.entregar(r.buf, avanco) catch {
                c.gpa.free(r.buf);
                return error.OutOfMemory;
            };
            return true;
        }
        c.guardadas.append(c.gpa, .{ .inicio = f.inicio, .avanco = avanco, .dados = r.buf }) catch {
            c.gpa.free(r.buf);
            return error.OutOfMemory;
        };
        return true;
    }

    // --- Os adaptadores ------------------------------------------------------------------

    /// A próxima mensagem entregue, esperando por ela. Com o canal derrubado, erro na hora; com o
    /// DISCONNECT do peer, o que já chegou ainda sai, e depois o fim.
    fn proximaMensagem(c: *Conexao) error{ ReadFailed, EndOfStream }!void {
        c.trava.lockUncancelable(c.io);
        defer c.trava.unlock(c.io);
        while (true) {
            if (c.fim == .erro) return error.ReadFailed;
            if (c.fila.items.len > 0) {
                c.atual = c.fila.orderedRemove(0);
                c.pos = 0;
                return;
            }
            if (c.estado == .fechado) return error.EndOfStream;
            c.mudou.wait(c.io, &c.trava) catch {
                c.io.recancel();
                return error.ReadFailed;
            };
        }
    }

    fn lerStream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const c: *Conexao = @alignCast(@fieldParentPtr("leitor", r));
        if (limit.toInt()) |l| if (l == 0) return 0;
        if (c.atual == null) try c.proximaMensagem();
        const msg = c.atual.?;
        var prefixo: [4]u8 = undefined;
        std.mem.writeInt(u32, &prefixo, @intCast(msg.len), .big);
        const total = 4 + msg.len;
        const n = limit.minInt(total - c.pos);
        var feito: usize = 0;
        while (feito < n) {
            const p = c.pos + feito;
            const pedaco = if (p < 4) prefixo[p..@min(4, p + n - feito)] else msg[p - 4 ..][0 .. n - feito];
            try w.writeAll(pedaco);
            feito += pedaco.len;
        }
        c.pos += n;
        if (c.pos == total) {
            c.gpa.free(msg);
            c.atual = null;
            c.pos = 0;
        }
        return n;
    }

    /// Manda os frames completos do buffer do escritor, um por mensagem, e compacta. Volta se
    /// mandou algum.
    fn enviarFrames(c: *Conexao) Io.Writer.Error!bool {
        const w = &c.escritor;
        var enviou = false;
        while (w.end >= 4) {
            const len = std.mem.readInt(u32, w.buffer[0..4], .big);
            if (len == 0 or len > max_mensagem) return error.WriteFailed;
            if (w.end < 4 + len) break;
            c.enviarMensagem(w.buffer[4..][0..len]) catch return error.WriteFailed;
            const resto = w.end - 4 - len;
            std.mem.copyForwards(u8, w.buffer[0..resto], w.buffer[4 + len .. w.end]);
            w.end = resto;
            enviou = true;
        }
        return enviou;
    }

    fn escreverDrain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const c: *Conexao = @alignCast(@fieldParentPtr("escritor", w));
        var enviou = try c.enviarFrames();
        var n: usize = 0;
        const cheio = blk: {
            for (data[0 .. data.len - 1]) |d| {
                const k = copiar(w, d);
                n += k;
                if (k < d.len) break :blk true;
            }
            const ult = data[data.len - 1];
            for (0..splat) |_| {
                const k = copiar(w, ult);
                n += k;
                if (k < ult.len) break :blk true;
            }
            break :blk false;
        };
        enviou = (try c.enviarFrames()) or enviou;
        // Um frame maior que o buffer não anda: erro em vez de laço.
        if (cheio and n == 0 and !enviou) return error.WriteFailed;
        return n;
    }

    fn escreverFlush(w: *Io.Writer) Io.Writer.Error!void {
        const c: *Conexao = @alignCast(@fieldParentPtr("escritor", w));
        _ = try c.enviarFrames();
        // O `peer.zig` só dá flush em fronteira de frame.
        if (w.end != 0) return error.WriteFailed;
    }
};

fn copiar(w: *Io.Writer, d: []const u8) usize {
    const k = @min(d.len, w.buffer.len - w.end);
    @memcpy(w.buffer[w.end..][0..k], d[0..k]);
    w.end += k;
    return k;
}

/// IPv4 mapeado em IPv6 vira IPv4; do IPv6 fica só o endereço, a porta e a interface (spec 04
/// §2). Toda comparação de endereços é feita depois disto.
pub fn normalizar(a: Io.net.IpAddress) Io.net.IpAddress {
    return switch (a) {
        .ip4 => a,
        .ip6 => |x| if (Io.net.Ip4Address.fromIp6(x)) |v4| .{ .ip4 = v4 } else .{ .ip6 = .{ .bytes = x.bytes, .port = x.port, .interface = x.interface } },
    };
}

/// Como um socket endereça `a`: num socket dual-stack (`v6`), o IPv4 vai mapeado; num socket só
/// IPv4, um IPv6 de verdade não tem como ir (`null`).
pub fn enderecar(v6: bool, a: Io.net.IpAddress) ?Io.net.IpAddress {
    const n = normalizar(a);
    return switch (n) {
        .ip4 => |x| if (v6) .{ .ip6 = .fromIp4(x) } else n,
        .ip6 => if (v6) n else null,
    };
}

fn agoraMs(io: Io) i64 {
    return Io.Timestamp.now(io, .awake).toMilliseconds();
}

// --- Testes (spec 04 §6) ------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

const connect_616 = hex("7539aab9ffff0007" ++ "82ff000100000578000080000000000100000000000000000000138800000002000000021f2e3d4c");
const verify_616 = hex("3776e54680000003" ++ "83ff000100000578000080000000000100000000000000000000138800000002" ++ "00000002");
const ack_connect_616 = hex("9866884a80000004" ++ "01ff000000010007");
const ack_verify_616 = hex("a95acadb80000012" ++ "01ff000000010003");
const dados_616 = hex("516d4cbc80000015" ++ "86000001001010111213141516171819" ++ "1a1b1c1d1e1f");
const ack_dados_616 = hex("3e82503380000016" ++ "0100000000010015");
const ack_curto_616 = hex("3ff247290000" ++ "0100000000010015");

test "§6.16: os datagramas de exemplo, byte a byte" {
    var b: [max_datagrama]u8 = undefined;
    try testing.expectEqualSlices(u8, &connect_616, montarDatagrama(&b, sem_id, 7, &montarConnect(.{}, 0x1f2e3d4c)));
    try testing.expectEqualSlices(u8, &verify_616, montarDatagrama(&b, 0, 3, &montarVerify(.{})));
    try testing.expectEqualSlices(u8, &ack_connect_616, montarDatagrama(&b, 0, 4, &montarAck(canal_controle, 1, 7)));
    try testing.expectEqualSlices(u8, &ack_verify_616, montarDatagrama(&b, 0, 0x12, &montarAck(canal_controle, 1, 3)));
    var cb: [64]u8 = undefined;
    try testing.expectEqualSlices(u8, &dados_616, montarDatagrama(&b, 0, 0x15, montarConfiavel(&cb, 1, &hex("101112131415161718191a1b1c1d1e1f"))));
    try testing.expectEqualSlices(u8, &ack_dados_616, montarDatagrama(&b, 0, 0x16, &montarAck(canal_dados, 1, 0x15)));
    try testing.expectEqualSlices(u8, &ack_curto_616, montarDatagrama(&b, 0, null, &montarAck(canal_dados, 1, 0x15)));

    // E de volta.
    var cmds: [max_comandos]Comando = undefined;
    const cab, const corpo = try lerCabecalho(&connect_616);
    try testing.expectEqual(Cabecalho{ .peer_id = sem_id, .tempo = 7 }, cab);
    const lc = try lerComandos(cab, corpo, &cmds);
    try testing.expectEqual(@as(usize, 1), lc.len);
    try testing.expectEqual(Tipo.connect, lc[0].tipo);
    try testing.expect(lc[0].confiavel and Parametros.ler(lc[0]).validos());
    try testing.expectEqual(@as(u32, 0x1f2e3d4c), lc[0].u32Em(36));
    const cab2, const corpo2 = try lerCabecalho(&ack_curto_616);
    try testing.expectEqual(Cabecalho{ .peer_id = 0, .tempo = null }, cab2);
    const la = try lerComandos(cab2, corpo2, &cmds);
    try testing.expectEqual(Tipo.acknowledge, la[0].tipo);
    try testing.expectEqual(@as(u16, 0x15), la[0].u16Em(6));
    const cab3, const corpo3 = try lerCabecalho(&dados_616);
    const ld = try lerComandos(cab3, corpo3, &cmds);
    try testing.expectEqualSlices(u8, &hex("101112131415161718191a1b1c1d1e1f"), ld[0].dados);
}

test "§6.11: os cabeçalhos de uma mensagem de 3000 bytes a partir de 0xFFFE" {
    const esperados = [_][24]u8{
        hex("8800fffefffe055800000003000000000000" ++ "0bb800000000"),
        hex("8800fffffffe055800000003000000010000" ++ "0bb800000558"),
        hex("88000000fffe010800000003000000020000" ++ "0bb800000ab0"),
    };
    const f: u32 = mtu_padrao - 32;
    try testing.expectEqual(@as(u32, 1368), f);
    try testing.expectEqual(@as(u32, 3), comandosPara(3000, mtu_padrao));
    var msg: [3000]u8 = undefined;
    for (&msg, 0..) |*x, i| x.* = @truncate(i);
    var b: [max_datagrama]u8 = undefined;
    var dg: [max_datagrama]u8 = undefined;
    const tamanhos_dg = [_]usize{ 1400, 1400, 296 };
    for (esperados, 0..) |e, i| {
        const fr, const n = Fragmento.de(0xfffe, 3000, f, @intCast(i));
        const cmd = montarFragmento(&b, fr, msg[fr.offset..][0..n]);
        try testing.expectEqualSlices(u8, &e, cmd[0..24]);
        try testing.expectEqual(tamanhos_dg[i], montarDatagrama(&dg, 0, 0, cmd).len);
        try testing.expect(fr.valido(n));
    }
}

test "datagramas malformados" {
    var b: [max_datagrama]u8 = undefined;
    var cmds: [max_comandos]Comando = undefined;
    // Curto e checksum errado.
    try testing.expectError(error.Curto, lerCabecalho(connect_616[0..7]));
    var errado = connect_616;
    errado[20] ^= 1;
    try testing.expectError(error.ChecksumErrado, lerCabecalho(&errado));
    // Sem comando, truncado, tipo inválido, bits reservados, dados que não cabem.
    const casos = [_]struct { []const u8, ?u16, ErroComando }{
        .{ "", 1, error.SemComandos },
        .{ &.{ 0x01, 0xff, 0 }, 1, error.ComandoTruncado },
        .{ &.{ 0x01, 0x00, 0, 0, 0, 1, 0, 1, 0x82, 0xff, 0, 1 }, 1, error.ComandoTruncado },
        .{ &.{ 0x00, 0xff, 0, 0 }, 1, error.ComandoInvalido },
        .{ &.{ 0x8c, 0xff, 0, 0 }, 1, error.ComandoInvalido },
        .{ &.{ 0xc6, 0x00, 0, 1, 0, 0 }, 1, error.ComandoInvalido },
        .{ &.{ 0x86, 0x00, 0, 1, 0, 5, 1, 2 }, 1, error.DadosTruncados },
        .{ &.{ 0x85, 0xff, 0, 2 }, null, error.ConfiavelSemTempo },
    };
    for (casos) |c| {
        const d = montarDatagrama(&b, 0, c[1], c[0]);
        const cab, const corpo = try lerCabecalho(d);
        try testing.expectError(c[2], lerComandos(cab, corpo, &cmds));
    }
    // 33 PINGs: um a mais que o limite.
    var muitos: [33 * 4]u8 = undefined;
    for (0..33) |i| muitos[i * 4 ..][0..4].* = .{ 0x85, 0xff, 0, @intCast(i) };
    const d = montarDatagrama(&b, 0, 1, &muitos);
    const cab, const corpo = try lerCabecalho(d);
    try testing.expectError(error.ComandosDemais, lerComandos(cab, corpo, &cmds));
    try testing.expectEqual(@as(usize, 32), (try lerComandos(cab, corpo[0 .. 32 * 4], &cmds)).len);
    // Fragmentos inválidos (§6.11, passo 2).
    const bom: Fragmento = .{ .seq = 5, .inicio = 4, .total_fragmentos = 3, .numero = 1, .total = 3000, .offset = 1368 };
    try testing.expect(bom.valido(1368));
    var f = bom;
    f.seq = 6;
    try testing.expect(!f.valido(1368));
    f = bom;
    f.total_fragmentos = 129;
    try testing.expect(!f.valido(1368));
    f = bom;
    f.numero = 3;
    try testing.expect(!f.valido(1368));
    f = bom;
    f.total = 65537;
    try testing.expect(!f.valido(1368));
    f = bom;
    f.offset = 3001;
    try testing.expect(!f.valido(0));
    try testing.expect(!bom.valido(3000 - 1368 + 1));
}

/// Um canal de teste sem pump: o que ele mandaria fica em `saida` (o gancho descarta tudo).
const Bancada = struct {
    sock: Io.net.Socket,
    c: Conexao,
    saida: std.ArrayList([]u8) = .empty,

    fn capturar(ctx: *anyopaque, d: []const u8) bool {
        const b: *Bancada = @ptrCast(@alignCast(ctx));
        b.saida.append(testing.allocator, testing.allocator.dupe(u8, d) catch return true) catch {};
        return true;
    }

    fn init(b: *Bancada, papel: Papel) !void {
        const io = testing.io;
        b.* = .{ .sock = try (Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram }), .c = undefined };
        b.c.preparar(io, testing.allocator, b.sock, .{ .ip4 = .loopback(9) }, papel, .{ .descartar = capturar, .ctx_descartar = b });
    }

    fn deinit(b: *Bancada) void {
        b.c.fechar();
        b.sock.close(testing.io);
        for (b.saida.items) |d| testing.allocator.free(d);
        b.saida.deinit(testing.allocator);
    }

    fn receber(b: *Bancada, comando: []const u8, tempo_dg: u16) void {
        var buf: [max_datagrama + 8]u8 = undefined;
        b.c.processar(montarDatagrama(&buf, id_proprio, tempo_dg, comando));
    }

    /// Os ACKs que saíram desde a última vez, como (canal, seq).
    fn acks(b: *Bancada, out: [][2]u16) [][2]u16 {
        var n: usize = 0;
        for (b.saida.items) |d| {
            var cmds: [max_comandos]Comando = undefined;
            const cab, const corpo = lerCabecalho(d) catch continue;
            for (lerComandos(cab, corpo, &cmds) catch continue) |c| if (c.tipo == .acknowledge) {
                out[n] = .{ c.canal, c.u16Em(4) };
                n += 1;
            };
            testing.allocator.free(d);
        }
        b.saida.clearRetainingCapacity();
        return out[0..n];
    }

    fn proxima(b: *Bancada) ?[]u8 {
        if (b.c.fila.items.len == 0) return null;
        return b.c.fila.orderedRemove(0);
    }
};

test "recepção: ordem, duplicata, janela e a volta em 0xFFFF" {
    var b: Bancada = undefined;
    try b.init(.conector);
    defer b.deinit();
    b.c.estado = .conectado;
    b.c.entregue = 0xfffd;
    var cb: [64]u8 = undefined;
    var ab: [8][2]u16 = undefined;
    // 0xFFFF chega antes de 0xFFFE: guardada; depois as duas saem, e 0x0000 em seguida.
    b.receber(montarConfiavel(&cb, 0xffff, "b"), 1);
    try testing.expectEqual(@as(?[]u8, null), b.proxima());
    b.receber(montarConfiavel(&cb, 0xfffe, "a"), 2);
    b.receber(montarConfiavel(&cb, 0x0000, "c"), 3);
    // Duplicata reconfirmada; fora da janela, sem ACK.
    b.receber(montarConfiavel(&cb, 0xfffe, "a"), 4);
    b.receber(montarConfiavel(&cb, 513, "x"), 5);
    try testing.expectEqualSlices([2]u16, &.{ .{ 0, 0xffff }, .{ 0, 0xfffe }, .{ 0, 0 }, .{ 0, 0xfffe } }, b.acks(&ab));
    for ([_][]const u8{ "a", "b", "c" }) |e| {
        const m = b.proxima().?;
        defer testing.allocator.free(m);
        try testing.expectEqualStrings(e, m);
    }
    try testing.expectEqual(@as(u16, 0), b.c.entregue);
    try testing.expectEqual(Estado.conectado, b.c.estado);
}

test "recepção: fragmentos fora de ordem com a volta, repetido e inválido" {
    var b: Bancada = undefined;
    try b.init(.conector);
    defer b.deinit();
    b.c.estado = .conectado;
    b.c.entregue = 0xfffd;
    var msg: [3000]u8 = undefined;
    for (&msg, 0..) |*x, i| x.* = @truncate(i * 7);
    const f: u32 = mtu_padrao - 32;
    var cb: [max_datagrama]u8 = undefined;
    var ab: [8][2]u16 = undefined;
    for ([_]u32{ 2, 0, 0, 1 }) |i| {
        const fr, const n = Fragmento.de(0xfffe, 3000, f, i);
        b.receber(montarFragmento(&cb, fr, msg[fr.offset..][0..n]), 9);
    }
    try testing.expectEqualSlices([2]u16, &.{ .{ 0, 0 }, .{ 0, 0xfffe }, .{ 0, 0xfffe }, .{ 0, 0xffff } }, b.acks(&ab));
    const m = b.proxima().?;
    defer testing.allocator.free(m);
    try testing.expectEqualSlices(u8, &msg, m);
    try testing.expectEqual(@as(u16, 0), b.c.entregue);
    // Um fragmento com seq que não é início + número derruba o canal.
    var fr, const n = Fragmento.de(1, 3000, f, 0);
    fr.seq = 7;
    b.receber(montarFragmento(&cb, fr, msg[0..n]), 10);
    try testing.expectEqual(Estado.fechado, b.c.estado);
}

test "servidor: CONNECT, VERIFY antes do ACK, repetido, ACK do VERIFY e um CONNECT diferente" {
    var b: Bancada = undefined;
    try b.init(.servidor);
    defer b.deinit();
    var buf: [max_datagrama]u8 = undefined;
    // O CONNECT chega com peerID 0x7FFF.
    b.c.processar(montarDatagrama(&buf, sem_id, 7, &montarConnect(.{ .peer_id = 3, .mtu = 1200 }, 0xabcdef01)));
    try testing.expectEqual(Estado.verificando, b.c.estado);
    try testing.expectEqual(@as(u16, 3), b.c.peer_id);
    try testing.expectEqual(@as(u16, 1200), b.c.mtu);
    try testing.expectEqual(@as(usize, 2), b.saida.items.len);
    // Primeiro o VERIFY (peerID 3 | 0x8000), depois o ACK com o eco de 7.
    var cmds: [max_comandos]Comando = undefined;
    const cab, const corpo = try lerCabecalho(b.saida.items[0]);
    try testing.expectEqual(@as(u16, 3), cab.peer_id);
    try testing.expectEqual(Tipo.verify_connect, (try lerComandos(cab, corpo, &cmds))[0].tipo);
    const cab2, const corpo2 = try lerCabecalho(b.saida.items[1]);
    const ack = (try lerComandos(cab2, corpo2, &cmds))[0];
    try testing.expectEqual(Tipo.acknowledge, ack.tipo);
    try testing.expectEqual(@as(u16, 7), ack.u16Em(6));
    var ab: [8][2]u16 = undefined;
    _ = b.acks(&ab);
    // Repetido: só o ACK.
    b.c.processar(montarDatagrama(&buf, sem_id, 8, &montarConnect(.{ .peer_id = 3, .mtu = 1200 }, 0xabcdef01)));
    try testing.expectEqualSlices([2]u16, &.{.{ 0xff, 1 }}, b.acks(&ab));
    // O ACK do VERIFY conclui o handshake do servidor.
    b.receber(&montarAck(canal_controle, 1, 0), 9);
    try testing.expectEqual(Estado.conectado, b.c.estado);
    try testing.expectEqual(@as(usize, 0), b.c.pendentes.items.len);
    // Um datagrama com outro peerID é descartado sem efeito.
    b.c.processar(montarDatagrama(&buf, 5, 10, &montarConnect(.{ .peer_id = 4 }, 1)));
    try testing.expectEqual(Estado.conectado, b.c.estado);
    // CONNECT com outro connectID é erro.
    b.c.processar(montarDatagrama(&buf, sem_id, 11, &montarConnect(.{ .peer_id = 3, .mtu = 1200 }, 2)));
    try testing.expectEqual(Estado.fechado, b.c.estado);
}

test "conector: VERIFY com throttle diferente derruba; CONNECT no conector também" {
    var b: Bancada = undefined;
    try b.init(.conector);
    defer b.deinit();
    b.receber(&montarVerify(.{ .throttle = .{ 5000, 2, 3 } }), 1);
    try testing.expectEqual(Estado.fechado, b.c.estado);
    var b2: Bancada = undefined;
    try b2.init(.conector);
    defer b2.deinit();
    b2.receber(&montarConnect(.{}, 1), 1);
    try testing.expectEqual(Estado.fechado, b2.c.estado);
    var b3: Bancada = undefined;
    try b3.init(.conector);
    defer b3.deinit();
    b3.receber(&montarVerify(.{ .peer_id = 0, .mtu = 900 }), 1);
    try testing.expectEqual(Estado.conectado, b3.c.estado);
    try testing.expectEqual(@as(u16, 900), b3.c.mtu);
}

/// Perda simulada: descarta um datagrama de cada `cada`.
const Perda = struct {
    cada: u32,
    n: std.atomic.Value(u32) = .init(0),

    fn descartar(ctx: *anyopaque, _: []const u8) bool {
        const p: *Perda = @ptrCast(@alignCast(ctx));
        return (p.n.fetchAdd(1, .monotonic) + 1) % p.cada == 0;
    }
};

const Par = struct {
    sa: Io.net.Socket,
    sb: Io.net.Socket,
    a: Conexao,
    b: Conexao,
};

const channel = @import("channel.zig");

fn corpoTeste(buf: *[8]u8, i: usize) []const u8 {
    return std.fmt.bufPrint(buf, "m{d:0>4}", .{i}) catch unreachable;
}

/// Manda `n` frames; o de índice 17 é `grande` (fragmentado).
fn escreverFrames(c: *Conexao, n: usize, grande: []const u8) !void {
    const w = c.writer();
    for (0..n) |i| {
        var b: [8]u8 = undefined;
        try channel.writeFrame(w, if (i == 17) grande else corpoTeste(&b, i));
        try w.flush();
    }
}

fn lerFrames(c: *Conexao, n: usize, grande: []const u8) !void {
    const buf = try testing.allocator.alloc(u8, max_mensagem);
    defer testing.allocator.free(buf);
    for (0..n) |i| {
        const f = try channel.readFrame(c.reader(), buf);
        var b: [8]u8 = undefined;
        try testing.expectEqualSlices(u8, if (i == 17) grande else corpoTeste(&b, i), f);
    }
}

test "ENET em loopback: handshake, mensagens nos dois sentidos com perda, uma fragmentada e o silêncio" {
    // A std do Zig 0.17 ainda não manda UDP (nem fecha um `accept` pendente) direito no
    // Windows: lá o larperd fica só no relay (larperd.zig, `so_relay`), e este caminho não roda.
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    const p = try testing.allocator.create(Par);
    defer testing.allocator.destroy(p);
    p.sa = try (Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram });
    defer p.sa.close(io);
    p.sb = try (Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram });
    defer p.sb.close(io);
    var perda_a: Perda = .{ .cada = 3 };
    var perda_b: Perda = .{ .cada = 4 };
    const pz: Prazos = .{ .vida_ms = 2000, .ativo_ms = 1000 };
    try p.b.iniciar(io, testing.allocator, p.sb, p.sa.address, .servidor, .{ .prazos = pz, .descartar = Perda.descartar, .ctx_descartar = &perda_b });
    defer p.b.fechar();
    try p.a.iniciar(io, testing.allocator, p.sa, p.sb.address, .conector, .{ .prazos = pz, .descartar = Perda.descartar, .ctx_descartar = &perda_a });
    defer p.a.fechar();
    const limite: Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromSeconds(5), .clock = .awake });
    try p.a.esperar(limite);
    try p.b.esperar(limite);

    // 40 frames em cada sentido, ao mesmo tempo; o 17 de cada lado tem 5000 bytes (4 fragmentos).
    var grande: [5000]u8 = undefined;
    for (&grande, 0..) |*x, i| x.* = @truncate(i *% 31);
    var ea = try io.concurrent(escreverFrames, .{ &p.a, 40, &grande });
    defer ea.cancel(io) catch {};
    var eb = try io.concurrent(escreverFrames, .{ &p.b, 40, &grande });
    defer eb.cancel(io) catch {};
    var la = try io.concurrent(lerFrames, .{ &p.a, 40, &grande });
    defer la.cancel(io) catch {};
    try lerFrames(&p.b, 40, &grande);
    try la.await(io);
    try ea.await(io);
    try eb.await(io);
    try testing.expect(perda_a.n.load(.monotonic) > 40 and perda_b.n.load(.monotonic) > 40);

    // B some sem avisar (sem DISCONNECT, §6.15): A percebe pelo silêncio e o leitor volta com erro.
    p.b.fechar();
    var buf: [64]u8 = undefined;
    const t0 = agoraMs(io);
    try testing.expectError(error.ReadFailed, channel.readFrame(p.a.reader(), &buf));
    try testing.expect(agoraMs(io) - t0 < 4000);
    try testing.expectEqual(Fim.erro, p.a.fim);
    // E o escritor também.
    try channel.writeFrame(p.a.writer(), "tarde demais");
    try testing.expectError(error.WriteFailed, p.a.writer().flush());
}
