//! A malha: os canais com os peers e o caminho de cada quadro entre eles e esta máquina.
//!
//! Este nó disca cada peer elegível pela sessão de propósito 5 no servidor dele (o iniciador) e
//! aceita as ofertas que chegam pela anexação (o aceitante). Em cada conexão intermediada, os
//! caminhos correm em paralelo, cada um quando os dados dele chegam (spec 03 §7): o TCP direto,
//! as duas tentativas UDP (S_L com os candidatos locais e S_M com o endpoint do UES; spec 04) e
//! o relay, que pareia cedo mas só autentica quando a regra de §7.4 libera. O primeiro caminho
//! que conclui o handshake de peer vence; os outros fecham. No modo só relay (§7.5), só o relay.
//!
//! Os quadros que saem da interface virtual vão ao peer certo (§9.5), pela fila de saída de
//! cada canal; os que chegam de um peer vão para a interface ou, sem ela, recebem a resposta
//! local (§9.4).
//!
//! Os peers das redes privadas são discados todos e têm vaga reservada; os que só dividem redes
//! públicas com este nó entram sob demanda (pacote local para o VIP, ping), pela oferta deles ou
//! até uma quota pequena por conta própria, ficam sob o escudo (quando ligado) e cedem o lugar
//! quando ficam sem tráfego.
const std = @import("std");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const controle = @import("controle.zig");
const sessao = @import("sessao.zig");
const rsa = @import("rsa.zig");
const relay = @import("relay.zig");
const peer = @import("peer.zig");
const broker = @import("broker.zig");
const tcpdireto = @import("tcpdireto.zig");
const udp = @import("udp.zig");
const ues = @import("ues.zig");
const ethernet = @import("ethernet.zig");
const anexacao = @import("anexacao.zig");
const qos = @import("qos.zig");
const transferencia = @import("transferencia.zig");
const log = std.log.scoped(.malha);

/// A porta de controle do servidor do peer (spec 03 §2.1).
pub const porta_controle = 17301;

// Prazos (spec 03 §7.2, §7.3, §7.4 e §8; spec 02 §8.7 e §8.8).
const prazo_conexao: Io.Duration = .fromSeconds(8);
const prazo_tentativa: Io.Duration = .fromSeconds(45);
const prazo_aceite: Io.Duration = .fromSeconds(40);
/// O aceitante desiste se nada (6, 7, 23, 29 ou conexão TCP) chegar em 15 s.
const prazo_abandono: Io.Duration = .fromSeconds(15);
/// A leitura da sessão de propósito 5: até 30 s, e no máximo 12 s depois do 23.
const janela_s5: Io.Duration = .fromSeconds(30);
const janela_apos_23: Io.Duration = .fromSeconds(12);
/// O aceitante pede o próprio ticket em 2 s, se o 23 ainda não chegou.
const espera_op22: Io.Duration = .fromSeconds(2);
/// A desvantagem do relay (§7.4), em ms: S + 4 s, T + 8 s, e T + 16 s com o peer já ouvido.
const relay_apos_s_ms = 4_000;
const relay_apos_t_ms = 8_000;
const relay_ouvido_ms = 16_000;
const intervalo_keepalive_ms = 15_000;
const silencio_max_ms = 65_000;
/// Uma escrita no transporte parada por mais que isto derruba o canal (§11 sugere 5 s; aqui com
/// folga para um relay lento; ESCOLHA).
const prazo_escrita_ms = 10_000;
/// Limites de concorrência e memória: numa rede pública com 200+ peers, aceitar ou discar
/// dezenas de handshakes 1536-bit SRP simultâneos explode CPU, threads e RAM. As discagens
/// deste nó nunca passam de `max_iniciando`, então sobram vagas de negociação para as ofertas,
/// que vêm antes de tudo (§7.7).
const max_ofertas = 4;
const max_iniciando = 4;
const max_negociacoes = 6;
/// Teto de canais abertos ao mesmo tempo (cada um custa duas tarefas e uns 230 KiB).
const max_elos = 64;
/// Quantos deles podem ser com peers só de redes públicas, sem demanda local: o resto fica
/// para os peers das redes privadas.
const max_elos_publicos = 24;
/// Quantos canais com peers só de redes públicas este nó abre por conta própria (os outros
/// abrem sob demanda ou pela oferta do peer).
const quota_publica_proativa = 8;
/// Um canal público sem quadro unicast há `ocioso_ms` cede o lugar a outro peer público; depois
/// de `ocioso_publico_max_ms`, fecha sozinho, e este nó só volta a discar aquele peer depois de
/// `pausa_ociosa_ms` (a oferta dele continua aceita).
const ocioso_ms = 60_000;
const ocioso_publico_max_ms = 10 * 60_000;
const pausa_ociosa_ms = 15 * 60_000;
/// Sem papéis no roster para decidir o tipo da rede, a que tem mais membros que isto conta como
/// pública (ver `tiposDeRede`).
const max_rede_privada_sem_papel = 24;
const validade_demanda_ms = 5 * 60 * 1000;
const max_alvos = 256;
/// Quantos elos um envio (um quadro de broadcast, a escolha de vaga) segura de uma vez.
const max_envio = 256;
/// A fila de saída de cada canal (§11: 64 quadros; cheia, descarta sem bloquear) e quantos
/// quadros vão num registro (§11: até 32).
const max_fila = 64;
const max_lote = 32;
/// As respostas de transferência que a fila de um elo segura.
const max_arq = 16;
/// Numa reconexão que prefere o direto, o relay só autentica quando os caminhos diretos acabam,
/// ou até isto depois do 23: abaixo dos 25 s que o respondedor espera o SH-1 no relay (§7.4).
const relay_preferindo_direto_ms = 20_000;
/// O backoff de §7.7 dobra até 2^3 (12 s de base); aqui, uma dobra a mais (24 s de base, no
/// máximo 72 s de espera) poupa CPU com peers que nunca respondem.
const max_expoente_backoff = 4;
/// As tentativas diretas que contam para o G de §7.4 ao mesmo tempo (4 trilhas, 8 conexões
/// aceitas, 2 UDP, com folga).
const max_ativas = 24;
/// A variante das regras de §9.6. A estrita só deixa passar IPv4 e ARP.
const variante: ethernet.Variante = .estrita;

/// Para onde vão os quadros dos peers que são para esta máquina: a interface virtual.
pub const Local = struct {
    ctx: *anyopaque,
    escrever: *const fn (ctx: *anyopaque, quadro: []const u8) void,
};

/// Por onde o canal passa: "Direto" (TCP ou UDP) ou "Relay" na janela.
pub const Rota = enum { relay, tcp, udp };

/// Um canal estabelecido com um peer, como a janela vê.
pub const Vinculo = struct {
    rid: u64,
    rtt_ms: u32,
    rota: Rota,
    /// Dos últimos 20 pings (keepalives medidos), os que ficaram sem resposta em 3 s, em por-mil
    /// (0..1000). Nos transportes confiáveis (TCP, relay, ENET) nada se perde no caminho: isto
    /// mede travamentos e atrasos longos do canal, não perda de pacotes IP.
    perda_pm: u16 = 0,
    /// Jitter em ms: média móvel da diferença entre RTTs seguidos.
    jitter_ms: u32 = 0,
    /// Servidor LAN de jogo detectado recentemente neste peer (ex.: Minecraft na porta 25565),
    /// e o nome que ele anuncia (o MOTD).
    lan_jogo_buf: [24]u8 = undefined,
    lan_jogo_len: u8 = 0,
    lan_porta: u16 = 0,
    lan_nome_buf: [48]u8 = undefined,
    lan_nome_len: u8 = 0,
    /// Bytes por segundo de quadros recebidos e enviados, no último segundo.
    rx_bps: u32 = 0,
    tx_bps: u32 = 0,
    /// Quando o canal abriu.
    desde_ms: i64 = 0,

    pub fn lanJogo(v: *const Vinculo) []const u8 {
        return v.lan_jogo_buf[0..v.lan_jogo_len];
    }

    pub fn lanNome(v: *const Vinculo) []const u8 {
        return v.lan_nome_buf[0..v.lan_nome_len];
    }
};

/// Um servidor LAN anunciado recentemente por um peer (expira em 30 s sem novos anúncios).
const LanAnuncio = struct {
    jogo_buf: [24]u8 = undefined,
    jogo_len: u8 = 0,
    porta: u16 = 0,
    nome_buf: [48]u8 = undefined,
    nome_len: u8 = 0,
    ate_ms: i64 = 0,
};

/// Um peer que dá para discar (§2.1), copiado do modelo. `privado`: divide com este nó alguma
/// rede privada. `preferir_direto`: a discagem pedida por `reconectar`.
const Alvo = struct { rid: u64, vip: [4]u8, servidor: [4]u8, privado: bool, preferir_direto: bool = false };

/// A sessão de propósito 5 do iniciador, que fica aberta enquanto o canal viver (spec 02 §8.7).
const Controle5 = struct {
    stream: Io.net.Stream,
    rb: [8192]u8,
    wb: [8192]u8,
    sr: Io.net.Stream.Reader,
    sw: Io.net.Stream.Writer,
    rx: [65536]u8,
    tx: [65536]u8,
    s: sessao.Sessao,
    /// Os ops 2, 28, 3 e 22 saem de tarefas diferentes; a leitura é de uma só.
    envio: Io.Mutex,

    fn enviar(c: *Controle5, io: Io, msg: []const u8) !void {
        try c.envio.lock(io);
        defer c.envio.unlock(io);
        try c.s.enviar(msg);
    }
};

/// Um caminho até o peer: o transporte e o canal de peer por cima dele. Fica no heap: o canal
/// aponta para os buffers e para o leitor e o escritor daqui.
/// Os buffers `rx`/`tx` (128 KiB) são alocados só quando o transporte conecta de fato e inicia o
/// handshake de peer, evitando centenas de KiB ociosos em tentativas UDP/TCP que não passam.
const Caminho = struct {
    meio: Meio,
    canal: peer.Canal,
    rx: ?[]u8 = null,
    tx: ?[]u8 = null,

    const Meio = union(Rota) {
        relay: relay.Conexao,
        tcp: tcpdireto.Conexao,
        udp: udp.Tentativa,
    };

    /// Um caminho com o meio ainda por abrir.
    fn novo(gpa: std.mem.Allocator, r: Rota) error{OutOfMemory}!*Caminho {
        const c = try gpa.create(Caminho);
        c.* = .{
            .meio = switch (r) {
                .relay => .{ .relay = undefined },
                .tcp => .{ .tcp = undefined },
                .udp => .{ .udp = undefined },
            },
            .canal = undefined,
        };
        return c;
    }

    /// Garante os buffers de 64 KiB antes de abrir/aceitar o canal de peer.
    fn prepararBuffers(c: *Caminho, gpa: std.mem.Allocator) error{OutOfMemory}!void {
        if (c.rx == null) c.rx = try gpa.alloc(u8, peer.max_registro + 64);
        if (c.tx == null) c.tx = try gpa.alloc(u8, peer.max_registro + 64);
    }

    fn rota(c: *const Caminho) Rota {
        return c.meio;
    }

    fn reader(c: *Caminho) *Io.Reader {
        return switch (c.meio) {
            .relay => |*x| x.reader(),
            .tcp => |*x| x.reader(),
            .udp => |*x| x.reader(),
        };
    }

    fn writer(c: *Caminho) *Io.Writer {
        return switch (c.meio) {
            .relay => |*x| x.writer(),
            .tcp => |*x| x.writer(),
            .udp => |*x| x.writer(),
        };
    }

    fn aplicarQos(c: *Caminho, ativo: bool) void {
        const handle: Io.net.Socket.Handle = switch (c.meio) {
            .relay => |*x| x.stream.socket.handle,
            .tcp => |*x| x.stream.socket.handle,
            .udp => |*x| x.sock.handle,
        };
        qos.aplicar(handle, ativo);
    }

    /// Fecha o transporte para os dois sentidos: quem estiver lendo ou escrevendo nele volta
    /// com erro, e o laço do elo faz a limpeza.
    fn derrubar(c: *Caminho, io: Io) void {
        switch (c.meio) {
            .relay => |*x| x.stream.shutdown(io, .both) catch {},
            .tcp => |*x| x.derrubar(io),
            .udp => |*x| x.derrubar(io),
        }
    }

    /// Fecha o meio já aberto (a memória é de quem chama).
    fn fechar(c: *Caminho, io: Io) void {
        switch (c.meio) {
            .relay => |*x| x.fechar(io),
            .tcp => |*x| x.fechar(io),
            .udp => |*x| x.fechar(io),
        }
    }

    /// Fecha e devolve a memória.
    fn liberar(c: *Caminho, io: Io, gpa: std.mem.Allocator) void {
        c.fechar(io);
        c.liberarBuffers(gpa);
        gpa.destroy(c);
    }

    fn liberarBuffers(c: *Caminho, gpa: std.mem.Allocator) void {
        if (c.rx) |b| {
            gpa.free(b);
            c.rx = null;
        }
        if (c.tx) |b| {
            gpa.free(b);
            c.tx = null;
        }
    }
};

/// A fila de saída de um elo (§11: 64 quadros; cheia, descarta o quadro sem bloquear). Quem
/// produz (a interface, as respostas locais, o anúncio) só copia o quadro e acorda o escritor; os
/// pedidos e as respostas de keepalive viram marcas. Só o escritor fala com o transporte: nem a
/// interface nem o leitor do canal ficam presos num peer que parou de ler.
const Fila = struct {
    trava: Io.Mutex = .init,
    tem: Io.Condition = .init,
    quadros: [max_fila][ethernet.tam_max_quadro]u8 = undefined,
    lens: [max_fila]u16 = undefined,
    /// O primeiro quadro ainda não escrito e quantos há. Os do lote em escrita só saem da conta
    /// quando ela termina, então ninguém escreve por cima deles.
    ini: usize = 0,
    n: usize = 0,
    /// Um keepalive a pedir (o laço da malha, o `pingar`) e a sequência a responder (a mais
    /// recente: o outro lado só mede uma de cada vez).
    pedir_ka: bool = false,
    responder_ka: ?u32 = null,
    /// Respostas curtas das transferências de arquivo (aceite, recusa, recibo), em ordem.
    arq: [max_arq]transferencia.Saida = undefined,
    arq_ini: usize = 0,
    arq_n: usize = 0,
};

/// Um canal com um peer. Fica no heap.
const Elo = struct {
    rid: u64,
    /// O MAC do S1/S2 e o VIP do roster: a origem de todo quadro que vem dele (§9.6).
    no: ethernet.No,
    cam: *Caminho,
    /// Só o socket da sessão de propósito 5 fica aberto enquanto o canal viver (spec 02 §8.7);
    /// o `Controle5` de ~148 KiB já é liberado logo após a negociação.
    s5_stream: ?Io.net.Stream = null,
    /// Serializa as escritas no transporte: o escritor e a transferência de arquivos.
    envio: Io.Mutex = .init,
    fila: Fila = .{},
    /// A tarefa que escreve o que a fila tem (`escritor`), cancelada no `encerrar`.
    escritor: ?Io.Future(Io.Cancelable!void) = null,
    /// Desde quando o escritor espera o transporte (0: não está escrevendo); o laço da malha
    /// derruba o canal depois de `prazo_escrita_ms`.
    escrevendo_desde_ms: std.atomic.Value(i64) = .init(0),
    /// A medição pelo keepalive. Trava própria, nunca presa durante uma escrita: o leitor que
    /// entrega a resposta não espera o transporte.
    ping_trava: Io.Mutex = .init,
    ping: peer.Ping = .{},
    desde_ms: i64 = 0,
    ultimo_rx_ms: std.atomic.Value(i64) = .init(0),
    /// O último quadro unicast entregue ou enviado, ou anúncio de servidor LAN (keepalives e o
    /// resto do broadcast não contam): o que decide se um canal público está ocioso.
    ultimo_dado_ms: std.atomic.Value(i64) = .init(0),
    ultimo_ka_ms: i64 = 0,
    rtt_ms: std.atomic.Value(u32) = .init(0),
    perda_pm: std.atomic.Value(u16) = .init(0),
    jitter_ms: std.atomic.Value(u32) = .init(0),
    /// Pedido explícito de reconexão (ex.: sair do Relay e tentar direto): zera backoff ao fechar.
    reconectar_logo: std.atomic.Value(bool) = .init(false),
    /// Se o peer divide só redes públicas com este nó: fica sob o escudo e pode ceder o lugar.
    so_publico: std.atomic.Value(bool) = .init(false),
    /// Já derrubado para ceder o lugar (ou por ociosidade): não conta mais na ocupação.
    fechando: std.atomic.Value(bool) = .init(false),
    /// Fechado por ficar sem tráfego: a próxima discagem deste nó espera `pausa_ociosa_ms`.
    ocioso: std.atomic.Value(bool) = .init(false),
    /// O canal saiu de uma discagem deste nó (o iniciador), e não de uma oferta.
    iniciado_aqui: bool = false,
    /// Os bytes de quadros que passaram, e a taxa do último segundo (o laço da malha mede).
    rx_bytes: std.atomic.Value(u64) = .init(0),
    tx_bytes: std.atomic.Value(u64) = .init(0),
    rx_antes: u64 = 0,
    tx_antes: u64 = 0,
    rx_bps: std.atomic.Value(u32) = .init(0),
    tx_bps: std.atomic.Value(u32) = .init(0),
    /// Quem está usando o elo fora da trava da malha (um envio, uma transferência): o `encerrar`
    /// espera chegar a zero antes de liberar a memória.
    refs: std.atomic.Value(u32) = .init(0),

    fn derrubar(e: *Elo, io: Io) void {
        e.cam.derrubar(io);
    }

    /// Põe o quadro na fila do escritor. Fila cheia, ou quadro fora de 14..1514 bytes: descarta.
    fn enviar(e: *Elo, io: Io, quadro: []const u8) void {
        if (quadro.len < peer.min_quadro or quadro.len > ethernet.tam_max_quadro) return;
        e.fila.trava.lockUncancelable(io);
        defer e.fila.trava.unlock(io);
        if (e.fila.n == max_fila) return;
        const i = (e.fila.ini + e.fila.n) % max_fila;
        @memcpy(e.fila.quadros[i][0..quadro.len], quadro);
        e.fila.lens[i] = @intCast(quadro.len);
        e.fila.n += 1;
        e.fila.tem.signal(io);
    }

    /// Pede um keepalive medido (§8.3 e §8.4) ao escritor.
    fn pedirKeepalive(e: *Elo, io: Io) void {
        e.fila.trava.lockUncancelable(io);
        defer e.fila.trava.unlock(io);
        e.fila.pedir_ka = true;
        e.fila.tem.signal(io);
    }

    /// A resposta ao keepalive `seq` do peer, que o escritor manda assim que puder.
    fn responderKeepalive(e: *Elo, io: Io, seq: u32) void {
        e.fila.trava.lockUncancelable(io);
        defer e.fila.trava.unlock(io);
        e.fila.responder_ka = seq;
        e.fila.tem.signal(io);
    }

    /// Uma resposta curta de transferência para o escritor mandar (cheia, descarta: o prazo do
    /// outro lado resolve).
    fn enviarArq(e: *Elo, io: Io, s: transferencia.Saida) void {
        if (s.len == 0) return;
        e.fila.trava.lockUncancelable(io);
        defer e.fila.trava.unlock(io);
        if (e.fila.arq_n == max_arq) return;
        e.fila.arq[(e.fila.arq_ini + e.fila.arq_n) % max_arq] = s;
        e.fila.arq_n += 1;
        e.fila.tem.signal(io);
    }

    /// A taxa desde a última medida (chamada a cada segundo, com a trava da malha).
    fn medir(e: *Elo) void {
        const rx = e.rx_bytes.load(.monotonic);
        const tx = e.tx_bytes.load(.monotonic);
        e.rx_bps.store(@intCast(@min(rx - e.rx_antes, std.math.maxInt(u32))), .monotonic);
        e.tx_bps.store(@intCast(@min(tx - e.tx_antes, std.math.maxInt(u32))), .monotonic);
        e.rx_antes = rx;
        e.tx_antes = tx;
    }
};

/// O estado das tentativas de discar um peer, para o backoff (§7.7).
const Tentativa = struct {
    andamento: bool = false,
    falhas: u32 = 0,
    proxima_ms: i64 = 0,
    /// A última discagem falhou (peer não respondeu nem pelo relay): tratado como offline
    /// até conectar, mandar oferta ou receber nova presença online do servidor.
    inalcancavel: bool = false,
    /// A próxima discagem deste nó segura o relay até os caminhos diretos acabarem (`reconectar`).
    preferir_direto: bool = false,
};

/// Um canal visto pela escolha de vaga.
const Ocupante = struct {
    /// O peer divide só redes públicas com este nó.
    publico: bool,
    /// Há demanda local por ele (pacote para o VIP, ping, reconexão).
    demandado: bool,
    /// Já está fechando: não ocupa mais nada.
    fechando: bool,
    ultimo_dado_ms: i64,
};

const Vaga = union(enum) {
    livre,
    /// Cabe derrubando este canal (o índice na lista).
    despejar: usize,
    cheia,
};

/// Se cabe mais um canal, e quem cede o lugar (§7.7: ofertas e peers privados antes dos
/// públicos). `prioritario`: o novo é de um peer de rede privada ou pedido sob demanda. Só os
/// canais públicos sem demanda cedem lugar, o com tráfego unicast mais antigo primeiro: a um
/// prioritário, sempre; a outro público, só se estiver ocioso há `ocioso_ms`.
fn vaga(ocupantes: []const Ocupante, prioritario: bool, agora: i64) Vaga {
    var total: usize = 0;
    var publicos: usize = 0;
    var vitima: ?usize = null;
    var vitima_dado: i64 = std.math.maxInt(i64);
    for (ocupantes, 0..) |o, i| {
        if (o.fechando) continue;
        total += 1;
        if (!o.publico or o.demandado) continue;
        publicos += 1;
        if (o.ultimo_dado_ms < vitima_dado) {
            vitima_dado = o.ultimo_dado_ms;
            vitima = i;
        }
    }
    if (total < max_elos and (prioritario or publicos < max_elos_publicos)) return .livre;
    const v = vitima orelse return .cheia;
    if (!prioritario and agora - vitima_dado < ocioso_ms) return .cheia;
    return .{ .despejar = v };
}

const Papel = enum { iniciador, aceitante };

/// Uma conexão intermediada em negociação (spec 03 §7.2 e §7.3): o que chegou do broker, as
/// tarefas de cada caminho e a corrida entre elas. Fica no heap, de quem disca ou aceita.
const Negociacao = struct {
    m: *Malha,
    papel: Papel,
    /// O RID do outro lado; o CID e o segredo, depois do 11.
    rid_outro: u64,
    oferta: broker.Oferta = undefined,
    vip: [4]u8,
    mac: ethernet.Mac,
    /// O endereço local da conexão de controle: os candidatos próprios (§4.1) e a exceção do
    /// loopback nos candidatos do outro lado (§4.2).
    rota: ?IpAddress = null,
    /// A sessão por onde mandar ao broker; sem ela, a anexação (o aceitante).
    s5: ?*Controle5 = null,
    preambulo: [tcpdireto.tamanho_preambulo]u8 = undefined,
    /// O nonce UDP do aceitante (spec 04 §4.5).
    nonce: u16 = 0,

    trava: Io.Mutex = .init,
    /// O peer divide com este nó alguma rede privada (conta na ocupação e na quota pública).
    privado: bool = false,
    /// Esta discagem segura o relay até os caminhos diretos acabarem (`reconectar`).
    preferir_direto: bool = false,
    /// O respondedor faz um handshake de peer por vez, em qualquer transporte (ESCOLHA, de
    /// §4.6 estendida): como o abridor só completa o que o respondedor está servindo, os dois
    /// escolhem o mesmo vencedor (§7.6, item 1).
    vez: Io.Mutex = .init,
    mudou: Io.Condition = .init,
    fim: Io.Event = .unset,
    grupo: Io.Group = .init,

    // O que chegou do broker (sob `trava`).
    sid: ?u32 = null,
    ues: controle.HostsUes = .{},
    tcp: ?controle.Candidatos = null,
    udp_local: ?CandidatosUdp = null,
    mapeado: ?Mapeado = null,
    relay: ?broker.Relay = null,
    /// T de §7.4: quando chegou o 23.
    t_ms: ?i64 = null,
    /// O iniciador parou de ler a sessão de propósito 5: o que não chegou não chega mais.
    janela_fechada: bool = false,
    /// O aceitante já recebeu algum 6/7/23/29 ou alguma conexão TCP (§7.3).
    sinal: bool = false,

    // A corrida (sob `trava`).
    vencedor: ?*Caminho = null,
    falha: ?anyerror = null,
    /// As tarefas de caminho vivas, e quantas delas são diretas (E de §7.4).
    caminhos: u32 = 0,
    diretas: u32 = 0,
    /// As tentativas diretas em andamento, cada uma com o seu "já ouvi o peer" (G de §7.4).
    ativas: [max_ativas]*const std.atomic.Value(bool) = undefined,
    n_ativas: usize = 0,
    /// S de §7.4: quando começou a tentativa direta mais recente.
    s_ms: ?i64 = null,

    const Tarefa = enum { leitor, caminho, direta };
    const CandidatosUdp = struct { candidatos: controle.Candidatos, nonce: ?u16 };
    const Mapeado = struct { endpoint: ?IpAddress, nonce: ?u16 };

    fn io(n: *const Negociacao) Io {
        return n.m.io;
    }

    fn acabou(n: *const Negociacao) bool {
        return n.vencedor != null or n.falha != null;
    }

    fn lado(n: *const Negociacao) peer.Lado {
        return .{ .rid_proprio = n.m.rid, .rid_outro = n.oferta.rid, .mac = n.mac, .senha = n.oferta.senha() };
    }

    fn rotaLoopback(n: *const Negociacao) bool {
        return if (n.rota) |r| controle.ehLoopback(r) else false;
    }

    /// Para tudo com `erro` (44, 16, a anexação caiu, desistência), se ainda não acabou.
    fn abortar(n: *Negociacao, erro: anyerror) void {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        if (n.acabou()) return;
        n.falha = erro;
        n.fim.set(n.io());
        n.mudou.broadcast(n.io());
    }

    /// Um caminho concluiu o handshake: fica com o canal se ninguém venceu antes (§7.1). Se
    /// voltar `false`, o caminho é de quem chamou, que o fecha.
    fn vencer(n: *Negociacao, c: *Caminho) bool {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        if (n.acabou()) return false;
        n.vencedor = c;
        n.fim.set(n.io());
        n.mudou.broadcast(n.io());
        return true;
    }

    /// Põe `f(args)` no grupo como uma tarefa do tipo `t`; ela chama `terminou(t)` ao sair. Se
    /// não deu para lançar, volta `false` e o que ia para a tarefa é de quem chamou.
    fn lancar(n: *Negociacao, t: Tarefa, comptime f: anytype, args: std.meta.ArgsTuple(@TypeOf(f))) bool {
        n.contar(t, 1);
        n.grupo.concurrent(n.io(), f, args) catch {
            n.terminou(t);
            return false;
        };
        return true;
    }

    fn contar(n: *Negociacao, t: Tarefa, comptime d: i2) void {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        switch (t) {
            .leitor => {},
            .caminho => n.caminhos = if (d > 0) n.caminhos + 1 else n.caminhos - 1,
            .direta => {
                n.caminhos = if (d > 0) n.caminhos + 1 else n.caminhos - 1;
                n.diretas = if (d > 0) n.diretas + 1 else n.diretas - 1;
            },
        }
        // Todos os caminhos terminaram sem vencedor: a tentativa falhou (§7.2).
        if (d < 0 and t != .leitor and n.caminhos == 0) n.fim.set(n.io());
        n.mudou.broadcast(n.io());
    }

    fn terminou(n: *Negociacao, t: Tarefa) void {
        n.contar(t, -1);
    }

    /// Uma tentativa direta começou (S de §7.4); `ouvido` vira o G dela.
    fn entrarDireta(n: *Negociacao, o: *const std.atomic.Value(bool)) void {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        n.s_ms = agoraMs(n.io());
        if (n.n_ativas < max_ativas) {
            n.ativas[n.n_ativas] = o;
            n.n_ativas += 1;
        }
        n.mudou.broadcast(n.io());
    }

    fn sairDireta(n: *Negociacao, o: *const std.atomic.Value(bool)) void {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        for (n.ativas[0..n.n_ativas], 0..) |a, i| if (a == o) {
            n.n_ativas -= 1;
            n.ativas[i] = n.ativas[n.n_ativas];
            break;
        };
        n.mudou.broadcast(n.io());
    }

    fn avisar(n: *Negociacao) void {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        n.mudou.broadcast(n.io());
    }

    /// G: alguma tentativa direta em andamento já ouviu o peer. Com a trava.
    fn ouvido(n: *const Negociacao) bool {
        for (n.ativas[0..n.n_ativas]) |a| if (a.load(.acquire)) return true;
        return false;
    }

    /// E: nenhum caminho direto restante. No iniciador, todas as tarefas diretas acabaram (cada
    /// uma só acaba depois de tentar, ou quando a janela fechou sem os dados dela); no aceitante,
    /// só no modo só relay. Com a trava.
    fn semDireto(n: *const Negociacao) bool {
        return switch (n.papel) {
            .iniciador => n.diretas == 0,
            .aceitante => n.m.so_relay,
        };
    }

    /// A regra de liberação do relay (§7.4), já pareado. Com a trava. Numa reconexão que prefere
    /// o direto, o relay só entra quando não sobra caminho direto (ou `relay_preferindo_direto_ms`
    /// depois de T, antes que o respondedor desista de esperar o SH-1 nele).
    fn relayLiberado(n: *const Negociacao, agora: i64) bool {
        const t = n.t_ms orelse return false;
        if (n.semDireto()) return true;
        if (n.preferir_direto) return agora >= t + relay_preferindo_direto_ms;
        if (n.ouvido()) return agora >= t + relay_ouvido_ms;
        const s = @max(n.s_ms orelse t, t);
        return agora >= @min(s + relay_apos_s_ms, t + relay_apos_t_ms);
    }

    /// Espera até `pronto(n)` (com a trava), a negociação acabar ou `limite`. Volta se ficou
    /// pronto, e nunca `true` depois do fim.
    fn esperar(n: *Negociacao, comptime pronto: fn (*const Negociacao) bool, limite: ?Io.Clock.Timestamp) Io.Cancelable!bool {
        try n.trava.lock(n.io());
        defer n.trava.unlock(n.io());
        while (true) {
            if (n.acabou()) return false;
            if (pronto(n)) return true;
            if (limite) |l| {
                n.mudou.waitTimeout(n.io(), &n.trava, .{ .deadline = l }) catch |e| switch (e) {
                    error.Timeout => return !n.acabou() and pronto(n),
                    error.Canceled => return error.Canceled,
                };
            } else try n.mudou.wait(n.io(), &n.trava);
        }
    }

    /// Manda uma mensagem ao broker: pela sessão de propósito 5 (iniciador) ou pela anexação.
    fn enviarBroker(n: *Negociacao, msg: []const u8) !void {
        if (n.s5) |s| return s.enviar(n.io(), msg);
        return n.m.enviarAnexacao(msg, false);
    }

    /// O `Controle5` vai ser liberado: ninguém mais o alcança pela negociação.
    fn soltarS5(n: *Negociacao) void {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        n.s5 = null;
    }

    /// Um evento lido da sessão de propósito 5. Volta T, quando é o primeiro 23.
    fn aplicar(n: *Negociacao, ev: broker.Evento) ?i64 {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        defer n.mudou.broadcast(n.io());
        switch (ev) {
            .login => |lc| {
                if (n.sid == null) n.sid = lc.id_servidor;
                if (n.ues.n == 0) n.ues = lc.ues;
            },
            .tcp => |c| if (n.tcp == null) {
                n.tcp = c;
            },
            // O servidor oficial manda 29 só com o CID: esse não ocupa o lugar de um com candidatos.
            .udp => |u| if (n.udp_local == null and (u.candidatos.n > 0 or u.nonce != null)) {
                n.udp_local = .{ .candidatos = u.candidatos, .nonce = u.nonce };
            },
            .mapeado => |mp| if (n.mapeado == null) {
                n.mapeado = .{ .endpoint = mp.endpoint, .nonce = mp.nonce };
            },
            .relay => |r| if (n.relay == null) {
                n.relay = r;
                n.t_ms = agoraMs(n.io());
                return n.t_ms;
            },
            .nada => {},
        }
        return null;
    }

    /// Uma mensagem do broker com o CID desta oferta, pela anexação (o aceitante).
    fn entregar(n: *Negociacao, msg: *const controle.DoServidor) void {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        defer n.mudou.broadcast(n.io());
        n.sinal = true;
        switch (msg.*) {
            .candidatos_tcp => |c| if (n.tcp == null) {
                n.tcp = c.candidatos;
            },
            .candidatos_udp => |c| if (n.udp_local == null) {
                n.udp_local = .{ .candidatos = c.candidatos, .nonce = c.nonce };
            },
            .endpoint_mapeado => |e| if (n.mapeado == null) {
                n.mapeado = .{ .endpoint = e.endpoint, .nonce = e.nonce };
            },
            .oferta_relay => |o| if (n.relay == null) {
                n.relay = .de(o);
                n.t_ms = agoraMs(n.io());
            },
            else => {},
        }
    }

    fn marcarSinal(n: *Negociacao) void {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        n.sinal = true;
    }

    /// Espera o fim da corrida até `limite`, cancela as tarefas que sobraram e devolve o
    /// vencedor. Sem vencedor, o erro da falha.
    fn concluir(n: *Negociacao, limite: Io.Clock.Timestamp) !*Caminho {
        var cancelado = false;
        n.fim.waitTimeout(n.io(), .{ .deadline = limite }) catch |e| switch (e) {
            error.Timeout => n.abortar(error.Timeout),
            error.Canceled => {
                cancelado = true;
                n.abortar(error.Canceled);
            },
        };
        const c = try n.encerrar();
        // Um vencedor que chegou junto com o cancelamento não vira elo: quem cancelou está
        // desligando a malha.
        if (cancelado) {
            c.liberar(n.io(), n.m.gpa);
            return error.Canceled;
        }
        return c;
    }

    /// Cancela as tarefas e devolve o vencedor, ou o erro.
    fn encerrar(n: *Negociacao) !*Caminho {
        n.abortar(error.SemCaminho);
        n.grupo.cancel(n.io());
        if (n.vencedor) |c| return c;
        return n.falha.?;
    }
};

pub const Malha = struct {
    io: Io,
    gpa: std.mem.Allocator,
    rid: u64,
    nome: []const u8,
    credencial: []const u8,
    chave: rsa.PublicKey,
    /// O roster, para saber quem é elegível. A trava é a da anexação.
    modelo: *anexacao.Modelo,
    modelo_trava: *Io.Mutex,
    /// A interface virtual; sem ela, o nó responde sozinho ARP e ping pelo próprio VIP. Com a
    /// malha rodando, troque por `definirLocal` (os leitores dos canais leem sob a `trava`).
    local: ?Local = null,
    /// Chamado (com `ctx`) quando um canal abre ou fecha.
    ao_mudar: ?*const fn (ctx: ?*anyopaque) void = null,
    /// Chamado (com `ctx`) quando um canal abre (`aberto`) ou fecha, com o transporte dele.
    ao_evento: ?*const fn (ctx: ?*anyopaque, rid: u64, aberto: bool, rota: Rota) void = null,
    /// Chamado (com `ctx`) quando uma transferência de arquivo pede atenção: uma oferta chegou,
    /// um arquivo foi recebido ou entregue, uma oferta foi recusada ou algo falhou.
    ao_transferencia: ?*const fn (ctx: ?*anyopaque, aviso: transferencia.Aviso) void = null,
    /// Pasta onde salvar arquivos recebidos de outros `larperRadmin`.
    pasta_recebidos: []const u8 = "",
    ctx: ?*anyopaque = null,
    /// Discar os peers (o aceitante funciona sempre).
    discar: bool = true,
    /// A porta de controle do servidor de cada peer (os testes mudam).
    porta: u16 = porta_controle,
    /// Modo só relay (spec 03 §7.5): sem TCP direto nem UDP, nos dois papéis.
    so_relay: bool = false,
    /// O UDP direto (spec 04), quando não é só relay.
    udp: bool = true,
    /// A faixa de portas dos hosts UES (os testes mudam).
    opcoes_ues: ues.Opcoes = .{},

    trava: Io.Mutex = .init,
    /// A sessão online (sob `trava`): sem ela, não se disca nem se aceita. Os envios por ela
    /// passam por `envio_anexacao`, que o `offline` também pega: depois dele, ninguém mais a usa.
    anexacao: ?*anexacao.Anexacao = null,
    envio_anexacao: Io.Mutex = .init,
    /// O endereço local da conexão de controle da anexação (spec 03 §4.1), se o daemon souber.
    rota_anexacao: ?IpAddress = null,
    /// O próprio nó: o MAC derivado do VIP e o VIP (sob `trava`).
    eu: ethernet.No = .{ .mac = @splat(0), .vip = @splat(0) },
    elos: std.ArrayList(*Elo) = .empty,
    /// As negociações em andamento, nos dois papéis.
    negs: std.ArrayList(*Negociacao) = .empty,
    tentativas: std.AutoHashMapUnmanaged(u64, Tentativa) = .empty,
    /// Peers pedidos sob demanda (pacote local para o VIP, ping, reconexão): RID -> expira_ms.
    demandas: std.AutoHashMapUnmanaged(u64, i64) = .empty,
    /// Última busca por VIP desconhecido/sem canal, para não travar a cada pacote de uma rajada.
    ultima_demanda_vip_ms: i64 = 0,
    /// Escudo para redes públicas: bloqueia o que peers só de redes públicas abrem nesta
    /// máquina, liberando as respostas dos fluxos locais e as portas configuradas.
    escudo_ativo: std.atomic.Value(bool) = .init(false),
    escudo_bloqueados: std.atomic.Value(u64) = .init(0),
    escudo_trava: Io.Mutex = .init,
    escudo: ethernet.Escudo = .{},
    /// Servidores LAN de jogos detectados recentemente por RID.
    lan_anuncios: std.AutoHashMapUnmanaged(u64, LanAnuncio) = .empty,
    /// Prioridade DSCP EF (QoS) aplicada nos sockets dos túneis.
    dscp: std.atomic.Value(bool) = .init(true),
    /// Redes pausadas localmente (NIDs ignorados em `tiposDeRede`).
    pausadas: [32][16]u8 = @splat(@splat(0)),
    n_pausadas: usize = 0,
    /// Redes que o daemon sabe que são privadas (entrou ou criou com senha).
    privadas: [64][16]u8 = @splat(@splat(0)),
    n_privadas: usize = 0,
    /// As transferências de arquivo (criada no primeiro uso) e a trava dela, que não segura
    /// nenhuma outra: os envios pelo canal acontecem depois de soltá-la.
    arq: ?transferencia.Mesa = null,
    arq_trava: Io.Mutex = .init,
    grupo: Io.Group = .init,

    pub fn definirDscp(m: *Malha, ativo: bool) void {
        m.dscp.store(ativo, .release);
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        for (m.elos.items) |e| e.cam.aplicarQos(ativo);
    }

    pub fn definirPausadas(m: *Malha, nids: []const [16]u8) void {
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        const n = @min(nids.len, m.pausadas.len);
        @memcpy(m.pausadas[0..n], nids[0..n]);
        m.n_pausadas = n;
    }

    /// As redes que este computador sabe que são privadas (entrou nelas ou as criou com senha).
    /// O snapshot do servidor não diz o tipo da rede (spec 02 §7.3); sem esta lista, a malha
    /// deduz pelos papéis (ver `tiposDeRede`). Os peers de uma rede privada ficam fora do
    /// escudo, são discados sempre e têm vaga reservada.
    pub fn definirPrivadas(m: *Malha, nids: []const [16]u8) void {
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        const n = @min(nids.len, m.privadas.len);
        @memcpy(m.privadas[0..n], nids[0..n]);
        m.n_privadas = n;
    }

    /// Troca a interface virtual (ou a tira, com `null`) com a malha já rodando.
    pub fn definirLocal(m: *Malha, l: ?Local) void {
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        m.local = l;
    }

    /// O que a leitura do modelo precisa da malha (as redes pausadas e as privadas, os RIDs
    /// pedidos), copiado sob a `trava`: ela e a do modelo nunca ficam presas juntas.
    fn leitura(m: *Malha, agora: i64) Leitura {
        var l: Leitura = .{};
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        l.n_pausadas = m.n_pausadas;
        @memcpy(l.pausadas_buf[0..l.n_pausadas], m.pausadas[0..l.n_pausadas]);
        l.n_privadas = m.n_privadas;
        @memcpy(l.privadas_buf[0..l.n_privadas], m.privadas[0..l.n_privadas]);
        var it = m.demandas.iterator();
        while (it.next()) |ent| if (agora < ent.value_ptr.* and l.n_demandados < l.demandados_buf.len) {
            l.demandados_buf[l.n_demandados] = ent.key_ptr.*;
            l.n_demandados += 1;
        };
        return l;
    }

    // --- Transferências de arquivo (`transferencia.zig`) -------------------------------------

    /// A mesa das transferências. Com a `arq_trava`.
    fn mesa(m: *Malha) *transferencia.Mesa {
        if (m.arq == null) m.arq = .init(m.io);
        return &m.arq.?;
    }

    /// As transferências, enviadas e recebidas: as em andamento e as que terminaram há pouco.
    pub fn transferencias(m: *Malha, out: []transferencia.Vista) []transferencia.Vista {
        m.arq_trava.lockUncancelable(m.io);
        defer m.arq_trava.unlock(m.io);
        const a = if (m.arq) |*a| a else return out[0..0];
        return a.listar(out);
    }

    /// Envia `caminho` a `rid` e só volta quando a transferência termina (rode numa tarefa
    /// própria): a oferta, a espera do aceite, os blocos pelo canal e a espera do recibo. Como
    /// terminou fica na lista de `transferencias`; o erro só diz que nem deu para oferecer.
    pub fn enviarArquivo(m: *Malha, rid: u64, caminho: []const u8) !void {
        const io = m.io;
        var f = try Io.Dir.cwd().openFile(io, caminho, .{});
        defer f.close(io);
        const st = try f.stat(io);
        if (st.kind != .file) return error.NaoEhArquivo;

        var ob: [transferencia.max_controle]u8 = undefined;
        const of = blk: {
            m.arq_trava.lockUncancelable(io);
            defer m.arq_trava.unlock(io);
            break :blk try m.mesa().oferecer(rid, std.fs.path.basename(caminho), st.size, agoraMs(io), &ob);
        };
        m.avisar();
        // Cancelada a tarefa no meio (o daemon parando), o outro lado fica sabendo.
        defer if (m.estadoEnvioArq(rid, of.id)) |est| {
            if (!transferencia.terminal(est)) m.falharEnvioArq(rid, of.id, .cancelou, true);
        };
        if (!m.escreverArq(rid, of.msg)) {
            m.falharEnvioArq(rid, of.id, .tunel, false);
            m.demandar(rid);
            return error.SemCanal;
        }
        // O aceite, a recusa ou o fim do prazo (que o `passo` da mesa vigia).
        while (true) {
            const est = m.estadoEnvioArq(rid, of.id) orelse return;
            if (est == .transferindo) break;
            if (est != .aguardando) return;
            try io.sleep(.fromMilliseconds(200), .awake);
        }

        const buf = try m.gpa.alloc(u8, transferencia.cabecalho_bloco + transferencia.max_bloco);
        defer m.gpa.free(buf);
        var crc: std.hash.Crc32 = .init();
        var off: u64 = 0;
        while (off < st.size) {
            if (m.estadoEnvioArq(rid, of.id) != .transferindo) return;
            const dados = buf[transferencia.cabecalho_bloco..];
            const lidos = f.readPositional(io, &.{dados}, off) catch 0;
            // O arquivo encolheu (ou cresceu: vai só o tamanho anunciado).
            const n: usize = @intCast(@min(lidos, st.size - off));
            if (n == 0) break;
            crc.update(dados[0..n]);
            if (!m.escreverArq(rid, transferencia.montarBloco(buf, of.id, off, n))) {
                m.falharEnvioArq(rid, of.id, .tunel, false);
                return;
            }
            off += n;
            m.progressoArq(rid, of.id, off);
        }
        if (off != st.size) return m.falharEnvioArq(rid, of.id, .dados, true);
        if (!m.fimEnviadoArq(rid, of.id)) return;
        var fb: [9]u8 = undefined;
        if (!m.escreverArq(rid, transferencia.montarFim(&fb, of.id, crc.final()))) {
            m.falharEnvioArq(rid, of.id, .tunel, false);
            return;
        }
        // O recibo (o prazo dele também é do `passo` da mesa).
        while (m.estadoEnvioArq(rid, of.id)) |est| {
            if (transferencia.terminal(est)) break;
            try io.sleep(.fromMilliseconds(200), .awake);
        }
    }

    /// Aceita a oferta `id` de `rid`: o arquivo vai para `pasta_recebidos` (criada se faltar).
    pub fn aceitarArquivo(m: *Malha, rid: u64, id: u32) !void {
        const caminho = if (m.pasta_recebidos.len > 0) m.pasta_recebidos else ".";
        const pasta = try Io.Dir.cwd().createDirPathOpen(m.io, caminho, .{});
        var s: transferencia.Saida = .{};
        const r = blk: {
            m.arq_trava.lockUncancelable(m.io);
            defer m.arq_trava.unlock(m.io);
            break :blk m.mesa().aceitar(rid, id, pasta, agoraMs(m.io), &s);
        };
        m.mandarArq(rid, s);
        m.avisar();
        return r;
    }

    /// Recusa uma oferta, ou cancela uma transferência em andamento (avisando o outro lado).
    pub fn cancelarArquivo(m: *Malha, rid: u64, id: u32, recebendo: bool) bool {
        var s: transferencia.Saida = .{};
        const ok = blk: {
            m.arq_trava.lockUncancelable(m.io);
            defer m.arq_trava.unlock(m.io);
            break :blk m.mesa().cancelar(rid, id, recebendo, agoraMs(m.io), &s);
        };
        m.mandarArq(rid, s);
        m.avisar();
        return ok;
    }

    /// Tira da lista uma transferência que já terminou.
    pub fn dispensarArquivo(m: *Malha, rid: u64, id: u32, recebendo: bool) void {
        {
            m.arq_trava.lockUncancelable(m.io);
            defer m.arq_trava.unlock(m.io);
            if (m.arq) |*a| a.dispensar(rid, id, recebendo);
        }
        m.avisar();
    }

    fn estadoEnvioArq(m: *Malha, rid: u64, id: u32) ?transferencia.Estado {
        m.arq_trava.lockUncancelable(m.io);
        defer m.arq_trava.unlock(m.io);
        return if (m.arq) |*a| a.estadoEnvio(rid, id) else null;
    }

    fn progressoArq(m: *Malha, rid: u64, id: u32, feitos: u64) void {
        m.arq_trava.lockUncancelable(m.io);
        defer m.arq_trava.unlock(m.io);
        m.mesa().progressoEnvio(rid, id, feitos, agoraMs(m.io));
    }

    fn fimEnviadoArq(m: *Malha, rid: u64, id: u32) bool {
        m.arq_trava.lockUncancelable(m.io);
        defer m.arq_trava.unlock(m.io);
        return m.mesa().fimEnviado(rid, id, agoraMs(m.io));
    }

    fn falharEnvioArq(m: *Malha, rid: u64, id: u32, motivo: transferencia.Motivo, avisar_peer: bool) void {
        var s: transferencia.Saida = .{};
        {
            m.arq_trava.lockUncancelable(m.io);
            defer m.arq_trava.unlock(m.io);
            m.mesa().falharEnvio(rid, id, motivo, agoraMs(m.io), if (avisar_peer) &s else null);
        }
        m.mandarArq(rid, s);
        m.avisar();
    }

    /// Uma resposta curta pela fila do escritor do elo de `rid` (sem elo, o prazo resolve).
    fn mandarArq(m: *Malha, rid: u64, s: transferencia.Saida) void {
        if (s.len == 0) return;
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        if (m.eloDe(rid)) |e| e.enviarArq(m.io, s);
    }

    /// Um registro de transferência (oferta, bloco, fim) direto no transporte do elo de `rid`,
    /// sob `envio`: a tarefa do envio espera o socket, e os quadros seguem enchendo a fila do
    /// escritor. Uma escrita parada aparece para o vigia quando o escritor esperar a vez.
    fn escreverArq(m: *Malha, rid: u64, msg: []const u8) bool {
        const io = m.io;
        const e = blk: {
            m.trava.lockUncancelable(io);
            defer m.trava.unlock(io);
            const e = m.eloDe(rid) orelse return false;
            _ = e.refs.fetchAdd(1, .acquire);
            break :blk e;
        };
        defer _ = e.refs.fetchSub(1, .release);
        e.envio.lockUncancelable(io);
        defer e.envio.unlock(io);
        e.cam.canal.enviarArquivo(msg) catch {
            e.derrubar(io);
            return false;
        };
        _ = e.tx_bytes.fetchAdd(msg.len, .monotonic);
        e.ultimo_dado_ms.store(agoraMs(io), .monotonic);
        return true;
    }

    /// Uma mensagem de transferência do peer do elo (na tarefa que lê o canal). Com o escudo
    /// ligado, a oferta de quem só divide redes públicas é recusada sem chegar à janela.
    fn receberArq(m: *Malha, e: *Elo, p: []const u8, agora: i64) void {
        if (m.escudo_ativo.load(.acquire) and e.so_publico.load(.monotonic)) {
            if (transferencia.recusarDireto(p, .recusou)) |s| return e.enviarArq(m.io, s);
        }
        var s: transferencia.Saida = .{};
        const aviso = blk: {
            m.arq_trava.lockUncancelable(m.io);
            defer m.arq_trava.unlock(m.io);
            break :blk m.mesa().receber(e.rid, p, agora, &s);
        };
        e.enviarArq(m.io, s);
        if (aviso) |a| {
            if (m.ao_transferencia) |f| f(m.ctx, a);
            m.avisar();
        }
    }

    pub fn deinit(m: *Malha) void {
        m.grupo.cancel(m.io);
        if (m.arq) |*a| a.deinit(agoraMs(m.io));
        m.elos.deinit(m.gpa);
        m.negs.deinit(m.gpa);
        m.tentativas.deinit(m.gpa);
        m.demandas.deinit(m.gpa);
        m.lan_anuncios.deinit(m.gpa);
    }

    /// Configura o escudo de redes públicas e a lista de portas de jogo liberadas.
    pub fn configurarEscudo(m: *Malha, ativo: bool, portas: []const u16) void {
        m.escudo_ativo.store(ativo, .release);
        m.escudo_trava.lockUncancelable(m.io);
        defer m.escudo_trava.unlock(m.io);
        m.escudo.configurar(portas);
    }

    pub fn bloqueadosEscudo(m: *const Malha) u64 {
        return m.escudo_bloqueados.load(.monotonic);
    }

    /// A sessão de anexação ficou online com o VIP `vip`.
    pub fn online(m: *Malha, a: *anexacao.Anexacao, vip: [4]u8) void {
        m.envio_anexacao.lockUncancelable(m.io);
        defer m.envio_anexacao.unlock(m.io);
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        m.anexacao = a;
        m.eu = .{ .mac = ethernet.macDoVip(vip), .vip = vip };
    }

    /// O endereço local do socket da anexação: os candidatos do aceitante saem dele (spec 03
    /// §4.1). Sem ele, a malha usa o do caminho até o servidor do iniciador.
    pub fn definirRota(m: *Malha, local: IpAddress) void {
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        m.rota_anexacao = local;
    }

    /// A anexação caiu: fecha os canais e as negociações (§7.7).
    pub fn offline(m: *Malha) void {
        m.envio_anexacao.lockUncancelable(m.io);
        defer m.envio_anexacao.unlock(m.io);
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        m.anexacao = null;
        m.rota_anexacao = null;
        m.tentativas.clearRetainingCapacity();
        for (m.elos.items) |e| e.derrubar(m.io);
        for (m.negs.items) |n| n.abortar(error.Offline);
    }

    /// O servidor anunciou mudança explícita de presença para `rid` (op 41): limpa a marca de
    /// inalcançável e, se ficou online, zera o backoff para discar de novo logo.
    pub fn presencaAtualizada(m: *Malha, rid: u64, on: bool) void {
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        if (m.tentativas.getPtr(rid)) |t| {
            t.inalcancavel = false;
            if (on) {
                t.falhas = 0;
                t.proxima_ms = 0;
            }
        }
    }

    /// Os RIDs cuja última discagem falhou e seguem sem canal: o daemon os mostra como offline
    /// mesmo que o servidor ainda os mantenha listados no roster (inclusive durante retentativas).
    pub fn inalcancaveis(m: *Malha, out: []u64) []u64 {
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        var n: usize = 0;
        var it = m.tentativas.iterator();
        while (it.next()) |ent| {
            if (n == out.len) break;
            const rid = ent.key_ptr.*;
            const t = ent.value_ptr.*;
            if (t.inalcancavel and m.eloDe(rid) == null) {
                out[n] = rid;
                n += 1;
            }
        }
        return out[0..n];
    }

    /// Marca `rid` como pedido sob demanda (prioridade de discagem e de vaga) e zera o backoff.
    pub fn demandar(m: *Malha, rid: u64) void {
        if (rid == 0 or rid == m.rid) return;
        const agora = agoraMs(m.io);
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        m.demandas.put(m.gpa, rid, agora + validade_demanda_ms) catch {};
        if (m.tentativas.getPtr(rid)) |t| t.proxima_ms = 0;
    }

    fn ehDemandado(m: *const Malha, rid: u64, agora: i64) bool {
        const ate = m.demandas.get(rid) orelse return false;
        return agora < ate;
    }

    /// Pede uma medida de latência do canal com `rid` agora, sem esperar o keepalive periódico,
    /// e volta `true` se há canal: o resultado chega em `vinculos` quando a resposta vier (se já
    /// há uma medição no prazo, vale a dela, sem outro keepalive). Sem canal, prioriza a abertura
    /// dele e volta `false`.
    pub fn pingar(m: *Malha, rid: u64) bool {
        m.trava.lockUncancelable(m.io);
        const e = m.eloDe(rid) orelse {
            m.trava.unlock(m.io);
            m.demandar(rid);
            return false;
        };
        e.pedirKeepalive(m.io);
        m.trava.unlock(m.io);
        return true;
    }

    /// Força uma nova negociação com `rid` (ex.: sair do relay): derruba o canal atual (se houver),
    /// zera o backoff e marca a próxima discagem deste nó para segurar o relay até os caminhos
    /// diretos acabarem (ou 20 s depois do 23). Não garante o direto: se o peer discar primeiro, a
    /// corrida é a de sempre, e sem caminho direto possível (NAT dos dois lados) o relay volta.
    /// Volta se havia canal.
    pub fn reconectar(m: *Malha, rid: u64) bool {
        if (rid == 0 or rid == m.rid) return false;
        const agora = agoraMs(m.io);
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        m.demandas.put(m.gpa, rid, agora + validade_demanda_ms) catch {};
        if (m.tentativas.getOrPut(m.gpa, rid)) |t| {
            if (!t.found_existing) t.value_ptr.* = .{};
            // O `andamento` de uma discagem que já esteja correndo fica como está.
            t.value_ptr.inalcancavel = false;
            t.value_ptr.falhas = 0;
            t.value_ptr.proxima_ms = 0;
            t.value_ptr.preferir_direto = true;
        } else |_| {}
        if (m.eloDe(rid)) |e| {
            e.reconectar_logo.store(true, .release);
            e.fechando.store(true, .release);
            e.derrubar(m.io);
            return true;
        }
        return false;
    }

    /// Os canais estabelecidos, com o RTT e a rota de cada um.
    pub fn vinculos(m: *Malha, out: []Vinculo) []Vinculo {
        const agora = agoraMs(m.io);
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        const n = @min(out.len, m.elos.items.len);
        for (m.elos.items[0..n], out[0..n]) |e, *v| {
            v.* = .{
                .rid = e.rid,
                .rtt_ms = e.rtt_ms.load(.monotonic),
                .rota = e.cam.rota(),
                .perda_pm = e.perda_pm.load(.monotonic),
                .jitter_ms = e.jitter_ms.load(.monotonic),
                .rx_bps = e.rx_bps.load(.monotonic),
                .tx_bps = e.tx_bps.load(.monotonic),
                .desde_ms = e.desde_ms,
            };
            if (m.lan_anuncios.get(e.rid)) |an| if (agora < an.ate_ms) {
                v.lan_jogo_buf = an.jogo_buf;
                v.lan_jogo_len = an.jogo_len;
                v.lan_porta = an.porta;
                v.lan_nome_buf = an.nome_buf;
                v.lan_nome_len = an.nome_len;
            };
        }
        return out[0..n];
    }

    /// O laço da malha, a cada segundo: keepalives e novas tentativas.
    pub fn rodar(m: *Malha) Io.Cancelable!void {
        while (true) {
            m.passo();
            // Com canais abertos, o tráfego muda a cada segundo: a janela vê de novo.
            if (m.temElos()) m.avisar();
            try m.io.sleep(.fromSeconds(1), .awake);
        }
    }

    fn temElos(m: *Malha) bool {
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        return m.elos.items.len > 0;
    }

    fn passo(m: *Malha) void {
        const agora = agoraMs(m.io);
        const l = m.leitura(agora);
        var pan: Panorama = .{};
        defer pan.deinit(m.gpa);
        var alvos_buf: [max_alvos]Alvo = undefined;
        const alvos = blk: {
            m.modelo_trava.lockUncancelable(m.io);
            defer m.modelo_trava.unlock(m.io);
            pan = .montar(m.gpa, m.modelo, m.rid, l.pausadas(), l.privadas());
            break :blk elegiveis(m.modelo, m.rid, &pan, l.demandados(), &alvos_buf);
        };
        {
            m.trava.lockUncancelable(m.io);
            defer m.trava.unlock(m.io);
            m.podar(&pan.presentes, agora);
            for (m.elos.items) |e| {
                e.medir();
                const publico = !pan.privados.contains(e.rid);
                e.so_publico.store(publico, .monotonic);
                // Peer que saiu da rede (ou ficou offline) perde o canal (§7.8, I4). O critério
                // é o mesmo do aceite (`membro`): o de discar exige também o servidor do peer.
                // O silêncio e a escrita parada não dependem de nenhum envio dar certo.
                if (!pan.presentes.contains(e.rid) or agora - e.ultimo_rx_ms.load(.monotonic) > silencio_max_ms) {
                    e.derrubar(m.io);
                    continue;
                }
                const escrevendo = e.escrevendo_desde_ms.load(.monotonic);
                if (escrevendo != 0 and agora - escrevendo > prazo_escrita_ms) {
                    log.warn("canal com {f}: a escrita está parada há {d} s; fechando", .{ fmtIp(e.no.vip), @divTrunc(agora - escrevendo, 1000) });
                    e.derrubar(m.io);
                    continue;
                }
                // Canal público sem tráfego: fecha, e libera a vaga para quem usar.
                if (publico and !e.fechando.load(.monotonic) and !m.ehDemandado(e.rid, agora) and
                    agora - e.ultimo_dado_ms.load(.monotonic) > ocioso_publico_max_ms)
                {
                    log.info("canal com {f} ocioso; fechando", .{fmtIp(e.no.vip)});
                    e.ocioso.store(true, .release);
                    e.fechando.store(true, .release);
                    e.derrubar(m.io);
                    continue;
                }
                // Os keepalives (§8.3): só uma marca para o escritor do elo.
                if (agora - e.ultimo_ka_ms >= intervalo_keepalive_ms) {
                    e.ultimo_ka_ms = agora;
                    e.pedirKeepalive(m.io);
                }
            }
        }
        m.discarAlvos(alvos, agora);

        var saidas: transferencia.Saidas = .{};
        {
            m.arq_trava.lockUncancelable(m.io);
            defer m.arq_trava.unlock(m.io);
            if (m.arq) |*a| a.passo(agora, &saidas);
        }
        for (saidas.itens[0..saidas.n]) |it| m.mandarArq(it.rid, it.saida);
    }

    /// Os mapas só crescem com o roster: sai o que venceu e o que não é mais de ninguém (até 64
    /// por mapa a cada passo). Com a trava.
    fn podar(m: *Malha, presentes: *const Conjunto, agora: i64) void {
        var fora: [64]u64 = undefined;
        var n: usize = 0;
        var id = m.demandas.iterator();
        while (id.next()) |ent| if (ent.value_ptr.* <= agora and n < fora.len) {
            fora[n] = ent.key_ptr.*;
            n += 1;
        };
        for (fora[0..n]) |rid| _ = m.demandas.remove(rid);
        n = 0;
        var il = m.lan_anuncios.iterator();
        while (il.next()) |ent| if (ent.value_ptr.ate_ms <= agora and n < fora.len) {
            fora[n] = ent.key_ptr.*;
            n += 1;
        };
        for (fora[0..n]) |rid| _ = m.lan_anuncios.remove(rid);
        // Uma tentativa sem discagem correndo, de quem nem está online numa rede comum: quando
        // ele voltar, começa do zero (a presença nova zeraria o backoff de qualquer jeito).
        n = 0;
        var it = m.tentativas.iterator();
        while (it.next()) |ent| if (n < fora.len) {
            const rid = ent.key_ptr.*;
            if (ent.value_ptr.andamento or presentes.contains(rid) or m.eloDe(rid) != null) continue;
            fora[n] = rid;
            n += 1;
        };
        for (fora[0..n]) |rid| _ = m.tentativas.remove(rid);
    }

    /// Os canais na ordem da lista, para `vaga`. Com a trava.
    fn ocupantes(m: *Malha, buf: []Ocupante, agora: i64) []Ocupante {
        const n = @min(buf.len, m.elos.items.len);
        for (m.elos.items[0..n], buf[0..n]) |e, *o| o.* = .{
            .publico = e.so_publico.load(.monotonic),
            .demandado = m.ehDemandado(e.rid, agora),
            .fechando = e.fechando.load(.monotonic),
            .ultimo_dado_ms = e.ultimo_dado_ms.load(.monotonic),
        };
        return buf[0..n];
    }

    /// As tentativas novas, para os peers elegíveis sem canal nem negociação, na ordem de
    /// `elegiveis`, enquanto houver vaga (`vaga`) e, para os peers só de redes públicas, dentro
    /// da `quota_publica_proativa`.
    /// Passada 0: peers ainda não falhos (ou demandados); passada 1: retentativas de inalcançáveis.
    fn discarAlvos(m: *Malha, alvos: []const Alvo, agora: i64) void {
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        if (m.anexacao == null or !m.discar) return;
        var em_curso: usize = 0;
        var discando_publicos: usize = 0;
        for (m.negs.items) |n| if (n.papel == .iniciador) {
            em_curso += 1;
            if (!n.privado and !m.ehDemandado(n.rid_outro, agora)) discando_publicos += 1;
        };
        var negs_total = m.negs.items.len;
        var oc_buf: [max_envio]Ocupante = undefined;
        const oc = m.ocupantes(&oc_buf, agora);
        var publicos: usize = 0;
        for (oc) |o| if (o.publico and !o.demandado and !o.fechando) {
            publicos += 1;
        };
        for (0..2) |passada| {
            for (alvos) |alvo| {
                if (em_curso >= max_iniciando or negs_total >= max_negociacoes) return;
                const demandado = m.ehDemandado(alvo.rid, agora);
                if (m.eloDe(alvo.rid) != null or m.ofertaDe(alvo.rid) != null) continue;
                const existente = m.tentativas.get(alvo.rid);
                const inalc = if (existente) |ex| ex.inalcancavel else false;
                if (passada == 0 and inalc and !demandado) continue;
                if (passada == 1 and (!inalc or demandado)) continue;
                const prioritario = alvo.privado or demandado;
                if (!prioritario and publicos + discando_publicos >= quota_publica_proativa) continue;
                if (vaga(oc, prioritario, agora) == .cheia) continue;
                const t = m.tentativas.getOrPut(m.gpa, alvo.rid) catch return;
                if (!t.found_existing) t.value_ptr.* = .{};
                if (t.value_ptr.andamento or agora < t.value_ptr.proxima_ms) continue;
                var a = alvo;
                a.preferir_direto = t.value_ptr.preferir_direto;
                t.value_ptr.preferir_direto = false;
                t.value_ptr.andamento = true;
                em_curso += 1;
                negs_total += 1;
                if (!prioritario) discando_publicos += 1;
                m.grupo.concurrent(m.io, iniciar, .{ m, a }) catch {
                    t.value_ptr.andamento = false;
                    t.value_ptr.preferir_direto = a.preferir_direto;
                    return;
                };
            }
        }
    }

    /// O VIP, o servidor e o tipo de `rid` no roster, se ele divide uma rede ativa com este nó.
    fn membro(m: *Malha, rid: u64) ?struct { vip: [4]u8, servidor: ?[4]u8, privado: bool } {
        const l = m.leitura(agoraMs(m.io));
        m.modelo_trava.lockUncancelable(m.io);
        defer m.modelo_trava.unlock(m.io);
        const md = m.modelo;
        var tipos = tiposDeRede(m.gpa, md, m.rid, l.pausadas(), l.privadas());
        defer tipos.deinit(m.gpa);
        var divide = false;
        var privado = false;
        for (md.associacoes.items) |as| {
            if (as.rid != rid or !aprovado(as.papel)) continue;
            const pv = tipos.get(as.nid) orelse continue;
            divide = true;
            privado = privado or pv;
        }
        if (!divide) return null;
        for (md.peers.items) |p| if (p.rid == rid) return .{ .vip = p.vip, .servidor = p.servidor, .privado = privado };
        return null;
    }

    fn eloDe(m: *Malha, rid: u64) ?*Elo {
        for (m.elos.items) |e| if (e.rid == rid) return e;
        return null;
    }

    fn ofertaDe(m: *Malha, rid: u64) ?*Negociacao {
        for (m.negs.items) |n| if (n.papel == .aceitante and n.rid_outro == rid) return n;
        return null;
    }

    // --- Quadros ----------------------------------------------------------------------------

    /// Um quadro que saiu da interface virtual: vai para os peers que a regra deixa (§9.5).
    /// Se for um pacote unicast/ARP para um VIP ainda sem canal, pede a conexão sob demanda.
    pub fn deLocal(m: *Malha, quadro: []const u8) void {
        const agora = agoraMs(m.io);
        // Os elos que recebem são segurados (`refs`) e o quadro só entra na fila de cada um, fora
        // da trava: um peer lento, ou um ENET sem janela, não para a interface nem a malha.
        var alvos: [max_envio]*Elo = undefined;
        var n: usize = 0;
        const destino = blk: {
            m.trava.lockUncancelable(m.io);
            defer m.trava.unlock(m.io);
            const d = ethernet.classificar(quadro, m.eu, variante);
            if (d == .descartar) return;
            for (m.elos.items) |e| if (n < alvos.len and d.aceita(e.no)) {
                _ = e.refs.fetchAdd(1, .acquire);
                alvos[n] = e;
                n += 1;
            };
            break :blk d;
        };
        // Com escudo ligado, anota os fluxos de saída antes de mandar: a resposta pode voltar logo.
        if (m.escudo_ativo.load(.acquire)) {
            m.escudo_trava.lockUncancelable(m.io);
            defer m.escudo_trava.unlock(m.io);
            m.escudo.saida(quadro, agora);
        }
        if (n == 0) {
            if (destino == .no) if (destino.no.vip) |vip| m.solicitarPorVip(vip);
            return;
        }
        const unicast = !ethernet.ehGrupo(ethernet.destino(quadro));
        for (alvos[0..n]) |e| {
            if (unicast) e.ultimo_dado_ms.store(agora, .monotonic);
            e.enviar(m.io, quadro);
            _ = e.refs.fetchSub(1, .release);
        }
    }

    /// Ao ver tráfego local para `vip` sem canal aberto, marca o peer sob demanda para que a
    /// malha disque logo (com limite de frequência para não travar em rajadas de ARP/SYN).
    fn solicitarPorVip(m: *Malha, vip: [4]u8) void {
        const agora = agoraMs(m.io);
        {
            m.trava.lockUncancelable(m.io);
            defer m.trava.unlock(m.io);
            if (agora - m.ultima_demanda_vip_ms < 250) return;
            m.ultima_demanda_vip_ms = agora;
        }
        const rid: u64 = blk: {
            m.modelo_trava.lockUncancelable(m.io);
            defer m.modelo_trava.unlock(m.io);
            for (m.modelo.peers.items) |p| if (p.rid != m.rid and std.mem.eql(u8, &p.vip, &vip)) break :blk p.rid;
            return;
        };
        m.demandar(rid);
    }

    /// O que a entrega de um registro de quadros lê da malha, copiado uma vez sob a trava.
    const Recepcao = struct { eu: ethernet.No, local: ?Local };

    fn recepcao(m: *Malha) Recepcao {
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        return .{ .eu = m.eu, .local = m.local };
    }

    /// Um quadro que chegou do peer de `e`. Volta se foi entregue (à interface, ou à resposta
    /// local sem ela).
    fn entregar(m: *Malha, e: *Elo, quadro: []const u8, r: Recepcao, agora: i64) bool {
        if (!ethernet.aceitaEntrada(quadro, e.no, r.eu, variante)) return false;
        // Escudo de redes públicas: bloqueia o que peers só de redes públicas abrem nesta
        // máquina (libera as respostas dos fluxos locais e as portas de jogo).
        if (m.escudo_ativo.load(.acquire) and e.so_publico.load(.monotonic)) {
            const passa = blk: {
                m.escudo_trava.lockUncancelable(m.io);
                defer m.escudo_trava.unlock(m.io);
                break :blk m.escudo.entrada(quadro, agora);
            };
            if (!passa) {
                _ = m.escudo_bloqueados.fetchAdd(1, .monotonic);
                return false;
            }
        }
        // Servidores LAN de jogo, só no que passou: o que o escudo barra o jogo também não vê. Um
        // peer anunciando servidor é uso do canal, mesmo em multicast: o canal não fica ocioso.
        if (ethernet.detectarServidorLan(quadro)) |srv| {
            e.ultimo_dado_ms.store(agora, .monotonic);
            m.registrarServidorLan(e.rid, srv, agora);
        }
        if (r.local) |l| {
            l.escrever(l.ctx, quadro);
            return true;
        }
        var out: [ethernet.tam_max_quadro]u8 = undefined;
        if (quadro.len > out.len) return false;
        if (ethernet.respostaLocal(quadro, r.eu, e.no, &out)) |resp| e.enviar(m.io, resp);
        return true;
    }

    fn registrarServidorLan(m: *Malha, rid: u64, srv: ethernet.ServidorLan, agora: i64) void {
        var an: LanAnuncio = .{ .porta = srv.porta, .ate_ms = agora + 30_000 };
        const n = @min(srv.jogo.len, an.jogo_buf.len);
        @memcpy(an.jogo_buf[0..n], srv.jogo[0..n]);
        an.jogo_len = @intCast(n);
        const nome = srv.nome();
        @memcpy(an.nome_buf[0..nome.len], nome);
        an.nome_len = @intCast(nome.len);
        var mudou = false;
        {
            m.trava.lockUncancelable(m.io);
            defer m.trava.unlock(m.io);
            if (m.lan_anuncios.getPtr(rid)) |velho| {
                if (velho.porta != an.porta or !std.mem.eql(u8, velho.jogo_buf[0..velho.jogo_len], an.jogo_buf[0..an.jogo_len]) or
                    !std.mem.eql(u8, velho.nome_buf[0..velho.nome_len], an.nome_buf[0..an.nome_len])) mudou = true;
                velho.* = an;
            } else {
                m.lan_anuncios.put(m.gpa, rid, an) catch return;
                mudou = true;
            }
        }
        if (mudou) m.avisar();
    }

    /// Lê o canal até ele fechar: quadros, keepalives e respostas (§8).
    /// Nada aqui espera pelo transporte de saída: a resposta ao keepalive e as respostas locais
    /// saem pela fila do escritor.
    fn servir(m: *Malha, e: *Elo) void {
        defer m.encerrar(e);
        while (true) {
            const msg = (e.cam.canal.receber() catch return) orelse return;
            const agora = agoraMs(m.io);
            e.ultimo_rx_ms.store(agora, .monotonic);
            switch (msg) {
                .quadros => |q0| {
                    const r = m.recepcao();
                    var q = q0;
                    var unicast = false;
                    while (q.next()) |quadro| {
                        _ = e.rx_bytes.fetchAdd(quadro.len, .monotonic);
                        if (m.entregar(e, quadro, r, agora) and !ethernet.ehGrupo(ethernet.destino(quadro))) unicast = true;
                    }
                    if (unicast) e.ultimo_dado_ms.store(agora, .monotonic);
                },
                .keepalive => |seq| e.responderKeepalive(m.io, seq),
                .resposta => |seq| {
                    const stats = blk: {
                        e.ping_trava.lockUncancelable(m.io);
                        defer e.ping_trava.unlock(m.io);
                        const r = e.ping.resposta(seq, .now(m.io, .awake));
                        break :blk .{ r, e.ping.perdaPorMil(), e.ping.jitterMs() };
                    };
                    e.perda_pm.store(stats[1], .monotonic);
                    e.jitter_ms.store(stats[2], .monotonic);
                    if (stats[0]) |x| {
                        e.rtt_ms.store(@intCast(@max(1, x.toMilliseconds())), .monotonic);
                    }
                },
                .arquivo => |payload| {
                    _ = e.rx_bytes.fetchAdd(payload.len, .monotonic);
                    e.ultimo_dado_ms.store(agora, .monotonic);
                    m.receberArq(e, payload, agora);
                },
                .desconhecido => {},
            }
        }
    }

    /// O escritor do elo: tira da fila e escreve no transporte, até `max_lote` quadros por
    /// registro (§8.2), com o keepalive marcado. É a única tarefa que espera pelo transporte,
    /// junto com a transferência de arquivos (as duas sob `envio`); uma escrita parada aparece
    /// em `escrevendo_desde_ms` para o laço da malha.
    fn escritor(m: *Malha, e: *Elo) Io.Cancelable!void {
        const io = m.io;
        var lote: [max_lote][]const u8 = undefined;
        while (true) {
            var k: usize = 0;
            var pedir = false;
            var responder: ?u32 = null;
            var arq: [max_arq]transferencia.Saida = undefined;
            var n_arq: usize = 0;
            {
                try e.fila.trava.lock(io);
                defer e.fila.trava.unlock(io);
                while (e.fila.n == 0 and !e.fila.pedir_ka and e.fila.responder_ka == null and e.fila.arq_n == 0)
                    try e.fila.tem.wait(io, &e.fila.trava);
                pedir = e.fila.pedir_ka;
                responder = e.fila.responder_ka;
                e.fila.pedir_ka = false;
                e.fila.responder_ka = null;
                while (e.fila.arq_n > 0) : (n_arq += 1) {
                    arq[n_arq] = e.fila.arq[e.fila.arq_ini];
                    e.fila.arq_ini = (e.fila.arq_ini + 1) % max_arq;
                    e.fila.arq_n -= 1;
                }
                var tam: usize = 2;
                while (k < e.fila.n and k < lote.len) : (k += 1) {
                    const i = (e.fila.ini + k) % max_fila;
                    const len = e.fila.lens[i];
                    if (tam + peer.cabecalho_quadro + len > peer.max_plaintext) break;
                    tam += peer.cabecalho_quadro + len;
                    lote[k] = e.fila.quadros[i][0..len];
                }
            }
            const ok = m.escreverLote(e, lote[0..k], pedir, responder, arq[0..n_arq]);
            {
                e.fila.trava.lockUncancelable(io);
                defer e.fila.trava.unlock(io);
                e.fila.ini = (e.fila.ini + k) % max_fila;
                e.fila.n -= k;
            }
            if (!ok) return e.derrubar(io);
        }
    }

    /// Uma volta do escritor: a resposta ao keepalive do peer, o pedido medido (só se não há
    /// medição no prazo: nada de keepalive sem medida), as respostas das transferências e os
    /// quadros.
    fn escreverLote(m: *Malha, e: *Elo, lote: []const []const u8, pedir: bool, responder: ?u32, arq: []const transferencia.Saida) bool {
        const io = m.io;
        // A espera pela trava conta: uma transferência de arquivo parada num socket cheio também
        // derruba o canal pelo prazo.
        e.escrevendo_desde_ms.store(agoraMs(io), .monotonic);
        defer e.escrevendo_desde_ms.store(0, .monotonic);
        e.envio.lockUncancelable(io);
        defer e.envio.unlock(io);
        const c = &e.cam.canal;
        if (responder) |seq| c.responderKeepalive(seq) catch return false;
        if (pedir) {
            const agora: Io.Timestamp = .now(io, .awake);
            const medir = blk: {
                e.ping_trava.lockUncancelable(io);
                defer e.ping_trava.unlock(io);
                if (e.ping.expirou(agora)) e.perda_pm.store(e.ping.perdaPorMil(), .monotonic);
                // A medição começa antes do envio: uma resposta rápida não chega antes dela.
                break :blk e.ping.iniciar(c.proximaSequencia(), agora);
            };
            if (medir) _ = c.pedirKeepalive() catch return false;
        }
        for (arq) |s| c.enviarArquivo(s.bytes()) catch return false;
        if (lote.len > 0) {
            c.enviarQuadros(lote) catch return false;
            var bytes: u64 = 0;
            for (lote) |q| bytes += q.len;
            _ = e.tx_bytes.fetchAdd(bytes, .monotonic);
        }
        return true;
    }

    // --- Canais ------------------------------------------------------------------------------

    /// Põe um canal recém-estabelecido na malha, anuncia o próprio VIP (§9.2) e o serve até
    /// fechar. Se já houver canal com o mesmo peer, o novo fecha. `e.so_publico` já vem certo:
    /// o escudo vale desde o primeiro quadro.
    fn estabelecer(m: *Malha, e: *Elo) void {
        const agora = agoraMs(m.io);
        e.desde_ms = agora;
        e.ultimo_rx_ms.store(agora, .monotonic);
        e.ultimo_dado_ms.store(agora, .monotonic);
        e.ultimo_ka_ms = agora;
        const eu = blk: {
            m.trava.lockUncancelable(m.io);
            defer m.trava.unlock(m.io);
            // Já há canal com ele: o outro, ao fechar, agenda a próxima tentativa.
            if (m.eloDe(e.rid) != null) {
                m.liberar(e);
                return;
            }
            // Sem anexação, ou sem memória: a tentativa acabou e precisa ser agendada de novo,
            // senão o peer fica marcado como "em andamento" para sempre.
            if (m.anexacao == null) {
                m.agendar(e.rid, null, e.iniciado_aqui);
                m.liberar(e);
                return;
            }
            // Sem vaga livre, um canal público cede o lugar (§7.7).
            const prioritario = !e.so_publico.load(.monotonic) or m.ehDemandado(e.rid, agora);
            var oc_buf: [max_envio]Ocupante = undefined;
            switch (vaga(m.ocupantes(&oc_buf, agora), prioritario, agora)) {
                .livre => {},
                .despejar => |i| {
                    const v = m.elos.items[i];
                    log.info("canal com {f} cede o lugar a {f}", .{ fmtIp(v.no.vip), fmtIp(e.no.vip) });
                    v.fechando.store(true, .release);
                    v.derrubar(m.io);
                },
                .cheia => {
                    m.agendar(e.rid, null, e.iniciado_aqui);
                    m.liberar(e);
                    return;
                },
            }
            m.elos.append(m.gpa, e) catch {
                m.agendar(e.rid, null, e.iniciado_aqui);
                m.liberar(e);
                return;
            };
            if (m.tentativas.getPtr(e.rid)) |t| {
                t.inalcancavel = false;
                t.falhas = 0;
                t.preferir_direto = false;
                if (e.iniciado_aqui) t.andamento = false;
            }
            break :blk m.eu;
        };
        // Sem o escritor, o canal não tem como mandar nada: cai já, e o `encerrar` agenda.
        e.escritor = m.io.concurrent(escritor, .{ m, e }) catch nulo: {
            log.warn("canal com {f}: sem tarefa para o escritor", .{fmtIp(e.no.vip)});
            e.derrubar(m.io);
            break :nulo null;
        };
        log.info("canal com {f} aberto {s} (RID {d})", .{ fmtIp(e.no.vip), nomeRota(e.cam.rota()), e.rid });
        e.cam.aplicarQos(m.dscp.load(.acquire));
        if (m.ao_evento) |f| f(m.ctx, e.rid, true, e.cam.rota());
        m.avisar();
        e.enviar(m.io, &ethernet.arpAnuncio(eu));
        m.servir(e);
    }

    /// Tira o elo da malha, fecha tudo e agenda a próxima tentativa com o peer (§7.7).
    fn encerrar(m: *Malha, e: *Elo) void {
        log.info("canal com {f} fechado depois de {d} s", .{ fmtIp(e.no.vip), @divTrunc(agoraMs(m.io) - e.desde_ms, 1000) });
        if (m.ao_evento) |f| f(m.ctx, e.rid, false, e.cam.rota());
        e.derrubar(m.io);
        var outro = false;
        {
            m.trava.lockUncancelable(m.io);
            defer m.trava.unlock(m.io);
            for (m.elos.items, 0..) |x, i| if (x == e) {
                _ = m.elos.swapRemove(i);
                break;
            };
            outro = m.eloDe(e.rid) != null;
            const agora = agoraMs(m.io);
            if (e.reconectar_logo.load(.acquire)) {
                // Reconexão manual: renegocia já no próximo segundo. O `andamento` de uma
                // discagem que esteja correndo, e o `preferir_direto`, ficam como estão.
                if (m.tentativas.getOrPut(m.gpa, e.rid)) |t| {
                    if (!t.found_existing) t.value_ptr.* = .{};
                    t.value_ptr.falhas = 0;
                    t.value_ptr.proxima_ms = 0;
                    t.value_ptr.inalcancavel = false;
                } else |_| {}
            } else if (e.ocioso.load(.acquire)) {
                // Fechado por falta de uso: este nó não volta a discar tão cedo.
                if (m.tentativas.getOrPut(m.gpa, e.rid)) |t| {
                    if (!t.found_existing) t.value_ptr.* = .{};
                    t.value_ptr.falhas = 0;
                    t.value_ptr.proxima_ms = agora + pausa_ociosa_ms;
                } else |_| {}
            } else {
                // Um canal que durou 60 s ou mais zera a contagem de falhas.
                const durou = agora - e.desde_ms >= 60_000;
                m.agendar(e.rid, if (durou) 1 else null, false);
            }
        }
        if (!outro) {
            m.arq_trava.lockUncancelable(m.io);
            defer m.arq_trava.unlock(m.io);
            if (m.arq) |*a| a.tunelCaiu(e.rid, agoraMs(m.io));
        }
        // O escritor e quem ainda segura o elo (fora da trava) veem o transporte derrubado e
        // largam. Protegido do cancelamento: senão, com um pendente, o sleep voltaria na hora e o
        // laço giraria quente.
        const protecao = m.io.swapCancelProtection(.blocked);
        defer _ = m.io.swapCancelProtection(protecao);
        if (e.escritor) |*f| f.cancel(m.io) catch {};
        while (e.refs.load(.acquire) != 0) m.io.sleep(.fromMilliseconds(1), .awake) catch {};
        m.liberar(e);
        m.avisar();
    }

    /// A próxima tentativa com `rid`: na k-ésima falha seguida, sorteada entre base e 3·base, com
    /// base = 1,5 s · 2^min(k−1, `max_expoente_backoff`) (§7.7). `fim_discagem`: quem chama é a
    /// discagem deste nó, que deixa de estar em andamento; um canal que fechou ou uma oferta
    /// recusada não mexem no `andamento` de uma discagem que esteja correndo.
    fn agendar(m: *Malha, rid: u64, falhas: ?u32, fim_discagem: bool) void {
        const t = m.tentativas.getOrPut(m.gpa, rid) catch return;
        if (!t.found_existing) t.value_ptr.* = .{};
        const k = falhas orelse t.value_ptr.falhas + 1;
        t.value_ptr.falhas = k;
        if (fim_discagem) t.value_ptr.andamento = false;
        const base: i64 = @as(i64, 1500) << @intCast(@min(k - 1, max_expoente_backoff));
        var r: [8]u8 = undefined;
        m.io.random(&r);
        const sorte: i64 = @intCast(std.mem.readInt(u64, &r, .little) % @as(u64, @intCast(2 * base + 1)));
        t.value_ptr.proxima_ms = agoraMs(m.io) + base + sorte;
    }

    /// Fecha os sockets e devolve a memória de um elo que não está mais na lista.
    fn liberar(m: *Malha, e: *Elo) void {
        e.cam.liberar(m.io, m.gpa);
        if (e.s5_stream) |st| st.close(m.io);
        m.gpa.destroy(e);
    }

    fn avisar(m: *Malha) void {
        if (m.ao_mudar) |f| f(m.ctx);
    }

    /// Manda pela anexação; `relay` é o op 22 do aceitante, que tem a proteção de §6.1.
    fn enviarAnexacao(m: *Malha, msg: []const u8, op22: bool) !void {
        try m.envio_anexacao.lock(m.io);
        defer m.envio_anexacao.unlock(m.io);
        const a = blk: {
            m.trava.lockUncancelable(m.io);
            defer m.trava.unlock(m.io);
            break :blk m.anexacao orelse return error.Offline;
        };
        return if (op22) a.pedirRelay(msg) else a.enviar(msg);
    }

    /// Uma negociação nova, já na lista (para o `offline` e a desistência de §2.4).
    fn novaNegociacao(m: *Malha, papel: Papel, rid: u64, vip: [4]u8, privado: bool) !*Negociacao {
        const n = try m.gpa.create(Negociacao);
        errdefer m.gpa.destroy(n);
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        if (m.anexacao == null) return error.Offline;
        n.* = .{ .m = m, .papel = papel, .rid_outro = rid, .vip = vip, .mac = m.eu.mac, .privado = privado };
        try m.negs.append(m.gpa, n);
        return n;
    }

    fn tirarNegociacao(m: *Malha, n: *Negociacao) void {
        m.trava.lockUncancelable(m.io);
        defer m.trava.unlock(m.io);
        for (m.negs.items, 0..) |x, i| if (x == n) {
            _ = m.negs.swapRemove(i);
            break;
        };
        m.gpa.destroy(n);
    }

    /// O canal que venceu vira um elo e é servido até fechar.
    fn abrirElo(m: *Malha, n: *Negociacao, cam: *Caminho, s5_stream: ?Io.net.Stream) void {
        const e = m.gpa.create(Elo) catch {
            cam.liberar(m.io, m.gpa);
            if (s5_stream) |st| st.close(m.io);
            const rid = n.rid_outro;
            const papel = n.papel;
            m.tirarNegociacao(n);
            return m.falhou(rid, false, papel == .iniciador);
        };
        e.* = .{
            .rid = n.rid_outro,
            .no = .{ .mac = cam.canal.mac_peer, .vip = n.vip },
            .cam = cam,
            .s5_stream = s5_stream,
            .so_publico = .init(!n.privado),
            .iniciado_aqui = n.papel == .iniciador,
        };
        m.tirarNegociacao(n);
        m.estabelecer(e);
    }

    // --- Iniciador ---------------------------------------------------------------------------

    fn iniciar(m: *Malha, alvo: Alvo) Io.Cancelable!void {
        const n = m.novaNegociacao(.iniciador, alvo.rid, alvo.vip, alvo.privado) catch return m.falhou(alvo.rid, false, true);
        // Ainda sem tarefas: ninguém mais lê a negociação.
        n.preferir_direto = alvo.preferir_direto;
        const s5 = m.gpa.create(Controle5) catch {
            m.tirarNegociacao(n);
            return m.falhou(alvo.rid, false, true);
        };
        s5.envio = .init;
        log.info("discando {f} (RID {d}) pelo servidor {f}{s}", .{ fmtIp(alvo.vip), alvo.rid, fmtIp(alvo.servidor), if (alvo.preferir_direto) ", preferindo o caminho direto" else "" });
        const cam = m.negociarIniciador(n, alvo, s5) catch |err| {
            if (err != error.Canceled) log.warn("a tentativa com {f} falhou: {s}", .{ fmtIp(alvo.vip), @errorName(err) });
            n.soltarS5();
            m.gpa.destroy(s5);
            m.tirarNegociacao(n);
            if (err == error.Canceled) return error.Canceled;
            return m.falhou(alvo.rid, indicaInalcancavel(err), true);
        };
        // `leitorS5` já terminou (cancelado em `concluir`): guarda só o socket e libera os 148 KiB.
        const s5_stream = s5.stream;
        n.soltarS5();
        m.gpa.destroy(s5);
        m.abrirElo(n, cam, s5_stream);
    }

    fn falhou(m: *Malha, rid: u64, marcar_inalcancavel: bool, fim_discagem: bool) void {
        var mudou = false;
        {
            m.trava.lockUncancelable(m.io);
            defer m.trava.unlock(m.io);
            m.agendar(rid, null, fim_discagem);
            if (marcar_inalcancavel and m.anexacao != null) {
                if (m.tentativas.getPtr(rid)) |t| {
                    if (!t.inalcancavel) {
                        t.inalcancavel = true;
                        mudou = true;
                    }
                }
            }
        }
        if (mudou) m.avisar();
    }

    /// Conecta no servidor do peer, abre o propósito 5 e pede a conexão (spec 02 §8.7). Com o
    /// 11, manda o op 2 e o op 22 (só o 22 no modo só relay) e solta os caminhos: o leitor da
    /// sessão, o TCP direto e o relay. Volta com o caminho que venceu; a sessão fica aberta.
    fn negociarIniciador(m: *Malha, n: *Negociacao, alvo: Alvo, s5: *Controle5) !*Caminho {
        const io = m.io;
        const limite: Io.Clock.Timestamp = .fromNow(io, .{ .raw = prazo_tentativa, .clock = .awake });
        const destino: IpAddress = .{ .ip4 = .{ .bytes = alvo.servidor, .port = m.porta } };
        s5.stream = try relay.conectar(io, destino, prazo_conexao);
        errdefer s5.stream.close(io);
        s5.sr = s5.stream.reader(io, &s5.rb);
        s5.sw = s5.stream.writer(io, &s5.wb);
        var p: broker.Pedido = undefined;
        try relay.comPrazo(io, restante(io, limite), abrirProposito5, .{ m, alvo.rid, s5, &p });
        n.trava.lockUncancelable(io);
        n.oferta = p.oferta;
        n.sid = p.id_servidor;
        n.ues = p.ues;
        n.rota = s5.stream.socket.address;
        n.s5 = s5;
        const desistiu = n.falha != null;
        n.trava.unlock(io);
        if (desistiu) return n.encerrar();
        log.info("o broker abriu a conexão com {f} (CID {x})", .{ fmtIp(alvo.vip), p.oferta.cid });

        // Ao receber o 11 (§7.2): op 2 (pedido), op 22; os caminhos começam quando os dados
        // de cada um chegam.
        // Uma tarefa de mentira segura a contagem até todas terem saído: um caminho que acaba
        // logo não encerra a corrida antes dos outros começarem.
        n.contar(.caminho, 1);
        // Daqui em diante pode haver tarefas no grupo (as do UDP): um erro não sai com `try`,
        // vira o fim da negociação, e é o `concluir` que cancela o grupo antes de a memória
        // dela e da sessão serem liberadas.
        const erro_envio: ?anyerror = blk: {
            var buf: [controle.max_broker]u8 = undefined;
            if (!m.so_relay) {
                const pedido = (controle.PedidoTcp{ .cid = p.oferta.cid }).montar(&buf) catch |e| break :blk e;
                s5.enviar(io, pedido) catch |e| break :blk e;
                if (m.udp) m.abrirUdp(n);
            }
            const relay_msg = (controle.PedidoRelay{ .cid = p.oferta.cid }).montar(&buf) catch |e| break :blk e;
            s5.enviar(io, relay_msg) catch |e| break :blk e;
            break :blk null;
        };
        if (erro_envio) |e| {
            n.abortar(e);
            n.terminou(.caminho);
            return n.concluir(limite);
        }
        _ = n.lancar(.leitor, leitorS5, .{ n, s5, p.lidos });
        if (!m.so_relay) _ = n.lancar(.direta, caminhoTcpAbridor, .{n});
        _ = n.lancar(.caminho, caminhoRelay, .{n});
        // Os caminhos já saíram: a tarefa de mentira sai agora, e todos terminarem sem
        // vencedor encerra a tentativa logo (§7.2), sem esperar o orçamento inteiro.
        n.terminou(.caminho);
        return n.concluir(limite);
    }

    fn abrirProposito5(m: *Malha, alvo: u64, s5: *Controle5, p: *broker.Pedido) !void {
        const sorteio = sessao.Sorteio.novo(m.io, &m.chave);
        s5.s = try sessao.abrirCliente(&s5.sr.interface, &s5.sw.interface, &s5.rx, &s5.tx, &m.chave, .broker, m.rid, m.credencial, &sorteio);
        try broker.pedir(&s5.s, m.nome, 0, alvo, p);
    }

    // --- Aceitante ---------------------------------------------------------------------------

    /// As mensagens do broker que chegam pela anexação: o 11, e o 6, 7, 23 e 29 das ofertas.
    pub fn aoBroker(m: *Malha, msg: *const controle.DoServidor) void {
        switch (msg.*) {
            .new_connection => |nc| m.novaOferta(nc),
            .oferta_relay, .candidatos_tcp, .candidatos_udp, .endpoint_mapeado => {
                // Só as mensagens com o CID de uma oferta conhecida (spec 02 §8.6).
                const cid = msg.cidBroker() orelse return;
                m.trava.lockUncancelable(m.io);
                defer m.trava.unlock(m.io);
                for (m.negs.items) |n| if (n.papel == .aceitante and n.oferta.cid == cid) return n.entregar(msg);
            },
            else => {},
        }
    }

    /// As regras de §2.4 para um op 11 que chegou pela anexação.
    fn novaOferta(m: *Malha, nc: controle.NewConnection) void {
        if (nc.rid == 0 or nc.rid == m.rid) return;
        // Quem disca já está online; basta dividir uma rede aprovada [leitura branda de §2.1].
        const mb = m.membro(nc.rid) orelse return;
        var era_inalc = false;
        oferta: {
            m.trava.lockUncancelable(m.io);
            defer m.trava.unlock(m.io);
            if (m.anexacao == null) return;
            // O peer nos procurou: está vivo e alcançável.
            if (m.tentativas.getPtr(nc.rid)) |t| {
                if (t.inalcancavel) {
                    t.inalcancavel = false;
                    era_inalc = true;
                }
                t.falhas = 0;
                t.proxima_ms = 0;
            }
            if (m.eloDe(nc.rid) != null) break :oferta;
            const agora = agoraMs(m.io);
            // As ofertas vêm antes das discagens (§7.7): sem vaga livre, um canal público cede o
            // lugar quando o canal se estabelecer (`vaga`).
            var oc_buf: [max_envio]Ocupante = undefined;
            if (vaga(m.ocupantes(&oc_buf, agora), mb.privado or m.ehDemandado(nc.rid, agora), agora) == .cheia) break :oferta;
            if (m.negs.items.len >= max_negociacoes) break :oferta;
            var pendentes: usize = 0;
            for (m.negs.items) |n| if (n.papel == .aceitante) {
                if (n.oferta.cid == nc.cid or n.rid_outro == nc.rid) break :oferta;
                pendentes += 1;
            };
            if (pendentes >= max_ofertas) break :oferta;
            // Discagem simultânea: prevalece a conexão iniciada pelo RID menor.
            if (m.tentativas.getPtr(nc.rid)) |t| if (t.andamento) {
                if (m.rid < nc.rid) break :oferta;
                for (m.negs.items) |n| if (n.papel == .iniciador and n.rid_outro == nc.rid) n.abortar(error.Desistiu);
            };
            const n = m.gpa.create(Negociacao) catch break :oferta;
            n.* = .{ .m = m, .papel = .aceitante, .rid_outro = nc.rid, .oferta = .de(nc), .vip = mb.vip, .mac = m.eu.mac, .privado = mb.privado };
            m.negs.append(m.gpa, n) catch {
                m.gpa.destroy(n);
                break :oferta;
            };
            m.grupo.concurrent(m.io, aceitar, .{ m, n, mb.servidor }) catch {
                _ = m.negs.pop();
                m.gpa.destroy(n);
            };
        }
        if (era_inalc) m.avisar();
    }

    fn aceitar(m: *Malha, n: *Negociacao, servidor: ?[4]u8) Io.Cancelable!void {
        log.info("oferta do RID {d} ({f}) pela anexação", .{ n.rid_outro, fmtIp(n.vip) });
        const cam = m.negociarAceitante(n, servidor) catch |err| {
            if (err != error.Canceled) log.warn("a oferta de {f} falhou: {s}", .{ fmtIp(n.vip), @errorName(err) });
            m.tirarNegociacao(n);
            if (err == error.Canceled) return error.Canceled;
            return;
        };
        m.abrirElo(n, cam, null);
    }

    /// O setup do aceitante (spec 03 §7.3): a escuta e o op 2 com os endereços, e o relay, que
    /// pede o próprio ticket em 2 s (300 ms no modo só relay). Desiste em 15 s sem nada, ou em
    /// 40 s no total.
    fn negociarAceitante(m: *Malha, n: *Negociacao, servidor: ?[4]u8) !*Caminho {
        const io = m.io;
        const limite: Io.Clock.Timestamp = .fromNow(io, .{ .raw = prazo_aceite, .clock = .awake });
        n.rota = m.rotaAceitante(servidor);
        n.ues = m.uesAnexacao();
        n.contar(.caminho, 1);
        if (!m.so_relay) if (n.rota) |rota| {
            m.abrirEscuta(n, rota);
            if (m.udp) {
                n.nonce = udp.sortearNonce(io);
                m.abrirUdp(n);
            }
        };
        _ = n.lancar(.caminho, caminhoRelay, .{n});
        n.terminou(.caminho);
        const abandono: Io.Clock.Timestamp = .fromNow(io, .{ .raw = prazo_abandono, .clock = .awake });
        n.fim.waitTimeout(io, .{ .deadline = abandono }) catch |e| switch (e) {
            error.Timeout => {
                n.trava.lockUncancelable(io);
                const nada = !n.sinal;
                n.trava.unlock(io);
                if (nada) n.abortar(error.Abandonada);
            },
            error.Canceled => n.abortar(error.Canceled),
        };
        return n.concluir(limite);
    }

    /// O IP local da anexação, ou o do caminho até o servidor do iniciador (um "connect" UDP,
    /// que não manda nada).
    fn rotaAceitante(m: *Malha, servidor: ?[4]u8) ?IpAddress {
        {
            m.trava.lockUncancelable(m.io);
            defer m.trava.unlock(m.io);
            if (m.rota_anexacao) |r| return r;
        }
        const srv = servidor orelse return null;
        const d: IpAddress = .{ .ip4 = .{ .bytes = srv, .port = porta_controle } };
        const st = d.connect(m.io, .{ .mode = .dgram }) catch return null;
        defer st.close(m.io);
        return st.socket.address;
    }

    /// A escuta TCP do aceitante (§4.1): abre, manda o op 2 com os endereços e solta a tarefa
    /// que aceita as conexões. Sem endereço para anunciar, não escuta.
    fn abrirEscuta(m: *Malha, n: *Negociacao, rota: IpAddress) void {
        var escuta = tcpdireto.Escuta.abrir(m.io) catch return;
        var lb: [1]IpAddress = undefined;
        const locais = tcpdireto.candidatosLocais(rota, escuta.porta(), &lb);
        anunciar: {
            if (locais.len == 0) break :anunciar;
            var buf: [controle.max_broker]u8 = undefined;
            const msg = (controle.PedidoTcp{ .cid = n.oferta.cid, .listeners = locais }).montar(&buf) catch break :anunciar;
            n.enviarBroker(msg) catch break :anunciar;
            if (n.lancar(.direta, caminhoTcpRespondedor, .{ n, escuta })) return;
        }
        escuta.fechar(m.io);
    }

    /// Os dois sockets UDP (spec 04 §1 e §4): o S_L anuncia os candidatos locais no op 28 (com o
    /// nonce, no aceitante) e espera o 29; o S_M faz o UES, anuncia o endpoint no op 3 e espera o
    /// 7. Sem candidato local, não há op 28 nem tentativa local (§4.1).
    fn abrirUdp(m: *Malha, n: *Negociacao) void {
        const rota = n.rota orelse return;
        const nonce: ?u16 = if (n.papel == .aceitante) n.nonce else null;
        if (Caminho.novo(m.gpa, .udp)) |c| local: {
            c.meio.udp.abrir(m.io, m.gpa) catch {
                m.gpa.destroy(c);
                break :local;
            };
            var lb: [1]IpAddress = undefined;
            const locais = udp.candidatosLocais(rota, c.meio.udp.porta(), &lb);
            anunciou: {
                if (locais.len == 0) break :anunciou;
                var buf: [controle.max_broker]u8 = undefined;
                const msg = (controle.AnuncioUdp{ .cid = n.oferta.cid, .locais = locais, .nonce = nonce }).montar(&buf) catch break :anunciou;
                n.enviarBroker(msg) catch break :anunciou;
                if (n.lancar(.direta, caminhoUdpLocal, .{ n, c })) break :local;
            }
            c.liberar(m.io, m.gpa);
        } else |_| {}
        if (Caminho.novo(m.gpa, .udp)) |c| {
            c.meio.udp.abrir(m.io, m.gpa) catch return m.gpa.destroy(c);
            if (!n.lancar(.direta, caminhoUdpMapeado, .{ n, c })) c.liberar(m.io, m.gpa);
        } else |_| {}
    }

    /// Os hosts UES que o 21 da anexação trouxe (spec 04 §3.1), para o aceitante.
    fn uesAnexacao(m: *Malha) controle.HostsUes {
        m.modelo_trava.lockUncancelable(m.io);
        defer m.modelo_trava.unlock(m.io);
        return m.modelo.ues;
    }
};

// --- Os caminhos ---------------------------------------------------------------------------

fn temTcpESid(n: *const Negociacao) bool {
    return (n.tcp != null and n.sid != null) or n.janela_fechada;
}

fn temRelay(n: *const Negociacao) bool {
    return n.relay != null;
}

fn temRelayOuFim(n: *const Negociacao) bool {
    return n.relay != null or n.janela_fechada;
}

/// O leitor da sessão de propósito 5 (§7.2): 6, 29, 7 e 23 por até 30 s, encurtados para 12 s
/// depois do 23, e no máximo 32 registros. O 44, o 16, um 11 malformado e os erros de leitura
/// abortam a tentativa; outra mensagem malformada é descartada (§8.6) e a leitura segue.
fn leitorS5(n: *Negociacao, s5: *Controle5, lidos0: usize) Io.Cancelable!void {
    defer n.terminou(.leitor);
    defer {
        n.trava.lockUncancelable(n.io());
        n.janela_fechada = true;
        n.mudou.broadcast(n.io());
        n.trava.unlock(n.io());
    }
    const io = n.io();
    var limite: Io.Clock.Timestamp = .fromNow(io, .{ .raw = janela_s5, .clock = .awake });
    var lidos = lidos0;
    while (lidos < broker.max_registros) : (lidos += 1) {
        const resta = limite.durationFromNow(io).raw;
        if (resta.nanoseconds <= 0) return;
        const ev = relay.comPrazo(io, resta, broker.lerEvento, .{ &s5.s, n.oferta.cid }) catch |e| switch (e) {
            error.Canceled => return error.Canceled,
            error.Timeout => return,
            else => return n.abortar(e),
        };
        if (n.aplicar(ev) != null) {
            const curto: Io.Clock.Timestamp = .fromNow(io, .{ .raw = janela_apos_23, .clock = .awake });
            if (curto.compare(.lt, limite)) limite = curto;
        }
    }
}

/// O relay (§6 e §7.4): o aceitante pede o próprio ticket se o 23 demora; com o 23, conecta e
/// pareia logo, mas só autentica quando a regra de liberação deixa.
fn caminhoRelay(n: *Negociacao) Io.Cancelable!void {
    defer n.terminou(.caminho);
    const m = n.m;
    const io = m.io;
    if (n.papel == .aceitante) {
        const espera = if (m.so_relay) broker.espera_pedido_aceitante else espera_op22;
        const ate: Io.Clock.Timestamp = .fromNow(io, .{ .raw = espera, .clock = .awake });
        if (!try n.esperar(temRelay, ate)) {
            n.trava.lockUncancelable(io);
            const acabou = n.acabou();
            n.trava.unlock(io);
            if (acabou) return;
            var buf: [controle.max_broker]u8 = undefined;
            const msg = (controle.PedidoRelay{ .cid = n.oferta.cid }).montar(&buf) catch unreachable;
            m.enviarAnexacao(msg, true) catch |e| log.debug("o op 22 do aceitante não saiu: {s}", .{@errorName(e)});
        }
    }
    if (!try n.esperar(temRelayOuFim, null)) return;
    const r = blk: {
        n.trava.lockUncancelable(io);
        defer n.trava.unlock(io);
        break :blk n.relay orelse return;
    };
    const cam = Caminho.novo(m.gpa, .relay) catch return;
    var ok = false;
    defer if (!ok) {
        cam.liberarBuffers(m.gpa);
        m.gpa.destroy(cam);
    };
    cam.meio.relay.abrir(io, r.destino, &r.ticket, relay.prazo_pareamento) catch |e| {
        if (e == error.Canceled) return error.Canceled;
        log.debug("o relay {f}:{d} não pareou: {s}", .{ fmtIp(r.destino.ip4.bytes), r.destino.getPort(), @errorName(e) });
        return;
    };
    defer if (!ok) cam.meio.relay.fechar(io);
    // A desvantagem do relay: espera a regra de §7.4 (o pareamento já está feito).
    while (true) {
        n.trava.lockUncancelable(io);
        const pode = n.relayLiberado(agoraMs(io));
        const acabou = n.acabou();
        n.trava.unlock(io);
        if (acabou) return;
        if (pode) break;
        try io.sleep(.fromMilliseconds(100), .awake);
    }
    ok = switch (n.papel) {
        .iniciador => abrirCanal(n, cam, null),
        .aceitante => aceitarCanal(n, cam, peer.prazo_sh1, peer.prazo_registro, null),
    } catch |e| {
        if (e == error.Canceled) return error.Canceled;
        log.debug("o handshake pelo relay falhou: {s}", .{@errorName(e)});
        return;
    };
}

/// O handshake como abridor sobre o caminho e a disputa pelo canal. `prazo`: o do handshake.
fn abrirCanal(n: *Negociacao, cam: *Caminho, prazo: ?Io.Duration) !bool {
    const io = n.io();
    try cam.prepararBuffers(n.m.gpa);
    const ps = peer.Sorteio.novo(io);
    cam.canal = if (prazo) |p|
        try relay.comPrazo(io, p, peer.abrir, .{ cam.reader(), cam.writer(), cam.rx.?, cam.tx.?, n.lado(), &ps })
    else
        try peer.abrir(cam.reader(), cam.writer(), cam.rx.?, cam.tx.?, n.lado(), &ps);
    return n.vencer(cam);
}

/// O respondedor: espera o SH-1 começar a chegar (até `espera`), pega a vez e faz o handshake
/// (até `prazo`, contados da vez dele); depois, a disputa pelo canal.
/// Espera o SH-1 (`espera`) e faz o handshake (`prazo`), um por vez entre os transportes. Com
/// `limite`, os dois prazos são o que sobra até ele, contado na hora de cada passo.
fn aceitarCanal(n: *Negociacao, cam: *Caminho, espera: Io.Duration, prazo: Io.Duration, limite: ?Io.Clock.Timestamp) !bool {
    const io = n.io();
    try relay.comPrazo(io, if (limite) |l| restante(io, l) else espera, esperarDado, .{cam.reader()});
    try n.vez.lock(io);
    defer n.vez.unlock(io);
    {
        n.trava.lockUncancelable(io);
        defer n.trava.unlock(io);
        if (n.acabou()) return false;
    }
    try cam.prepararBuffers(n.m.gpa);
    const ps = peer.Sorteio.novo(io);
    cam.canal = try relay.comPrazo(io, if (limite) |l| restante(io, l) else prazo, peer.aceitar, .{ cam.reader(), cam.writer(), cam.rx.?, cam.tx.?, n.lado(), &ps });
    return n.vencer(cam);
}

fn esperarDado(r: *Io.Reader) Io.Reader.Error!void {
    _ = try r.peekByte();
}

/// O TCP direto do iniciador (§4.2 e §4.3): com o op 6 e o SID, as trilhas pelos candidatos.
fn caminhoTcpAbridor(n: *Negociacao) Io.Cancelable!void {
    defer n.terminou(.direta);
    if (!try n.esperar(temTcpESid, null)) return;
    var buf: [controle.max_candidatos]IpAddress = undefined;
    const lista = blk: {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        const c = n.tcp orelse return;
        // Sem SID não há tentativa TCP direta: o preâmbulo exige SID ≠ 0 (§4.3).
        const sid = n.sid orelse return;
        n.preambulo = (tcpdireto.Preambulo{ .rid = n.m.rid, .cid = n.oferta.cid, .sid = sid }).montar();
        break :blk tcpdireto.ordenar(c.lista(), n.rotaLoopback(), &buf);
    };
    _ = try tcpdireto.Trilhas(*Negociacao, tentarTcp).rodar(n.io(), n, lista);
}

/// Um candidato TCP inteiro: connect, preâmbulo, checksum, SH e S1/S2/S3 como abridor.
fn tentarTcp(n: *Negociacao, destino: IpAddress) anyerror!void {
    const m = n.m;
    const io = m.io;
    var ouvido: std.atomic.Value(bool) = .init(false);
    n.entrarDireta(&ouvido);
    defer n.sairDireta(&ouvido);
    const cam = try Caminho.novo(m.gpa, .tcp);
    errdefer {
        cam.liberarBuffers(m.gpa);
        m.gpa.destroy(cam);
    }
    try cam.meio.tcp.discar(io, destino, &n.preambulo, tcpdireto.prazo_connect);
    errdefer cam.meio.tcp.fechar(io);
    // Checksum certo: o peer foi ouvido pelo caminho direto (G).
    ouvido.store(true, .release);
    n.avisar();
    if (!try abrirCanal(n, cam, null)) return error.Perdeu;
}

/// O TCP direto do aceitante (§4.6): até 8 conexões, cada uma validada à parte.
fn caminhoTcpRespondedor(n: *Negociacao, escuta0: tcpdireto.Escuta) Io.Cancelable!void {
    defer n.terminou(.direta);
    const io = n.io();
    var escuta = escuta0;
    defer escuta.fechar(io);
    var sub: Io.Group = .init;
    defer sub.cancel(io);
    var validacoes: Io.Semaphore = .{ .permits = tcpdireto.max_validacoes };
    for (0..tcpdireto.max_aceitas) |_| {
        const st = escuta.aceitar(io) catch |e| switch (e) {
            error.Canceled => return error.Canceled,
            else => continue,
        };
        n.marcarSinal();
        sub.concurrent(io, atenderTcp, .{ n, st, &validacoes }) catch st.close(io);
    }
    try sub.await(io);
}

/// Uma conexão aceita: o preâmbulo (até 4 ao mesmo tempo, 3 s cada), o checksum e o handshake
/// como respondedor, um de cada vez, 10 s cada a partir da vez dele (§4.6).
fn atenderTcp(n: *Negociacao, st: Io.net.Stream, validacoes: *Io.Semaphore) Io.Cancelable!void {
    const m = n.m;
    const io = m.io;
    var ouvido: std.atomic.Value(bool) = .init(false);
    n.entrarDireta(&ouvido);
    defer n.sairDireta(&ouvido);
    // O prazo do preâmbulo conta desde o accept (§4.6), não desde a vaga de validação.
    const ate: Io.Clock.Timestamp = .fromNow(io, .{ .raw = tcpdireto.prazo_preambulo, .clock = .awake });
    const cam = Caminho.novo(m.gpa, .tcp) catch return st.close(io);
    cam.meio.tcp.iniciar(io, st);
    var ok = false;
    defer if (!ok) cam.liberar(io, m.gpa);
    try validacoes.wait(io);
    const valido = blk: {
        defer validacoes.post(io);
        relay.comPrazo(io, restante(io, ate), tcpdireto.responder, .{ cam.reader(), cam.writer(), n.oferta.rid, n.oferta.cid }) catch |e| {
            if (e == error.Canceled) return error.Canceled;
            break :blk false;
        };
        break :blk true;
    };
    if (!valido) return;
    // Preâmbulo válido: o peer foi ouvido pelo caminho direto (G).
    ouvido.store(true, .release);
    n.avisar();
    ok = aceitarCanal(n, cam, tcpdireto.prazo_preambulo, tcpdireto.prazo_handshake, null) catch |e| {
        if (e == error.Canceled) return error.Canceled;
        return;
    };
}

fn temUdpLocal(n: *const Negociacao) bool {
    return n.udp_local != null or n.janela_fechada;
}

fn temMapeado(n: *const Negociacao) bool {
    return n.mapeado != null or n.janela_fechada;
}

/// A tentativa UDP local (spec 04 §4 e §5) no S_L, com os candidatos do 29. O iniciador só
/// começa se o 29 trouxer o nonce; o aceitante usa o próprio (§4.5).
fn caminhoUdpLocal(n: *Negociacao, cam: *Caminho) Io.Cancelable!void {
    defer n.terminou(.direta);
    var ok = false;
    defer if (!ok) cam.liberar(n.io(), n.m.gpa);
    if (!try n.esperar(temUdpLocal, null)) return;
    const c, const nonce = blk: {
        n.trava.lockUncancelable(n.io());
        defer n.trava.unlock(n.io());
        const u = n.udp_local orelse return;
        break :blk .{ u.candidatos, if (n.papel == .aceitante) n.nonce else u.nonce orelse return };
    };
    ok = try tentarUdp(n, cam, c.lista(), nonce);
}

/// A tentativa UDP mapeada (spec 04 §3 e §8, itens 9 a 11) no S_M: o UES com os hosts do 21
/// (menos de dois, nada), o op 3 e, com o 7, o rendezvous com o endpoint do outro lado.
fn caminhoUdpMapeado(n: *Negociacao, cam: *Caminho) Io.Cancelable!void {
    defer n.terminou(.direta);
    const io = n.io();
    var ok = false;
    defer if (!ok) cam.liberar(io, n.m.gpa);
    const hosts = blk: {
        n.trava.lockUncancelable(io);
        defer n.trava.unlock(io);
        break :blk n.ues;
    };
    if (!hosts.bastamParaDescoberta()) return;
    const r = cam.meio.udp.descobrir(io, hosts.lista(), n.m.opcoes_ues) orelse return;
    var buf: [controle.max_broker]u8 = undefined;
    const nonce_proprio: ?u16 = if (n.papel == .aceitante) n.nonce else null;
    const msg = (controle.AnuncioMapeado{ .cid = n.oferta.cid, .ip = r.endpoint.bytes, .porta = r.endpoint.port, .nonce = nonce_proprio }).montar(&buf) catch return;
    n.enviarBroker(msg) catch return;
    if (!try n.esperar(temMapeado, null)) return;
    const endpoint, const nonce = blk: {
        n.trava.lockUncancelable(io);
        defer n.trava.unlock(io);
        const mp = n.mapeado orelse return;
        // O op 7 tem um candidato só, IPv4 (§4.6); o iniciador exige o nonce nele.
        const e = mp.endpoint orelse return;
        if (e != .ip4) return;
        break :blk .{ e, nonce_proprio orelse mp.nonce orelse return };
    };
    ok = try tentarUdp(n, cam, &.{endpoint}, nonce);
}

/// Uma tentativa UDP inteira: rendezvous, ENET e o handshake de peer, tudo dentro da janela de
/// 14 s (spec 04 §5.4 e §6.12). Volta se venceu.
fn tentarUdp(n: *Negociacao, cam: *Caminho, candidatos: []const IpAddress, nonce: u16) Io.Cancelable!bool {
    const io = n.io();
    var ouvido: std.atomic.Value(bool) = .init(false);
    n.entrarDireta(&ouvido);
    defer n.sairDireta(&ouvido);
    const limite: Io.Clock.Timestamp = .fromNow(io, .{ .raw = udp.janela, .clock = .awake });
    const papel: udp.Papel = if (n.papel == .iniciador) .iniciador else .aceitante;
    cam.meio.udp.conectar(io, papel, nonce, candidatos, n.rotaLoopback(), &ouvido, limite) catch |e| {
        if (e == error.Canceled) return error.Canceled;
        log.debug("a tentativa UDP não conectou: {s}", .{@errorName(e)});
        return false;
    };
    const venceu = switch (n.papel) {
        .iniciador => abrirCanal(n, cam, restante(io, limite)),
        .aceitante => aceitarCanal(n, cam, .{ .nanoseconds = 0 }, .{ .nanoseconds = 0 }, limite),
    } catch |e| {
        if (e == error.Canceled) return error.Canceled;
        log.debug("o handshake por UDP falhou: {s}", .{@errorName(e)});
        return false;
    };
    return venceu;
}

fn aprovado(p: ?controle.Papel) bool {
    return (p orelse .membro) != .pendente;
}

/// Um papel que só uma rede privada tem: administrador, ou um valor desconhecido acima dele.
/// Numa rede pública ninguém é administrador (spec 02 §7.9 e §7.11: entra-se com papel 1, e
/// conceder admin nela é recusado).
fn ehAdmin(p: ?controle.Papel) bool {
    const x = p orelse return false;
    return x != .pendente and x != .membro;
}

const Conjunto = std.AutoHashMapUnmanaged(u64, void);

/// O que a leitura do modelo precisa da malha, copiado por `Malha.leitura`.
const Leitura = struct {
    pausadas_buf: [32][16]u8 = undefined,
    n_pausadas: usize = 0,
    privadas_buf: [64][16]u8 = undefined,
    n_privadas: usize = 0,
    demandados_buf: [64]u64 = undefined,
    n_demandados: usize = 0,

    fn pausadas(l: *const Leitura) []const [16]u8 {
        return l.pausadas_buf[0..l.n_pausadas];
    }

    fn privadas(l: *const Leitura) []const [16]u8 {
        return l.privadas_buf[0..l.n_privadas];
    }

    fn demandados(l: *const Leitura) []const u64 {
        return l.demandados_buf[0..l.n_demandados];
    }
};

/// O tipo de cada rede aprovada (para os dois) e não pausada: `true` se é privada. O snapshot
/// não traz o tipo (spec 02 §7.3), então, nesta ordem:
///   1. a rede que o daemon sabe privada (`privadas`: entrou ou criou com senha) é privada;
///   2. a que tem algum administrador (este nó ou um membro) é privada: a pública não tem;
///   3. com papéis no roster e nenhum administrador, é pública;
///   4. sem papel nenhum para decidir, a com até `max_rede_privada_sem_papel` membros conta
///      como privada e a maior como pública (um palpite: um grupo privado grande fica sob o
///      escudo, um lobby público pequeno fica fora).
/// Com a trava do modelo.
fn tiposDeRede(gpa: std.mem.Allocator, md: *const anexacao.Modelo, eu_rid: u64, pausadas: []const [16]u8, privadas: []const [16]u8) std.AutoHashMapUnmanaged([16]u8, bool) {
    const Info = struct { membros: u32 = 0, admin: bool = false, papel: bool = false, sabida: bool = false };
    var tipos: std.AutoHashMapUnmanaged([16]u8, bool) = .empty;
    var info: std.AutoHashMapUnmanaged([16]u8, Info) = .empty;
    defer info.deinit(gpa);
    info.ensureTotalCapacity(gpa, @intCast(md.redes.items.len)) catch return tipos;
    for (md.redes.items) |r| {
        if (!aprovado(r.papel)) continue;
        if (contem(pausadas, r.nid)) continue;
        info.putAssumeCapacity(r.nid, .{ .admin = ehAdmin(r.papel), .papel = r.papel != null, .sabida = contem(privadas, r.nid) });
    }
    for (md.associacoes.items) |as| {
        if (as.rid == eu_rid) continue;
        const x = info.getPtr(as.nid) orelse continue;
        if (aprovado(as.papel)) x.membros += 1;
        x.admin = x.admin or ehAdmin(as.papel);
        x.papel = x.papel or as.papel != null;
    }
    tipos.ensureTotalCapacity(gpa, info.count()) catch return tipos;
    var it = info.iterator();
    while (it.next()) |ent| {
        const x = ent.value_ptr.*;
        const privada = x.sabida or x.admin or (!x.papel and x.membros <= max_rede_privada_sem_papel);
        tipos.putAssumeCapacity(ent.key_ptr.*, privada);
    }
    return tipos;
}

fn contem(nids: []const [16]u8, nid: [16]u8) bool {
    for (nids) |x| if (std.mem.eql(u8, &x, &nid)) return true;
    return false;
}

/// O roster visto pela malha a cada passo, numa leitura só do modelo.
const Panorama = struct {
    /// Quem divide com este nó alguma rede aprovada e não pausada.
    todas: Conjunto = .empty,
    /// Desses, quem divide alguma rede privada (`tiposDeRede`): fora do escudo, com vaga
    /// reservada e discado sempre.
    privados: Conjunto = .empty,
    /// Desses, quem está online e discável: quem pode manter um canal.
    presentes: Conjunto = .empty,

    /// Com a trava do modelo.
    fn montar(gpa: std.mem.Allocator, md: *const anexacao.Modelo, eu_rid: u64, pausadas: []const [16]u8, privadas: []const [16]u8) Panorama {
        var p: Panorama = .{};
        var tipos = tiposDeRede(gpa, md, eu_rid, pausadas, privadas);
        defer tipos.deinit(gpa);
        if (tipos.count() == 0) return p;
        for (md.associacoes.items) |as| {
            if (as.rid == eu_rid or !aprovado(as.papel)) continue;
            const privada = tipos.get(as.nid) orelse continue;
            p.todas.put(gpa, as.rid, {}) catch break;
            if (privada) p.privados.put(gpa, as.rid, {}) catch break;
        }
        for (md.peers.items) |pe| {
            if (pe.rid == eu_rid or !p.todas.contains(pe.rid)) continue;
            const pres = pe.presenca orelse continue;
            if (pres.discavel()) p.presentes.put(gpa, pe.rid, {}) catch break;
        }
        return p;
    }

    fn deinit(p: *Panorama, gpa: std.mem.Allocator) void {
        p.todas.deinit(gpa);
        p.privados.deinit(gpa);
        p.presentes.deinit(gpa);
    }
};

/// Os peers elegíveis (§2.1), por ordem de prioridade (§7.7; as ofertas recebidas não passam
/// por aqui e vêm antes de tudo): os pedidos sob demanda, os das redes privadas e, por último,
/// os só de redes públicas, que `discarAlvos` disca no máximo até a `quota_publica_proativa`.
/// Com a trava do modelo.
fn elegiveis(md: *const anexacao.Modelo, eu_rid: u64, pan: *const Panorama, demandados: []const u64, out: []Alvo) []Alvo {
    var n: usize = 0;
    for (0..3) |classe| for (md.peers.items) |p| {
        if (n == out.len) break;
        if (p.rid == eu_rid or !pan.presentes.contains(p.rid)) continue;
        const srv = p.servidor orelse continue;
        const privado = pan.privados.contains(p.rid);
        const c: usize = if (std.mem.findScalar(u64, demandados, p.rid) != null) 0 else if (privado) 1 else 2;
        if (c != classe) continue;
        out[n] = .{ .rid = p.rid, .vip = p.vip, .servidor = srv, .privado = privado };
        n += 1;
    };
    return out[0..n];
}

/// Se a falha de uma discagem diz que o peer não responde: o servidor recusou (44), o broker não
/// abriu a conexão, ou nenhum caminho (nem o relay) concluiu no prazo. Perder o desempate de
/// §2.4 (`Desistiu`), a anexação cair e erros locais não dizem nada do peer.
fn indicaInalcancavel(err: anyerror) bool {
    return switch (err) {
        error.Recusado, error.SemOferta, error.SemCaminho, error.Timeout => true,
        else => false,
    };
}

fn nomeRota(r: Rota) []const u8 {
    return switch (r) {
        .relay => "pelo relay",
        .tcp => "por TCP direto",
        .udp => "por UDP direto",
    };
}

/// O que falta até `limite` (zero se já passou).
fn restante(io: Io, limite: Io.Clock.Timestamp) Io.Duration {
    const d = limite.durationFromNow(io).raw;
    return if (d.nanoseconds > 0) d else .{ .nanoseconds = 0 };
}

const Ip4Fmt = struct {
    b: [4]u8,
    pub fn format(x: Ip4Fmt, w: *Io.Writer) Io.Writer.Error!void {
        try w.print("{d}.{d}.{d}.{d}", .{ x.b[0], x.b[1], x.b[2], x.b[3] });
    }
};

fn fmtIp(b: [4]u8) Ip4Fmt {
    return .{ .b = b };
}

fn agoraMs(io: Io) i64 {
    return Io.Timestamp.now(io, .awake).toMilliseconds();
}

// --- Testes --------------------------------------------------------------------------------

const testing = std.testing;

/// Uma interface de mentira: guarda os quadros que a malha entrega.
const Coletor = struct {
    trava: Io.Mutex = .init,
    quadros: std.ArrayList([]u8) = .empty,
    chegou: Io.Event = .unset,

    fn escrever(p: *anyopaque, q: []const u8) void {
        const c: *Coletor = @ptrCast(@alignCast(p));
        c.trava.lockUncancelable(testing.io);
        defer c.trava.unlock(testing.io);
        c.quadros.append(testing.allocator, testing.allocator.dupe(u8, q) catch return) catch return;
        c.chegou.set(testing.io);
    }

    fn deinit(c: *Coletor) void {
        for (c.quadros.items) |q| testing.allocator.free(q);
        c.quadros.deinit(testing.allocator);
    }

    /// Espera até haver `n` quadros e devolve o último.
    fn esperar(c: *Coletor, n: usize) ![]const u8 {
        for (0..400) |_| {
            {
                c.trava.lockUncancelable(testing.io);
                defer c.trava.unlock(testing.io);
                if (c.quadros.items.len >= n) return c.quadros.items[n - 1];
            }
            try testing.io.sleep(.fromMilliseconds(10), .awake);
        }
        return error.Timeout;
    }
};

const rid_a: u64 = 5000001;
const rid_b: u64 = 10000001;
const vip_a = [4]u8{ 26, 1, 2, 3 };
const vip_b = [4]u8{ 26, 4, 5, 6 };

fn novaMalha(m: *Malha, md: *anexacao.Modelo, trava: *Io.Mutex, rid: u64, vip: [4]u8) void {
    m.* = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .rid = rid,
        .nome = "teste",
        .credencial = "",
        .chave = rsa.PublicKey.official(),
        .modelo = md,
        .modelo_trava = trava,
        .discar = false,
    };
    // Uma anexação de mentira: só a presença importa para `estabelecer`.
    m.anexacao = @ptrFromInt(@alignOf(anexacao.Anexacao));
    m.eu = .{ .mac = ethernet.macDoVip(vip), .vip = vip };
}

/// O handshake dos dois lados pelo relay de teste, como faria o broker.
fn handshakeAceitante(e: *Elo, destino: Io.net.IpAddress, ticket: *const relay.Ticket, segredo: []const u8) !void {
    const c = e.cam;
    try c.prepararBuffers(testing.allocator);
    try c.meio.relay.abrir(testing.io, destino, ticket, .fromSeconds(10));
    c.canal = try peer.aceitar(c.reader(), c.writer(), c.rx.?, c.tx.?, .{ .rid_proprio = rid_b, .rid_outro = rid_a, .mac = ethernet.macDoVip(vip_b), .senha = segredo }, &peer.Sorteio.novo(testing.io));
}

fn novoElo(rid: u64) !*Elo {
    const e = try testing.allocator.create(Elo);
    e.* = .{ .rid = rid, .no = undefined, .cam = try Caminho.novo(testing.allocator, .relay) };
    return e;
}

test "malha: um ARP sai da interface de A, chega a B, e B (sem interface) responde sozinho" {
    const io = testing.io;
    var srv: relay.Servidor = undefined;
    try srv.iniciar(io, try .parse("127.0.0.1", 0));
    var laco = try io.concurrent(relay.Servidor.rodar, .{&srv});
    defer {
        laco.cancel(io) catch {};
        srv.parar();
    }
    const tickets = try srv.emitir();
    var segredo: [32]u8 = undefined;
    io.random(&segredo);

    var md: anexacao.Modelo = .init(testing.allocator);
    defer md.deinit();
    var mt: Io.Mutex = .init;
    var ma: Malha = undefined;
    var mb: Malha = undefined;
    novaMalha(&ma, &md, &mt, rid_a, vip_a);
    novaMalha(&mb, &md, &mt, rid_b, vip_b);
    var coletor: Coletor = .{};
    defer coletor.deinit();
    ma.local = .{ .ctx = &coletor, .escrever = Coletor.escrever };

    const eb = try novoElo(rid_a);
    var hb = try io.concurrent(handshakeAceitante, .{ eb, srv.endereco(), &tickets[1], &segredo });
    const ea = try novoElo(rid_b);
    const ca = ea.cam;
    try ca.prepararBuffers(testing.allocator);
    try ca.meio.relay.abrir(io, srv.endereco(), &tickets[0], .fromSeconds(10));
    ca.canal = try peer.abrir(ca.reader(), ca.writer(), ca.rx.?, ca.tx.?, .{ .rid_proprio = rid_a, .rid_outro = rid_b, .mac = ethernet.macDoVip(vip_a), .senha = &segredo }, &peer.Sorteio.novo(io));
    try hb.await(io);
    ea.no = .{ .mac = ca.canal.mac_peer, .vip = vip_b };
    eb.no = .{ .mac = eb.cam.canal.mac_peer, .vip = vip_a };

    var sa = try io.concurrent(Malha.estabelecer, .{ &ma, ea });
    var sb = try io.concurrent(Malha.estabelecer, .{ &mb, eb });

    // O primeiro quadro em A é o anúncio gratuito de B (§9.2).
    try testing.expectEqualSlices(u8, &ethernet.arpAnuncio(mb.eu), try coletor.esperar(1));
    // A pergunta pelo VIP de B; B responde sozinho, sem interface (§9.4).
    ma.deLocal(&ethernet.arpPedido(ma.eu, vip_b));
    try testing.expectEqualSlices(u8, &ethernet.arpResposta(mb.eu, ma.eu), try coletor.esperar(2));
    var v: [4]Vinculo = undefined;
    try testing.expectEqual(@as(usize, 1), ma.vinculos(&v).len);
    try testing.expectEqual(Rota.relay, v[0].rota);
    // O ping pelo escritor: com canal, `true` (também com a medição ainda pendente), e o RTT
    // chega pela resposta que o leitor de B pôs na fila do escritor dele.
    try testing.expect(ma.pingar(rid_b));
    try testing.expect(ma.pingar(rid_b));
    try testing.expect(!ma.pingar(rid_b + 1));
    for (0..300) |_| {
        if (ma.vinculos(&v)[0].rtt_ms != 0) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try testing.expect(ma.vinculos(&v)[0].rtt_ms != 0);

    // Um arquivo de A para B, em vários blocos: a oferta aparece em B, B aceita, o arquivo chega
    // inteiro e o recibo volta para A.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var conteudo: [40_000]u8 = undefined;
    io.random(&conteudo);
    try tmp.dir.writeFile(io, .{ .sub_path = "modpack.zip", .data = &conteudo });
    var bb: [128]u8 = undefined;
    const base = try std.fmt.bufPrint(&bb, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    var fb: [160]u8 = undefined;
    const fonte = try std.fmt.bufPrint(&fb, "{s}/modpack.zip", .{base});
    var rb: [160]u8 = undefined;
    mb.pasta_recebidos = try std.fmt.bufPrint(&rb, "{s}/recebidos", .{base});
    var envio = try io.concurrent(Malha.enviarArquivo, .{ &ma, rid_b, fonte });
    var tv: [transferencia.max_itens]transferencia.Vista = undefined;
    const oferta = for (0..500) |_| {
        const l = mb.transferencias(&tv);
        if (l.len > 0 and l[0].estado == .oferta) break l[0];
        try io.sleep(.fromMilliseconds(10), .awake);
    } else return error.SemOferta;
    try testing.expectEqualStrings("modpack.zip", oferta.nome());
    try testing.expectEqual(@as(u64, conteudo.len), oferta.total);
    try mb.aceitarArquivo(rid_a, oferta.id);
    try envio.await(io);
    try testing.expectEqual(transferencia.Estado.concluida, ma.transferencias(&tv)[0].estado);
    try testing.expectEqual(transferencia.Estado.concluida, mb.transferencias(&tv)[0].estado);
    var lido: [conteudo.len + 1]u8 = undefined;
    try testing.expectEqualSlices(u8, &conteudo, try tmp.dir.readFile(io, "recebidos/modpack.zip", &lido));

    // A queda da anexação fecha os canais dos dois lados.
    ma.offline();
    sa.await(io);
    sb.await(io);
    try testing.expectEqual(@as(usize, 0), ma.vinculos(&v).len);
    try testing.expectEqual(@as(usize, 0), mb.vinculos(&v).len);
    ma.deinit();
    mb.deinit();
}

fn negTeste(m: *Malha, papel: Papel) Negociacao {
    return .{ .m = m, .papel = papel, .rid_outro = rid_b, .vip = vip_b, .mac = ethernet.macDoVip(vip_a) };
}

test "§7.4: a regra de liberação do relay" {
    var md: anexacao.Modelo = .init(testing.allocator);
    defer md.deinit();
    var mt: Io.Mutex = .init;
    var m: Malha = undefined;
    novaMalha(&m, &md, &mt, rid_a, vip_a);
    defer m.deinit();

    // Sem o 23, nunca.
    var n = negTeste(&m, .iniciador);
    n.diretas = 1;
    try testing.expect(!n.relayLiberado(1_000_000));
    // Sem tentativa direta (S = T): T + 4 s.
    n.t_ms = 10_000;
    try testing.expect(!n.relayLiberado(13_999));
    try testing.expect(n.relayLiberado(14_000));
    // Uma direta começou depois de T: S + 4 s, limitado a T + 8 s.
    n.s_ms = 12_000;
    try testing.expect(!n.relayLiberado(15_999));
    try testing.expect(n.relayLiberado(16_000));
    n.s_ms = 17_000;
    try testing.expect(!n.relayLiberado(17_999));
    try testing.expect(n.relayLiberado(18_000));
    // Uma direta em andamento já ouviu o peer: T + 16 s.
    var ouvido: std.atomic.Value(bool) = .init(true);
    n.ativas[0] = &ouvido;
    n.n_ativas = 1;
    try testing.expect(!n.relayLiberado(25_999));
    try testing.expect(n.relayLiberado(26_000));
    // Numa reconexão que prefere o direto: só T + 20 s, ouvido ou não.
    n.preferir_direto = true;
    try testing.expect(!n.relayLiberado(29_999));
    try testing.expect(n.relayLiberado(30_000));
    n.n_ativas = 0;
    try testing.expect(!n.relayLiberado(29_999));
    n.preferir_direto = false;
    // Nenhum caminho direto restante (E): na hora.
    n.diretas = 0;
    try testing.expect(n.relayLiberado(10_000));
    // No aceitante, E só no modo só relay.
    var a = negTeste(&m, .aceitante);
    a.t_ms = 10_000;
    try testing.expect(!a.relayLiberado(10_000));
    try testing.expect(a.relayLiberado(14_000));
    m.so_relay = true;
    try testing.expect(a.relayLiberado(10_000));
}

test "a rota do aceitante: a da anexação, ou a do caminho até o servidor do iniciador" {
    // A std do Zig 0.17 ainda não manda UDP (nem fecha um `accept` pendente) direito no
    // Windows: lá o larperd fica só no relay (larperd.zig, `so_relay`), e este caminho não roda.
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    var md: anexacao.Modelo = .init(testing.allocator);
    defer md.deinit();
    var mt: Io.Mutex = .init;
    var m: Malha = undefined;
    novaMalha(&m, &md, &mt, rid_a, vip_a);
    defer m.deinit();
    // Sem a da anexação, o "connect" UDP até o servidor diz o IP local (nada vai para a rede).
    const r = m.rotaAceitante(.{ 127, 0, 0, 1 }).?;
    try testing.expectEqual([4]u8{ 127, 0, 0, 1 }, r.ip4.bytes);
    try testing.expectEqual(@as(?IpAddress, null), m.rotaAceitante(null));
    const local = try IpAddress.parse("192.168.15.20", 40123);
    m.definirRota(local);
    try testing.expect(m.rotaAceitante(null).?.eql(&local));
    // A queda da anexação esquece a rota.
    m.offline();
    try testing.expectEqual(@as(?IpAddress, null), m.rotaAceitante(null));
}

test "vaga: peers privados e pedidos antes dos públicos, e só o público ocioso cede a outro público" {
    const agora: i64 = 1_000_000;
    var oc: [max_elos]Ocupante = undefined;
    const ativo = agora - 1_000;
    const ocioso = agora - ocioso_ms - 1;

    // Com vaga: entra qualquer um, até o teto dos públicos.
    for (oc[0..10]) |*o| o.* = .{ .publico = false, .demandado = false, .fechando = false, .ultimo_dado_ms = ativo };
    try testing.expectEqual(Vaga.livre, vaga(oc[0..10], false, agora));
    for (oc[0..max_elos_publicos]) |*o| o.* = .{ .publico = true, .demandado = false, .fechando = false, .ultimo_dado_ms = ativo };
    try testing.expectEqual(Vaga.cheia, vaga(oc[0..max_elos_publicos], false, agora));
    try testing.expectEqual(Vaga.livre, vaga(oc[0..max_elos_publicos], true, agora));
    // Com um público ocioso, outro público entra no lugar dele.
    oc[5].ultimo_dado_ms = ocioso;
    try testing.expectEqual(Vaga{ .despejar = 5 }, vaga(oc[0..max_elos_publicos], false, agora));
    // Pedido sob demanda, ou já fechando, não conta como público.
    oc[5].demandado = true;
    try testing.expectEqual(Vaga.livre, vaga(oc[0..max_elos_publicos], false, agora));
    oc[5].demandado = false;
    oc[5].fechando = true;
    try testing.expectEqual(Vaga.livre, vaga(oc[0..max_elos_publicos], false, agora));

    // Tudo cheio: o prioritário tira o público com tráfego mais antigo, mesmo ativo; o público
    // novo não tira ninguém ativo; só privados, ninguém sai.
    for (oc[0..], 0..) |*o, i| o.* = .{ .publico = i % 4 == 0, .demandado = false, .fechando = false, .ultimo_dado_ms = ativo + @as(i64, @intCast(i)) };
    try testing.expectEqual(Vaga{ .despejar = 0 }, vaga(&oc, true, agora));
    try testing.expectEqual(Vaga.cheia, vaga(&oc, false, agora));
    oc[8].ultimo_dado_ms = ocioso;
    try testing.expectEqual(Vaga{ .despejar = 8 }, vaga(&oc, false, agora));
    for (&oc) |*o| o.publico = false;
    try testing.expectEqual(Vaga.cheia, vaga(&oc, true, agora));
}

/// Um roster de teste: as redes (com o papel próprio), os peers e as associações.
const RosterTeste = struct {
    md: anexacao.Modelo,

    fn rede(r: *RosterTeste, id: u8, papel: ?controle.Papel) ![16]u8 {
        const nid: [16]u8 = @splat(id);
        try r.md.redes.append(r.md.arena.allocator(), .{ .nid = nid, .nome = "rede", .papel = papel });
        return nid;
    }

    fn peer(r: *RosterTeste, rid: u64, online: bool) !void {
        const vip: [4]u8 = .{ 26, 0, @truncate(rid >> 8), @truncate(rid) };
        try r.md.peers.append(r.md.arena.allocator(), .{ .rid = rid, .nome = "p", .vip = vip, .servidor = .{ 127, 0, 0, 1 }, .presenca = if (online) .online else .offline });
    }

    fn membro(r: *RosterTeste, rid: u64, nid: [16]u8, papel: ?controle.Papel) !void {
        try r.md.associacoes.append(r.md.arena.allocator(), .{ .rid = rid, .nid = nid, .papel = papel });
    }
};

test "tipos de rede e panorama: a senha sabida, o administrador, os papéis e o tamanho" {
    var r: RosterTeste = .{ .md = .init(testing.allocator) };
    defer r.md.deinit();
    const sabida = try r.rede(1, .membro); // privada pela lista do daemon
    const com_admin = try r.rede(2, .membro); // um membro é administrador
    const publica = try r.rede(3, .membro); // papéis, nenhum administrador
    const sem_papel = try r.rede(4, null); // sem papéis, pequena
    const lobby = try r.rede(5, null); // sem papéis, grande
    const pausada = try r.rede(6, .administrador);
    const pendente = try r.rede(7, .pendente); // este nó ainda não foi aprovado
    const minha = try r.rede(8, .administrador); // este nó administra

    for (100..106) |rid| try r.peer(rid, true);
    try r.peer(106, false);
    try r.membro(100, sabida, .membro);
    try r.membro(101, com_admin, .administrador);
    try r.membro(102, com_admin, .membro);
    try r.membro(102, publica, .membro);
    try r.membro(103, publica, .membro);
    try r.membro(104, sem_papel, null);
    for (0..max_rede_privada_sem_papel + 1) |i| try r.membro(200 + i, lobby, null);
    try r.membro(105, lobby, null);
    try r.membro(105, pausada, .membro);
    try r.membro(105, pendente, .membro);
    try r.membro(106, minha, .membro);
    // O próprio nó nas associações não conta.
    try r.membro(rid_a, publica, .administrador);

    var tipos = tiposDeRede(testing.allocator, &r.md, rid_a, &.{pausada}, &.{sabida});
    defer tipos.deinit(testing.allocator);
    try testing.expectEqual(@as(?bool, true), tipos.get(sabida));
    try testing.expectEqual(@as(?bool, true), tipos.get(com_admin));
    try testing.expectEqual(@as(?bool, false), tipos.get(publica));
    try testing.expectEqual(@as(?bool, true), tipos.get(sem_papel));
    try testing.expectEqual(@as(?bool, false), tipos.get(lobby));
    try testing.expectEqual(@as(?bool, true), tipos.get(minha));
    try testing.expectEqual(@as(?bool, null), tipos.get(pausada));
    try testing.expectEqual(@as(?bool, null), tipos.get(pendente));

    var pan: Panorama = .montar(testing.allocator, &r.md, rid_a, &.{pausada}, &.{sabida});
    defer pan.deinit(testing.allocator);
    // Quem divide uma rede privada sai do escudo, mesmo dividindo também uma pública.
    for ([_]u64{ 100, 101, 102, 104, 106 }) |rid| try testing.expect(pan.privados.contains(rid));
    for ([_]u64{ 103, 105 }) |rid| try testing.expect(pan.todas.contains(rid) and !pan.privados.contains(rid));
    // Online e numa rede comum: 106 está offline; ninguém de fora do roster.
    try testing.expect(pan.presentes.contains(105) and !pan.presentes.contains(106) and !pan.presentes.contains(200));

    // A ordem de discagem: os pedidos, os privados e, por fim, os públicos.
    var buf: [16]Alvo = undefined;
    const alvos = elegiveis(&r.md, rid_a, &pan, &.{105}, &buf);
    var rids: [16]u64 = undefined;
    for (alvos, rids[0..alvos.len]) |a, *x| x.* = a.rid;
    try testing.expectEqualSlices(u64, &.{ 105, 100, 101, 102, 104, 103 }, rids[0..alvos.len]);
    try testing.expect(alvos[1].privado and !alvos[0].privado and !alvos[5].privado);
}

test "podar: demandas e anúncios vencidos, e tentativas de quem não está mais na rede" {
    var md: anexacao.Modelo = .init(testing.allocator);
    defer md.deinit();
    var mt: Io.Mutex = .init;
    var m: Malha = undefined;
    novaMalha(&m, &md, &mt, rid_a, vip_a);
    defer m.deinit();
    try m.demandas.put(testing.allocator, 1, 500);
    try m.demandas.put(testing.allocator, 2, 5_000);
    try m.lan_anuncios.put(testing.allocator, 1, .{ .ate_ms = 500 });
    try m.tentativas.put(testing.allocator, 1, .{});
    try m.tentativas.put(testing.allocator, 2, .{});
    try m.tentativas.put(testing.allocator, 3, .{ .andamento = true });
    var presentes: Conjunto = .empty;
    defer presentes.deinit(testing.allocator);
    try presentes.put(testing.allocator, 2, {});
    m.podar(&presentes, 1_000);
    try testing.expect(!m.demandas.contains(1) and m.demandas.contains(2));
    try testing.expectEqual(@as(usize, 0), m.lan_anuncios.count());
    try testing.expect(!m.tentativas.contains(1) and m.tentativas.contains(2) and m.tentativas.contains(3));
}

test "indicaInalcancavel: o desempate e os erros locais não marcam o peer" {
    try testing.expect(indicaInalcancavel(error.Recusado) and indicaInalcancavel(error.SemCaminho) and indicaInalcancavel(error.Timeout));
    try testing.expect(!indicaInalcancavel(error.Desistiu) and !indicaInalcancavel(error.Offline) and !indicaInalcancavel(error.OutOfMemory));
}

/// Um TCP SYN de `de` para a `porta` de `para`.
fn synPara(q: *[ethernet.tam_cabecalho + 40]u8, de: ethernet.No, para: ethernet.No, porta: u16) []const u8 {
    ethernet.montarCabecalho(q, para.mac, de.mac, ethernet.tipo_ipv4);
    ethernet.montarIpv4(q[ethernet.tam_cabecalho..][0..20], de.vip, para.vip, ethernet.proto_tcp, 20);
    const t = q[ethernet.tam_cabecalho + 20 ..];
    @memset(t, 0);
    std.mem.writeInt(u16, t[0..2], 50000, .big);
    std.mem.writeInt(u16, t[2..4], porta, .big);
    t[12] = 0x50;
    t[13] = 0x02;
    return q;
}

test "entregar: o escudo vale para o peer só de redes públicas, e só para ele" {
    var md: anexacao.Modelo = .init(testing.allocator);
    defer md.deinit();
    var mt: Io.Mutex = .init;
    var m: Malha = undefined;
    novaMalha(&m, &md, &mt, rid_a, vip_a);
    defer m.deinit();
    m.configurarEscudo(true, &.{25565});
    var coletor: Coletor = .{};
    defer coletor.deinit();
    const r: Malha.Recepcao = .{ .eu = m.eu, .local = .{ .ctx = &coletor, .escrever = Coletor.escrever } };
    const no_b: ethernet.No = .{ .mac = ethernet.macDoVip(vip_b), .vip = vip_b };
    const e = try testing.allocator.create(Elo);
    defer testing.allocator.destroy(e);
    // O tipo já vem da negociação (`abrirElo`): o escudo vale desde o primeiro quadro.
    e.* = .{ .rid = rid_b, .no = no_b, .cam = undefined, .so_publico = .init(true) };
    var q: [ethernet.tam_cabecalho + 40]u8 = undefined;
    try testing.expect(!m.entregar(e, synPara(&q, no_b, m.eu, 22), r, 0));
    try testing.expectEqual(@as(u64, 1), m.bloqueadosEscudo());
    try testing.expect(m.entregar(e, synPara(&q, no_b, m.eu, 25565), r, 0));
    // Um peer que divide uma rede privada fica fora do escudo.
    e.so_publico.store(false, .monotonic);
    try testing.expect(m.entregar(e, synPara(&q, no_b, m.eu, 22), r, 0));
    try testing.expectEqual(@as(usize, 2), coletor.quadros.items.len);
    try testing.expectEqual(@as(u64, 1), m.bloqueadosEscudo());
}
