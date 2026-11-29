//! O que a interface mostra: este computador, as redes e os peers de cada uma, como o daemon
//! conta. Sem daemon, o modelo fica vazio (`vazio()`). Os dados de `exemplo()` são só para o
//! modo de foto, que confere a tela sem precisar de rede.
const std = @import("std");

/// Como se chega no peer. `online`: ele está online, mas ainda não há canal até ele.
pub const Rota = enum { direta, relay, online, offline };

/// O estado da sessão com o servidor, como o daemon conta. `sem_daemon`: o serviço não está
/// rodando; `exemplo`: os dados do modo de foto.
pub const Conexao = enum { exemplo, sem_daemon, sem_identidade, conectando, online, espera, parado, desligado };

/// Como anda uma transferência de arquivo, como o daemon conta.
pub const EstadoArq = enum { oferta, aguardando, transferindo, verificando, concluida, falhou, recusada, cancelada };

/// Uma transferência de arquivo entre dois larperRadmin. `oferta`: alguém quer mandar um
/// arquivo e espera o aceite daqui; `aguardando`: este computador ofereceu e espera o de lá.
pub const Transferencia = struct {
    id: u32,
    rid: u64,
    peer: []const u8,
    recebendo: bool,
    estado: EstadoArq,
    /// Por que não terminou bem (vazio se terminou ou ainda anda).
    motivo: []const u8 = "",
    nome: []const u8,
    total: u64,
    feitos: u64 = 0,
    bps: u32 = 0,

    pub fn terminada(t: *const Transferencia) bool {
        return switch (t.estado) {
            .concluida, .falhou, .recusada, .cancelada => true,
            .oferta, .aguardando, .transferindo, .verificando => false,
        };
    }

    /// Quanto já foi, de 0 a 1.
    pub fn fracao(t: *const Transferencia) f32 {
        if (t.total == 0) return if (t.estado == .concluida) 1 else 0;
        return @floatCast(@min(1.0, @as(f64, @floatFromInt(t.feitos)) / @as(f64, @floatFromInt(t.total))));
    }
};

pub const Peer = struct {
    nome: []const u8,
    ip: []const u8,
    ipv6: []const u8,
    rota: Rota,
    rid: u64 = 0,
    /// Administrador desta rede.
    admin: bool = false,
    /// Entrou na rede e espera aprovação de um administrador.
    pendente: bool = false,
    /// Latência atual, em ms.
    ping: f32 = 0,
    /// Pacotes perdidos, de 0 a 1.
    perda: f32 = 0,
    /// Jitter (variação de latência), em ms.
    jitter: f32 = 0,
    /// Servidor LAN detectado neste peer (ex.: "Minecraft", porta 25565).
    lan_jogo: []const u8 = "",
    lan_porta: u16 = 0,
    /// Minutos desde que conectou (ou, offline, desde que caiu).
    minutos: u32 = 0,
    /// Bytes por segundo recebidos e enviados.
    rx: f32 = 0,
    tx: f32 = 0,
    /// A latência dos últimos 60 s, um ponto por segundo.
    hist: [60]f32 = @splat(0),
};

pub const Rede = struct {
    nome: []const u8,
    privada: bool,
    peers: []Peer,
    /// Este computador administra a rede: pode expulsar, dar admin e excluir.
    admin: bool = false,
    /// Rede pausada localmente (não disca nem aceita canais dela, sem sair).
    pausada: bool = false,
};

pub const Eu = struct {
    nome: []const u8,
    ip: []const u8,
    ipv6: []const u8,
    /// Latência até o servidor de coordenação.
    servidor_ms: f32,
};

/// Uma rede pública devolvida pela busca.
pub const Busca = struct { nome: []const u8, membros: u32 = 0 };

/// Algo que mudou numa rede. A interface monta a frase no idioma escolhido.
pub const Evento = struct {
    tipo: enum { entrou, direta, relay, saiu, voce, caiu },
    quem: []const u8 = "",
    rede: []const u8 = "",
    /// Há quantos minutos aconteceu.
    minutos: u32,
};

/// O histórico do modelo velho passa para o novo, com os valores de agora no fim: cada estado
/// do daemon (um por segundo, com canais abertos) anda um ponto nos gráficos.
/// Usa índice O(1) por RID para não virar O(N²) em redes públicas grandes.
pub fn herdarHistorico(gpa: std.mem.Allocator, novo: *Modelo, velho: *const Modelo) void {
    var total_velho: usize = 0;
    for (velho.redes) |vr| total_velho += vr.peers.len;
    var mapa: std.AutoHashMapUnmanaged(u64, *const Peer) = .empty;
    defer mapa.deinit(gpa);
    if (total_velho > 0) {
        mapa.ensureTotalCapacity(gpa, @intCast(total_velho)) catch {};
        for (velho.redes) |vr| for (vr.peers) |*vp| {
            if (vp.rid != 0) mapa.put(gpa, vp.rid, vp) catch break;
        };
    }
    for (novo.redes) |r| for (r.peers) |*p| {
        const antigo: ?*const Peer = if (p.rid != 0) mapa.get(p.rid) else blk: {
            for (velho.redes) |vr| for (vr.peers) |*vp| {
                if (std.mem.eql(u8, vp.nome, p.nome)) break :blk vp;
            };
            break :blk null;
        };
        if (antigo) |vp| {
            @memcpy(p.hist[0 .. p.hist.len - 1], vp.hist[1..]);
            p.hist[p.hist.len - 1] = p.ping;
        }
    };
    const n = novo.contar();
    @memcpy(novo.hist_online[0 .. novo.hist_online.len - 1], velho.hist_online[1..]);
    novo.hist_online[novo.hist_online.len - 1] = @floatFromInt(n.online);
    @memcpy(novo.hist_rx[0 .. novo.hist_rx.len - 1], velho.hist_rx[1..]);
    novo.hist_rx[novo.hist_rx.len - 1] = novo.trafego()[0];
}

pub const Modelo = struct {
    eu: Eu,
    redes: []Rede,
    /// Dados inventados, sem daemon: a interface mostra o aviso.
    exemplo: bool,
    conexao: Conexao = .exemplo,
    /// Peers online e bytes recebidos por segundo, no último minuto.
    hist_online: [60]f32 = @splat(0),
    hist_rx: [60]f32 = @splat(0),
    eventos: []const Evento = &.{},
    /// O último aviso do daemon (o resultado de um comando): muda `aviso_n` a cada um.
    aviso: []const u8 = "",
    aviso_n: u64 = 0,
    aviso_ok: bool = false,
    /// O comando que gerou o aviso e a rede de que ele fala, quando o daemon conta (vazio num
    /// aviso espontâneo ou num daemon que ainda não manda): a janela só aceita como resposta
    /// de um pedido o aviso que é dele.
    aviso_cmd: []const u8 = "",
    aviso_rede: []const u8 = "",
    /// Muda a cada estado do daemon (0: o modelo sem daemon): quem guarda índices ou textos
    /// do modelo sabe que precisa procurar de novo.
    geracao: u64 = 0,
    /// A interface virtual, como o daemon conta: "", "ligada", "sem_permissao" ou "indisponivel".
    rede_virtual: []const u8 = "",
    /// As rotas de broadcast e multicast, para a descoberta de jogos na LAN.
    lan: bool = true,
    /// Escudo para redes públicas (firewall de entrada).
    escudo: bool = false,
    escudo_portas: []const u8 = "25565",
    escudo_bloqueados: u64 = 0,
    /// Prioridade DSCP/QoS nos sockets de túnel.
    dscp: bool = true,
    /// DNS mágico `.larper`.
    dns_magico: bool = false,
    dns_ativo: bool = false,
    dns_endereco: []const u8 = "",
    /// Por que o sistema não aceitou o DNS (vazio: aceitou, ou ainda não tentou).
    dns_erro: []const u8 = "",
    /// Painel Web local para celular.
    web_ativo: bool = false,
    web_url: []const u8 = "",
    /// As transferências de arquivo, enviadas e recebidas, e a pasta onde os recebidos ficam.
    transferencias: []const Transferencia = &.{},
    pasta_recebidos: []const u8 = "",
    /// Identidades salvas no daemon e perfil ativo.
    identidade_ativa: []const u8 = "",
    identidades: []const []const u8 = &.{},
    /// A última busca de redes públicas.
    busca: []const Busca = &.{},
    busca_cursor: u64 = 0,
    busca_ok: bool = false,
    busca_erro: []const u8 = "",
    busca_versao: u64 = 0,

    pub const Contagem = struct { total: usize = 0, online: usize = 0, diretas: usize = 0, relay: usize = 0 };

    pub fn contar(m: *const Modelo) Contagem {
        var n: Contagem = .{};
        for (m.redes) |r| for (r.peers) |p| {
            n.total += 1;
            switch (p.rota) {
                .direta => n.diretas += 1,
                .relay => n.relay += 1,
                .online => n.online += 1,
                .offline => {},
            }
        };
        n.online += n.diretas + n.relay;
        return n;
    }

    /// Bytes por segundo somados de todos os peers.
    pub fn trafego(m: *const Modelo) [2]f32 {
        var t: [2]f32 = .{ 0, 0 };
        for (m.redes) |r| for (r.peers) |p| {
            t[0] += p.rx;
            t[1] += p.tx;
        };
        return t;
    }

    /// A latência média dos peers online, segundo a segundo.
    pub fn mediaLatencia(m: *const Modelo, out: *[60]f32) f32 {
        out.* = @splat(0);
        var n: f32 = 0;
        for (m.redes) |r| for (r.peers) |p| {
            if (p.rota == .offline or p.rota == .online) continue;
            n += 1;
            for (out, p.hist) |*o, h| o.* += h;
        };
        if (n == 0) return 0;
        for (out) |*o| o.* /= n;
        return out[59];
    }
};

var lan = [_]Peer{
    .{ .nome = "ana-notebook", .ip = "26.14.88.21", .ipv6 = "fdfd::1a0e:5815", .rota = .direta, .ping = 12, .minutos = 134, .rx = 812_000, .tx = 96_000 },
    .{ .nome = "bruno-desktop", .ip = "26.14.90.7", .ipv6 = "fdfd::1a0e:5a07", .rota = .direta, .ping = 27, .minutos = 51, .rx = 240_000, .tx = 181_000 },
    .{ .nome = "servidor-mine", .ip = "26.14.91.130", .ipv6 = "fdfd::1a0e:5b82", .rota = .relay, .ping = 64, .perda = 0.004, .minutos = 380, .rx = 96_000, .tx = 44_000 },
    .{ .nome = "duda-laptop", .ip = "26.14.95.2", .ipv6 = "fdfd::1a0e:5f02", .rota = .direta, .ping = 19, .minutos = 12, .rx = 18_000, .tx = 9_000 },
    .{ .nome = "caio-pc", .ip = "26.14.93.44", .ipv6 = "fdfd::1a0e:5d2c", .rota = .offline, .minutos = 22 },
};
var jogo = [_]Peer{
    .{ .nome = "lucas-gamer", .ip = "26.31.4.18", .ipv6 = "fdfd::1a1f:0412", .rota = .direta, .ping = 18, .minutos = 47, .rx = 64_000, .tx = 52_000 },
    .{ .nome = "biel", .ip = "26.31.7.200", .ipv6 = "fdfd::1a1f:07c8", .rota = .relay, .ping = 88, .perda = 0.012, .minutos = 47, .rx = 31_000, .tx = 29_000 },
    .{ .nome = "teteu", .ip = "26.31.9.61", .ipv6 = "fdfd::1a1f:093d", .rota = .direta, .ping = 35, .minutos = 8, .rx = 22_000, .tx = 20_000 },
    .{ .nome = "marina-pc", .ip = "26.31.12.9", .ipv6 = "fdfd::1a1f:0c09", .rota = .offline, .minutos = 190 },
};
var casa = [_]Peer{
    .{ .nome = "nas-casa", .ip = "26.52.0.10", .ipv6 = "fdfd::1a34:000a", .rota = .direta, .ping = 4, .minutos = 2880, .rx = 4_100, .tx = 2_300 },
    .{ .nome = "notebook-firma", .ip = "26.52.0.33", .ipv6 = "fdfd::1a34:0021", .rota = .direta, .ping = 31, .minutos = 95, .rx = 12_000, .tx = 7_500 },
    .{ .nome = "vm-dev", .ip = "26.52.1.2", .ipv6 = "fdfd::1a34:0102", .rota = .offline, .minutos = 640 },
};
var redes = [_]Rede{
    .{ .nome = "lan-party-2026", .privada = true, .peers = &lan },
    .{ .nome = "Factorio do fds", .privada = false, .peers = &jogo },
    .{ .nome = "casa", .privada = true, .peers = &casa },
};

/// Sem daemon: ninguém, nada.
pub fn vazio() Modelo {
    return .{ .eu = .{ .nome = "", .ip = "", .ipv6 = "", .servidor_ms = 0 }, .redes = &.{}, .exemplo = false, .conexao = .sem_daemon };
}

/// Os dados de exemplo, com um histórico de latência inventado (o mesmo a cada abertura).
pub fn exemplo() Modelo {
    var prng = std.Random.DefaultPrng.init(0x1a2b3c);
    const r = prng.random();
    for (&redes) |*rd| for (rd.peers) |*p| {
        if (p.rota == .offline) continue;
        var v = p.ping;
        for (&p.hist, 0..) |*h, i| {
            v += (r.float(f32) - 0.5) * p.ping * 0.3;
            // O relay oscila mais, com picos de vez em quando.
            if (p.rota == .relay and r.float(f32) < 0.08) v += p.ping * 0.6;
            v = std.math.clamp(v, p.ping * 0.6, p.ping * 1.8);
            h.* = if (i == p.hist.len - 1) p.ping else v;
        }
    };
    var m: Modelo = .{
        .eu = .{ .nome = "larper-pc", .ip = "26.14.88.3", .ipv6 = "fdfd::1a0e:5803", .servidor_ms = 41 },
        .redes = &redes,
        .exemplo = true,
        .eventos = &eventos,
        .busca = &buscas_exemplo,
        .busca_ok = true,
        .busca_cursor = 42,
    };
    const n = m.contar();
    const rx = m.trafego()[0];
    var v: f32 = 1;
    for (&m.hist_online, &m.hist_rx, 0..) |*o, *t, i| {
        // Um peer caiu há uns 20 s e outro entrou há 12.
        o.* = @floatFromInt(if (i < 40) n.online else if (i < 48) n.online - 1 else n.online);
        v = std.math.clamp(v + (r.float(f32) - 0.5) * 0.18, 0.6, 1.4);
        t.* = rx * v;
    }
    m.hist_rx[59] = rx;
    return m;
}

/// Os cartões de transferência do modo de foto: uma oferta, uma em andamento, uma recebida e
/// uma que ninguém respondeu.
pub const transferencias_exemplo = [_]Transferencia{
    .{ .id = 1, .rid = 0, .peer = "bruno-desktop", .recebendo = true, .estado = .oferta, .nome = "modpack-cobblemon-1.21.zip", .total = 412 * 1024 * 1024 },
    .{ .id = 2, .rid = 0, .peer = "lucas-gamer", .recebendo = false, .estado = .transferindo, .nome = "mundo-survival.zip", .total = 186 * 1024 * 1024, .feitos = 71 * 1024 * 1024, .bps = 3 * 1024 * 1024 + 300 * 1024 },
    .{ .id = 3, .rid = 0, .peer = "servidor-mine", .recebendo = true, .estado = .concluida, .nome = "shaders-complementary.zip", .total = 38 * 1024 * 1024, .feitos = 38 * 1024 * 1024 },
    .{ .id = 4, .rid = 0, .peer = "ana", .recebendo = false, .estado = .falhou, .motivo = "sem_resposta", .nome = "config.txt", .total = 2048 },
};

const buscas_exemplo = [_]Busca{
    .{ .nome = "Minecraft Brasil Survival 1.21", .membros = 14 },
    .{ .nome = "Project Zomboid BR - Coop", .membros = 28 },
    .{ .nome = "Terraria Calamity FDS", .membros = 42 },
    .{ .nome = "CS 1.6 Mix Nostalgia", .membros = 67 },
    .{ .nome = "Left 4 Dead 2 Versus SA", .membros = 112 },
    .{ .nome = "Warcraft III Custom Maps", .membros = 138 },
    .{ .nome = "Age of Empires II DE Lobby", .membros = 186 },
    .{ .nome = "Garry's Mod DarkRP BR", .membros = 224 },
};

const eventos = [_]Evento{
    .{ .tipo = .direta, .quem = "ana-notebook", .minutos = 2 },
    .{ .tipo = .relay, .quem = "servidor-mine", .minutos = 6 },
    .{ .tipo = .entrou, .quem = "teteu", .rede = "Factorio do fds", .minutos = 8 },
    .{ .tipo = .entrou, .quem = "duda-laptop", .rede = "lan-party-2026", .minutos = 12 },
    .{ .tipo = .saiu, .quem = "caio-pc", .rede = "lan-party-2026", .minutos = 22 },
    .{ .tipo = .voce, .rede = "Factorio do fds", .minutos = 47 },
};
