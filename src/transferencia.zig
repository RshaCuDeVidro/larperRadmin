//! Envio de arquivos entre dois larperRadmin pelo canal de peer, em registros `kind 0x4c46`
//! (extensão nossa: um peer oficial ignora kinds que não conhece, spec 03 §8.1).
//!
//! Quem envia oferece; quem recebe aceita ou recusa. Os blocos só vêm depois do aceite, são
//! gravados num `.part` conferindo offset e tamanho, e o arquivo só ganha o nome final (sem
//! sobrescrever nada) se o CRC32 bater. Quem recebe devolve um recibo: sem ele, quem envia não
//! diz "entregue". Um peer que não responde à oferta (o Radmin oficial, por exemplo) vira
//! "sem resposta" quando o prazo acaba.
//!
//! Toda mensagem começa com `[op:u8][id:u32be]`; o `id` é escolhido por quem envia:
//!
//!   1 oferta   [total:u64be][nlen:u16be][nome]   quem envia → quem recebe
//!   2 bloco    [offset:u64be][dados]             quem envia → quem recebe
//!   3 fim      [crc32:u32be]                     quem envia → quem recebe
//!   4 aceite                                     quem recebe → quem envia
//!   5 desiste  [motivo:u8]                       quem envia → quem recebe
//!   6 recibo   [ok:u8]                           quem recebe → quem envia
//!   7 recusa   [motivo:u8]                       quem recebe → quem envia
//!
//! A `Mesa` não tem trava: quem a usa (a malha) a protege, e os envios pelo canal acontecem fora
//! dela, com as `Saida`s que ela devolve.
const std = @import("std");
const Io = std.Io;

pub const Op = enum(u8) { oferta = 1, bloco = 2, fim = 3, aceite = 4, desiste = 5, recibo = 6, recusa = 7, _ };

/// O motivo de uma transferência não ter terminado bem. Os de 1 a 11 vão no fio; os outros são
/// só locais.
pub const Motivo = enum(u8) {
    nenhum = 0,
    recusou = 1,
    cancelou = 2,
    expirou = 3,
    ocupado = 4,
    disco = 5,
    dados = 6,
    corrompido = 7,
    parou = 8,
    /// Locais: a oferta ou o recibo não vieram no prazo, ou o canal caiu no meio.
    sem_resposta = 20,
    sem_recibo = 21,
    tunel = 22,
    _,

    /// O nome que a janela recebe. O motivo de uma recusa vem do peer: um valor que não
    /// conhecemos vira "outro" (o `@tagName` dele não existe).
    pub fn nome(m: Motivo) []const u8 {
        return switch (m) {
            .nenhum => "",
            .recusou, .cancelou, .expirou, .ocupado, .disco, .dados, .corrompido, .parou, .sem_resposta, .sem_recibo, .tunel => @tagName(m),
            _ => "outro",
        };
    }
};

pub const Estado = enum {
    /// Quem recebe: a oferta espera a decisão de quem usa este computador.
    oferta,
    /// Quem envia: a oferta espera a decisão do outro lado.
    aguardando,
    transferindo,
    /// Quem envia: o fim foi mandado e o recibo ainda não veio.
    verificando,
    concluida,
    falhou,
    recusada,
    cancelada,
};

/// Os dados de cada bloco (o registro inteiro fica bem abaixo do limite do canal, e um bloco
/// pequeno não segura os quadros da rede virtual por muito tempo na fila do mesmo canal).
pub const max_bloco = 16 * 1024;
pub const cabecalho_bloco = 1 + 4 + 8;
/// O nome mais longo que se oferece, e o mais longo que se grava (sem o " (n)" de desempate).
pub const max_nome_envio = 200;
pub const max_nome = 120;
pub const max_total: u64 = 1 << 40;
/// A maior mensagem que não é bloco: a oferta com o nome mais longo.
pub const max_controle = 1 + 4 + 8 + 2 + max_nome_envio;

pub const max_itens = 16;
/// Ofertas pendentes de um mesmo peer, e recebimentos em andamento ao todo.
pub const max_ofertas_por_peer = 2;
pub const max_recebendo = 8;

/// Tempo para quem recebe decidir; quem envia espera um pouco mais.
pub const prazo_oferta_ms = 120_000;
/// Uma transferência sem um bloco novo por este tempo é dada como parada.
pub const prazo_parado_ms = 60_000;
pub const prazo_recibo_ms = 30_000;
/// Por quanto tempo uma transferência terminada continua na lista.
pub const guardar_ms = 10 * 60_000;

const sufixo_part = ".part";
/// O nome gravado mais o " (999)" de desempate.
const max_nome_final = max_nome + 6;

pub const Transferencia = struct {
    id: u32,
    rid: u64,
    recebendo: bool,
    estado: Estado,
    motivo: Motivo = .nenhum,
    nome_buf: [max_nome_final]u8 = undefined,
    nome_len: u8 = 0,
    total: u64,
    feitos: u64 = 0,
    /// O fim do prazo da espera atual (oferta, aceite ou recibo).
    prazo_ms: i64 = 0,
    /// O último sinal de vida (um bloco, o aceite) e quando terminou.
    ultimo_ms: i64,
    fim_ms: i64 = 0,
    bps: u32 = 0,
    feitos_antes: u64 = 0,
    /// Só de quem recebe, depois do aceite: a pasta, o `.part` aberto e o CRC do que chegou.
    pasta: ?Io.Dir = null,
    arquivo: ?Io.File = null,
    part_buf: [max_nome_final + sufixo_part.len]u8 = undefined,
    part_len: u8 = 0,
    crc: std.hash.Crc32 = .init(),

    pub fn nome(t: *const Transferencia) []const u8 {
        return t.nome_buf[0..t.nome_len];
    }

    pub fn terminada(t: *const Transferencia) bool {
        return terminal(t.estado);
    }

    fn part(t: *const Transferencia) []const u8 {
        return t.part_buf[0..t.part_len];
    }
};

pub fn terminal(e: Estado) bool {
    return switch (e) {
        .concluida, .falhou, .recusada, .cancelada => true,
        .oferta, .aguardando, .transferindo, .verificando => false,
    };
}

/// Uma cópia do que a janela precisa ver, sem os recursos abertos.
pub const Vista = struct {
    id: u32,
    rid: u64,
    recebendo: bool,
    estado: Estado,
    motivo: Motivo,
    nome_buf: [max_nome_final]u8,
    nome_len: u8,
    total: u64,
    feitos: u64,
    bps: u32,

    pub fn nome(v: *const Vista) []const u8 {
        return v.nome_buf[0..v.nome_len];
    }

    fn de(t: *const Transferencia) Vista {
        return .{
            .id = t.id,
            .rid = t.rid,
            .recebendo = t.recebendo,
            .estado = t.estado,
            .motivo = t.motivo,
            .nome_buf = t.nome_buf,
            .nome_len = t.nome_len,
            .total = t.total,
            .feitos = t.feitos,
            .bps = t.bps,
        };
    }
};

/// Algo que vale um aviso a quem usa o computador.
pub const Aviso = struct {
    tipo: enum { oferta, recebido, entregue, recusado, falhou },
    vista: Vista,
};

/// Uma resposta curta para mandar ao peer pelo canal (aceite, recusa, desiste, recibo).
pub const Saida = struct {
    buf: [6]u8 = undefined,
    len: u8 = 0,

    pub fn bytes(s: *const Saida) []const u8 {
        return s.buf[0..s.len];
    }

    fn por(s: *Saida, op: Op, id: u32, extra: ?u8) void {
        s.buf[0] = @backingInt(op);
        std.mem.writeInt(u32, s.buf[1..5], id, .big);
        s.len = 5;
        if (extra) |x| {
            s.buf[5] = x;
            s.len = 6;
        }
    }

    fn recusa(s: *Saida, id: u32, m: Motivo) void {
        s.por(.recusa, id, @backingInt(m));
    }

    fn desiste(s: *Saida, id: u32, m: Motivo) void {
        s.por(.desiste, id, @backingInt(m));
    }
};

/// As respostas que o `passo` gera (uma por transferência, no máximo).
pub const Saidas = struct {
    itens: [max_itens]struct { rid: u64, saida: Saida } = undefined,
    n: usize = 0,

    fn por(ss: *Saidas, rid: u64, s: Saida) void {
        if (ss.n == ss.itens.len) return;
        ss.itens[ss.n] = .{ .rid = rid, .saida = s };
        ss.n += 1;
    }
};

pub const Mesa = struct {
    io: Io,
    itens: [max_itens]?Transferencia = @splat(null),
    proximo_id: u32 = 1,
    ultimo_passo_ms: i64 = 0,

    pub fn init(io: Io) Mesa {
        var r: [4]u8 = undefined;
        io.random(&r);
        return .{ .io = io, .proximo_id = std.mem.readInt(u32, &r, .little) | 1 };
    }

    /// Fecha tudo; um `.part` pela metade é apagado.
    pub fn deinit(m: *Mesa, agora: i64) void {
        for (&m.itens) |*it| if (it.*) |*t| {
            if (!t.terminada()) m.encerrar(t, .falhou, .cancelou, agora);
            it.* = null;
        };
    }

    // --- Quem envia --------------------------------------------------------------------------

    /// Registra uma oferta e devolve o id e a mensagem a mandar ao peer.
    pub fn oferecer(m: *Mesa, rid: u64, nome: []const u8, total: u64, agora: i64, out: *[max_controle]u8) error{ NomeInvalido, Grande, Cheia }!struct { id: u32, msg: []const u8 } {
        if (nome.len == 0 or nome.len > max_nome_envio) return error.NomeInvalido;
        if (total > max_total) return error.Grande;
        const vaga = m.lugarLivre() orelse return error.Cheia;
        var id = m.proximo_id;
        if (id == 0) id = 1;
        m.proximo_id = id +% 1;

        var t: Transferencia = .{ .id = id, .rid = rid, .recebendo = false, .estado = .aguardando, .total = total, .ultimo_ms = agora, .prazo_ms = agora + prazo_oferta_ms + 10_000 };
        t.nome_len = @intCast(limparNome(nome, t.nome_buf[0..max_nome]).len);
        vaga.* = t;

        out[0] = @backingInt(Op.oferta);
        std.mem.writeInt(u32, out[1..5], id, .big);
        std.mem.writeInt(u64, out[5..13], total, .big);
        std.mem.writeInt(u16, out[13..15], @intCast(nome.len), .big);
        @memcpy(out[15..][0..nome.len], nome);
        return .{ .id = id, .msg = out[0 .. 15 + nome.len] };
    }

    pub fn estadoEnvio(m: *Mesa, rid: u64, id: u32) ?Estado {
        const t = m.achar(rid, id, false) orelse return null;
        return t.estado;
    }

    /// Mais `feitos` bytes saíram pelo canal.
    pub fn progressoEnvio(m: *Mesa, rid: u64, id: u32, feitos: u64, agora: i64) void {
        const t = m.achar(rid, id, false) orelse return;
        if (t.estado != .transferindo) return;
        t.feitos = feitos;
        t.ultimo_ms = agora;
    }

    /// Marca a espera do recibo; chame antes de mandar o fim (o recibo pode chegar logo).
    pub fn fimEnviado(m: *Mesa, rid: u64, id: u32, agora: i64) bool {
        const t = m.achar(rid, id, false) orelse return false;
        if (t.estado != .transferindo) return false;
        t.estado = .verificando;
        t.prazo_ms = agora + prazo_recibo_ms;
        return true;
    }

    /// O envio parou deste lado (o arquivo mudou, o canal caiu). `saida`, se vier, recebe o
    /// aviso ao peer para ele largar o `.part`.
    pub fn falharEnvio(m: *Mesa, rid: u64, id: u32, motivo: Motivo, agora: i64, saida: ?*Saida) void {
        const t = m.achar(rid, id, false) orelse return;
        if (t.terminada()) return;
        if (saida) |s| s.desiste(id, motivo);
        m.encerrar(t, .falhou, motivo, agora);
    }

    // --- Quem recebe -------------------------------------------------------------------------

    /// Aceita uma oferta: reserva um nome livre em `pasta` e cria o `.part`. A `pasta` passa a
    /// ser da mesa (fechada quando a transferência termina, ou já aqui, se der erro). `saida`
    /// recebe o aceite, ou a recusa se não deu para gravar.
    pub fn aceitar(m: *Mesa, rid: u64, id: u32, pasta: Io.Dir, agora: i64, saida: *Saida) error{ Desconhecida, ForaDeHora, Disco }!void {
        const t = m.achar(rid, id, true) orelse {
            pasta.close(m.io);
            return error.Desconhecida;
        };
        if (t.estado != .oferta) {
            pasta.close(m.io);
            return error.ForaDeHora;
        }
        t.pasta = pasta;
        const r = reservar(m.io, pasta, t.nome(), &t.part_buf) catch {
            m.encerrar(t, .falhou, .disco, agora);
            saida.recusa(id, .disco);
            return error.Disco;
        };
        t.arquivo = r.arquivo;
        t.part_len = @intCast(r.len);
        t.estado = .transferindo;
        t.ultimo_ms = agora;
        saida.por(.aceite, id, null);
    }

    // --- Os dois lados -----------------------------------------------------------------------

    /// Recusa uma oferta ou cancela uma transferência em andamento, dos dois lados. Devolve
    /// falso se não havia o que cancelar.
    pub fn cancelar(m: *Mesa, rid: u64, id: u32, recebendo: bool, agora: i64, saida: *Saida) bool {
        const t = m.achar(rid, id, recebendo) orelse return false;
        if (t.terminada()) return false;
        if (recebendo) {
            const era_oferta = t.estado == .oferta;
            const motivo: Motivo = if (era_oferta) .recusou else .cancelou;
            saida.recusa(id, motivo);
            m.encerrar(t, if (era_oferta) .recusada else .cancelada, motivo, agora);
        } else {
            saida.desiste(id, .cancelou);
            m.encerrar(t, .cancelada, .cancelou, agora);
        }
        return true;
    }

    /// Tira da lista uma transferência terminada.
    pub fn dispensar(m: *Mesa, rid: u64, id: u32, recebendo: bool) void {
        for (&m.itens) |*it| if (it.*) |*t| {
            if (t.rid == rid and t.id == id and t.recebendo == recebendo and t.terminada()) it.* = null;
        };
    }

    /// O canal com `rid` fechou: o que estava com ele falha (o `.part` some).
    pub fn tunelCaiu(m: *Mesa, rid: u64, agora: i64) void {
        for (&m.itens) |*it| if (it.*) |*t| {
            if (t.rid == rid and !t.terminada()) m.encerrar(t, .falhou, .tunel, agora);
        };
    }

    /// Uma mensagem do peer `rid`. `saida` recebe a resposta, se houver.
    pub fn receber(m: *Mesa, rid: u64, p: []const u8, agora: i64, saida: *Saida) ?Aviso {
        if (p.len < 5) return null;
        const op: Op = @fromBackingInt(p[0]);
        const id = std.mem.readInt(u32, p[1..5], .big);
        const r = p[5..];
        switch (op) {
            .oferta => return m.oferta(rid, id, r, agora, saida),
            .bloco => return m.bloco(rid, id, r, agora, saida),
            .fim => return m.fim(rid, id, r, agora, saida),
            .desiste => {
                const t = m.achar(rid, id, true) orelse return null;
                if (t.terminada()) return null;
                m.encerrar(t, .cancelada, motivoDe(r), agora);
                return .{ .tipo = .falhou, .vista = .de(t) };
            },
            .aceite => {
                const t = m.achar(rid, id, false) orelse return null;
                if (t.estado != .aguardando) return null;
                t.estado = .transferindo;
                t.ultimo_ms = agora;
                return null;
            },
            .recusa => {
                const t = m.achar(rid, id, false) orelse return null;
                if (t.terminada()) return null;
                const motivo = motivoDe(r);
                const estado: Estado = switch (motivo) {
                    .recusou => .recusada,
                    .cancelou => .cancelada,
                    else => .falhou,
                };
                m.encerrar(t, estado, motivo, agora);
                return .{ .tipo = if (estado == .falhou) .falhou else .recusado, .vista = .de(t) };
            },
            .recibo => {
                const t = m.achar(rid, id, false) orelse return null;
                if (t.estado != .verificando) return null;
                const ok = r.len >= 1 and r[0] == 1;
                m.encerrar(t, if (ok) .concluida else .falhou, if (ok) .nenhum else .corrompido, agora);
                return .{ .tipo = if (ok) .entregue else .falhou, .vista = .de(t) };
            },
            _ => return null,
        }
    }

    /// Os prazos (a cada segundo, mais ou menos): ofertas sem decisão, transferências paradas,
    /// recibos que não vieram. Também mede a taxa e limpa da lista o que terminou há tempo.
    pub fn passo(m: *Mesa, agora: i64, saidas: *Saidas) void {
        const dt: u64 = @intCast(@max(1, agora - m.ultimo_passo_ms));
        m.ultimo_passo_ms = agora;
        for (&m.itens) |*it| if (it.*) |*t| {
            if (t.terminada()) {
                if (agora - t.fim_ms >= guardar_ms) it.* = null;
                continue;
            }
            t.bps = @intCast(@min(std.math.maxInt(u32), (t.feitos -| t.feitos_antes) * 1000 / dt));
            t.feitos_antes = t.feitos;
            var s: Saida = .{};
            switch (t.estado) {
                .oferta => if (agora >= t.prazo_ms) {
                    s.recusa(t.id, .expirou);
                    m.encerrar(t, .falhou, .expirou, agora);
                },
                .aguardando => if (agora >= t.prazo_ms) {
                    s.desiste(t.id, .expirou);
                    m.encerrar(t, .falhou, .sem_resposta, agora);
                },
                .verificando => if (agora >= t.prazo_ms) m.encerrar(t, .falhou, .sem_recibo, agora),
                .transferindo => if (agora - t.ultimo_ms >= prazo_parado_ms) {
                    if (t.recebendo) s.recusa(t.id, .parou) else s.desiste(t.id, .parou);
                    m.encerrar(t, .falhou, .parou, agora);
                },
                .concluida, .falhou, .recusada, .cancelada => unreachable,
            }
            if (s.len > 0) saidas.por(t.rid, s);
        };
    }

    /// As transferências, na ordem em que entraram.
    pub fn listar(m: *const Mesa, out: []Vista) []Vista {
        var n: usize = 0;
        for (&m.itens) |*it| if (it.*) |*t| {
            if (n == out.len) break;
            out[n] = .de(t);
            n += 1;
        };
        return out[0..n];
    }

    // --- Por dentro --------------------------------------------------------------------------

    fn oferta(m: *Mesa, rid: u64, id: u32, r: []const u8, agora: i64, saida: *Saida) ?Aviso {
        if (r.len < 10) return null;
        const total = std.mem.readInt(u64, r[0..8], .big);
        const nlen = std.mem.readInt(u16, r[8..10], .big);
        if (nlen == 0 or nlen > r.len - 10) return null;
        if (m.achar(rid, id, true) != null) return null;
        if (total > max_total or nlen > max_nome_envio) {
            saida.recusa(id, .dados);
            return null;
        }
        var pendentes: usize = 0;
        var recebendo: usize = 0;
        for (&m.itens) |*it| if (it.*) |*t| {
            if (!t.recebendo or t.terminada()) continue;
            recebendo += 1;
            if (t.rid == rid and t.estado == .oferta) pendentes += 1;
        };
        const vaga = if (pendentes < max_ofertas_por_peer and recebendo < max_recebendo) m.lugarLivre() else null;
        const v = vaga orelse {
            saida.recusa(id, .ocupado);
            return null;
        };
        var t: Transferencia = .{ .id = id, .rid = rid, .recebendo = true, .estado = .oferta, .total = total, .ultimo_ms = agora, .prazo_ms = agora + prazo_oferta_ms };
        t.nome_len = @intCast(limparNome(r[10..][0..nlen], t.nome_buf[0..max_nome]).len);
        v.* = t;
        return .{ .tipo = .oferta, .vista = .de(&v.*.?) };
    }

    fn bloco(m: *Mesa, rid: u64, id: u32, r: []const u8, agora: i64, saida: *Saida) ?Aviso {
        const t = m.achar(rid, id, true) orelse return null;
        if (t.terminada()) return null;
        // Um bloco antes do aceite, fora de ordem, vazio ou além do total anunciado encerra.
        const ok = t.estado == .transferindo and r.len > 8 and
            std.mem.readInt(u64, r[0..8], .big) == t.feitos and r.len - 8 <= t.total - t.feitos;
        if (!ok) return m.falharRecebimento(t, .dados, agora, saida);
        const dados = r[8..];
        t.arquivo.?.writePositionalAll(m.io, dados, t.feitos) catch return m.falharRecebimento(t, .disco, agora, saida);
        t.crc.update(dados);
        t.feitos += dados.len;
        t.ultimo_ms = agora;
        return null;
    }

    fn fim(m: *Mesa, rid: u64, id: u32, r: []const u8, agora: i64, saida: *Saida) ?Aviso {
        const t = m.achar(rid, id, true) orelse return null;
        if (t.terminada()) return null;
        if (t.estado != .transferindo or r.len < 4 or t.feitos != t.total) return m.falharRecebimento(t, .dados, agora, saida);
        if (t.crc.final() != std.mem.readInt(u32, r[0..4], .big)) {
            saida.por(.recibo, id, 0);
            m.encerrar(t, .falhou, .corrompido, agora);
            return .{ .tipo = .falhou, .vista = .de(t) };
        }
        t.arquivo.?.close(m.io);
        t.arquivo = null;
        // O nome reservado no aceite, ou outro livre se alguém o ocupou nesse meio-tempo.
        const pasta = t.pasta.?;
        var final = t.part()[0 .. t.part_len - sufixo_part.len];
        var livre_buf: [max_nome_final]u8 = undefined;
        if (existe(m.io, pasta, final)) final = nomeLivre(m.io, pasta, t.nome(), &livre_buf) orelse
            return m.falharRecebimento(t, .disco, agora, saida);
        pasta.rename(t.part(), pasta, final, m.io) catch return m.falharRecebimento(t, .disco, agora, saida);
        @memcpy(t.nome_buf[0..final.len], final);
        t.nome_len = @intCast(final.len);
        t.part_len = 0;
        saida.por(.recibo, id, 1);
        m.encerrar(t, .concluida, .nenhum, agora);
        return .{ .tipo = .recebido, .vista = .de(t) };
    }

    fn falharRecebimento(m: *Mesa, t: *Transferencia, motivo: Motivo, agora: i64, saida: *Saida) Aviso {
        saida.recusa(t.id, motivo);
        m.encerrar(t, .falhou, motivo, agora);
        return .{ .tipo = .falhou, .vista = .de(t) };
    }

    /// Fecha o que a transferência tem aberto e apaga o `.part` que sobrou.
    fn encerrar(m: *Mesa, t: *Transferencia, estado: Estado, motivo: Motivo, agora: i64) void {
        if (t.arquivo) |f| f.close(m.io);
        t.arquivo = null;
        if (t.pasta) |p| {
            if (t.part_len > 0) p.deleteFile(m.io, t.part()) catch {};
            p.close(m.io);
        }
        t.pasta = null;
        t.part_len = 0;
        t.estado = estado;
        t.motivo = motivo;
        t.fim_ms = agora;
        t.bps = 0;
    }

    fn achar(m: *Mesa, rid: u64, id: u32, recebendo: bool) ?*Transferencia {
        for (&m.itens) |*it| if (it.*) |*t| {
            if (t.rid == rid and t.id == id and t.recebendo == recebendo) return t;
        };
        return null;
    }

    /// Um lugar livre, ou o da transferência que terminou há mais tempo.
    fn lugarLivre(m: *Mesa) ?*?Transferencia {
        var velho: ?*?Transferencia = null;
        for (&m.itens) |*it| {
            const t = if (it.*) |*t| t else return it;
            if (t.terminada() and (velho == null or t.fim_ms < velho.?.*.?.fim_ms)) velho = it;
        }
        return velho;
    }
};

/// A recusa de uma oferta que nem entra na mesa (o escudo, por exemplo). `null` se `p` não é
/// uma oferta.
pub fn recusarDireto(p: []const u8, motivo: Motivo) ?Saida {
    if (p.len < 5 or p[0] != @backingInt(Op.oferta)) return null;
    var s: Saida = .{};
    s.recusa(std.mem.readInt(u32, p[1..5], .big), motivo);
    return s;
}

fn motivoDe(r: []const u8) Motivo {
    return if (r.len >= 1) @fromBackingInt(r[0]) else .nenhum;
}

/// O cabeçalho de um bloco cujos `n` bytes de dados já estão em `buf[cabecalho_bloco..]`.
pub fn montarBloco(buf: []u8, id: u32, offset: u64, n: usize) []const u8 {
    buf[0] = @backingInt(Op.bloco);
    std.mem.writeInt(u32, buf[1..5], id, .big);
    std.mem.writeInt(u64, buf[5..13], offset, .big);
    return buf[0 .. cabecalho_bloco + n];
}

pub fn montarFim(buf: *[9]u8, id: u32, crc: u32) []const u8 {
    buf[0] = @backingInt(Op.fim);
    std.mem.writeInt(u32, buf[1..5], id, .big);
    std.mem.writeInt(u32, buf[5..9], crc, .big);
    return buf;
}

// --- Nomes ---------------------------------------------------------------------------------

/// Um nome de arquivo seguro para gravar a partir do que o peer mandou: só o último componente
/// (separado por `/` ou `\`), sem controles, sem os caracteres que o Windows recusa, sem os de
/// direção do Unicode (que disfarçam a extensão), sem ponto ou espaço nas pontas, sem os nomes
/// reservados do Windows e com no máximo `out.len` bytes, cortando o nome antes da extensão.
pub fn limparNome(nome: []const u8, out: []u8) []const u8 {
    const base = if (std.mem.findLastAny(u8, nome, "/\\")) |i| nome[i + 1 ..] else nome;
    var tmp: [max_nome_envio + 8]u8 = undefined;
    var n: usize = 0;
    var i: usize = 0;
    while (i < base.len and n + 4 <= tmp.len) {
        const len = std.unicode.utf8ByteSequenceLength(base[i]) catch 0;
        const cp: ?u21 = if (len == 0 or i + len > base.len) null else std.unicode.utf8Decode(base[i..][0..len]) catch null;
        const c = cp orelse {
            tmp[n] = '_';
            n += 1;
            i += 1;
            continue;
        };
        const seq = base[i..][0..len];
        i += len;
        if (c < 0x20 or c == 0x7f or (c >= 0x80 and c < 0xa0)) continue;
        if (c == 0x200e or c == 0x200f or (c >= 0x202a and c <= 0x202e) or (c >= 0x2066 and c <= 0x2069)) continue;
        if (c < 0x80 and std.mem.findScalar(u8, "<>:\"/\\|?*", @intCast(c)) != null) {
            tmp[n] = '_';
            n += 1;
            continue;
        }
        @memcpy(tmp[n..][0..len], seq);
        n += len;
    }
    var limpo = std.mem.trim(u8, tmp[0..n], " .");
    if (limpo.len == 0) limpo = "arquivo";

    // CON, NUL, COM1... com qualquer extensão são dispositivos no Windows.
    const tronco = limpo[0 .. std.mem.findScalar(u8, limpo, '.') orelse limpo.len];
    const reservado = for ([_][]const u8{ "CON", "PRN", "AUX", "NUL" }) |r| {
        if (std.ascii.eqlIgnoreCase(tronco, r)) break true;
    } else tronco.len == 4 and (std.ascii.eqlIgnoreCase(tronco[0..3], "COM") or std.ascii.eqlIgnoreCase(tronco[0..3], "LPT")) and
        tronco[3] >= '1' and tronco[3] <= '9';
    const prefixo: []const u8 = if (reservado) "_" else "";

    if (prefixo.len + limpo.len <= out.len) {
        @memcpy(out[0..prefixo.len], prefixo);
        @memcpy(out[prefixo.len..][0..limpo.len], limpo);
        return out[0 .. prefixo.len + limpo.len];
    }
    // Longo demais: corta o tronco num limite de UTF-8 e guarda a extensão (se for curta).
    const ponto = std.mem.findScalarLast(u8, limpo, '.');
    const ext = if (ponto) |p| (if (p > 0 and limpo.len - p <= 16) limpo[p..] else "") else "";
    var corte = out.len - prefixo.len - ext.len;
    while (corte > 0 and (limpo[corte] & 0xc0) == 0x80) corte -= 1;
    const resto = std.mem.trimEnd(u8, limpo[0..corte], " .");
    @memcpy(out[0..prefixo.len], prefixo);
    @memcpy(out[prefixo.len..][0..resto.len], resto);
    @memcpy(out[prefixo.len + resto.len ..][0..ext.len], ext);
    return out[0 .. prefixo.len + resto.len + ext.len];
}

fn existe(io: Io, pasta: Io.Dir, nome: []const u8) bool {
    _ = pasta.statFile(io, nome, .{ .follow_symlinks = false }) catch |e| return e != error.FileNotFound;
    return true;
}

/// `nome`, ou `tronco (n).ext` com o menor n que não exista em `pasta` (nem com `.part`).
fn candidato(nome: []const u8, n: u32, out: []u8) []const u8 {
    if (n == 0) {
        @memcpy(out[0..nome.len], nome);
        return out[0..nome.len];
    }
    const ponto = std.mem.findScalarLast(u8, nome, '.');
    const p = if (ponto) |x| (if (x > 0) x else nome.len) else nome.len;
    return std.fmt.bufPrint(out, "{s} ({d}){s}", .{ nome[0..p], n, nome[p..] }) catch unreachable;
}

fn nomeLivre(io: Io, pasta: Io.Dir, nome: []const u8, out: *[max_nome_final]u8) ?[]const u8 {
    var n: u32 = 0;
    while (n < 1000) : (n += 1) {
        const c = candidato(nome, n, out);
        if (!existe(io, pasta, c)) return c;
    }
    return null;
}

/// Reserva um nome livre e cria `<nome>.part` com exclusividade (dois recebimentos com o mesmo
/// nome não se pisam). Devolve o arquivo e o tamanho do nome do `.part` em `out`.
fn reservar(io: Io, pasta: Io.Dir, nome: []const u8, out: *[max_nome_final + sufixo_part.len]u8) !struct { arquivo: Io.File, len: usize } {
    var n: u32 = 0;
    while (n < 1000) : (n += 1) {
        const c = candidato(nome, n, out[0..max_nome_final]);
        if (existe(io, pasta, c)) continue;
        @memcpy(out[c.len..][0..sufixo_part.len], sufixo_part);
        const part = out[0 .. c.len + sufixo_part.len];
        const f = pasta.createFile(io, part, .{ .exclusive = true }) catch |e| switch (e) {
            error.PathAlreadyExists => continue,
            else => return e,
        };
        return .{ .arquivo = f, .len = part.len };
    }
    return error.SemNomeLivre;
}

// --- Testes --------------------------------------------------------------------------------

const testing = std.testing;

fn lerArquivo(dir: Io.Dir, nome: []const u8, buf: []u8) ![]u8 {
    return dir.readFile(testing.io, nome, buf);
}

/// Dois lados conversando: `a` envia para `b` (RID 2), que responde para `a` (RID 1).
const Par = struct {
    a: Mesa,
    b: Mesa,
    tmp: testing.TmpDir,
    agora: i64 = 1000,

    fn init() Par {
        return .{ .a = .init(testing.io), .b = .init(testing.io), .tmp = testing.tmpDir(.{}) };
    }

    fn deinit(p: *Par) void {
        p.a.deinit(p.agora);
        p.b.deinit(p.agora);
        p.tmp.cleanup();
    }

    fn pasta(p: *Par) !Io.Dir {
        return p.tmp.dir.openDir(testing.io, ".", .{});
    }

    /// Entrega a `a` o que `b` respondeu (se respondeu).
    fn devolver(p: *Par, s: Saida) ?Aviso {
        if (s.len == 0) return null;
        var r: Saida = .{};
        return p.a.receber(2, s.bytes(), p.agora, &r);
    }

    /// Oferta, aceite e todos os blocos de `conteudo`; devolve o id.
    fn enviar(p: *Par, nome: []const u8, conteudo: []const u8) !u32 {
        var buf: [max_controle]u8 = undefined;
        const of = try p.a.oferecer(2, nome, conteudo.len, p.agora, &buf);
        var s: Saida = .{};
        const av = p.b.receber(1, of.msg, p.agora, &s) orelse return error.SemOferta;
        try testing.expectEqual(.oferta, av.tipo);
        try p.b.aceitar(1, of.id, try p.pasta(), p.agora, &s);
        _ = p.devolver(s);
        try testing.expectEqual(Estado.transferindo, p.a.estadoEnvio(2, of.id).?);
        var off: usize = 0;
        var bb: [cabecalho_bloco + 7]u8 = undefined;
        while (off < conteudo.len) {
            const n = @min(7, conteudo.len - off);
            @memcpy(bb[cabecalho_bloco..][0..n], conteudo[off..][0..n]);
            s = .{};
            try testing.expect(p.b.receber(1, montarBloco(&bb, of.id, off, n), p.agora, &s) == null);
            try testing.expectEqual(0, s.len);
            off += n;
            p.a.progressoEnvio(2, of.id, off, p.agora);
        }
        return of.id;
    }

    fn terminar(p: *Par, id: u32, crc: u32) ?Aviso {
        var fb: [9]u8 = undefined;
        _ = p.a.fimEnviado(2, id, p.agora);
        var s: Saida = .{};
        const av = p.b.receber(1, montarFim(&fb, id, crc), p.agora, &s);
        _ = p.devolver(s);
        return av;
    }
};

test "limparNome: caminhos, controles, Windows, direção e tamanho" {
    var out: [max_nome]u8 = undefined;
    try testing.expectEqualStrings("passwd", limparNome("../../etc/passwd", &out));
    try testing.expectEqualStrings("mod.zip", limparNome("C:\\Users\\x\\mod.zip", &out));
    try testing.expectEqualStrings("bashrc", limparNome(".bashrc", &out));
    try testing.expectEqualStrings("arquivo", limparNome("..", &out));
    try testing.expectEqualStrings("arquivo", limparNome("dir/", &out));
    try testing.expectEqualStrings("_CON.txt", limparNome("CON.txt", &out));
    try testing.expectEqualStrings("_com3", limparNome("com3", &out));
    try testing.expectEqualStrings("COM10", limparNome("COM10", &out));
    try testing.expectEqualStrings("a_b_c.txt", limparNome("a:b?c.txt", &out));
    try testing.expectEqualStrings("ab.txt", limparNome("a\x00\x1bb.txt", &out));
    // "foto" + RLO + "gpj.exe" se mostraria como "fotoexe.jpg".
    try testing.expectEqualStrings("fotogpj.exe", limparNome("foto\u{202e}gpj.exe", &out));
    try testing.expectEqualStrings("a_b", limparNome("a\xffb", &out));
    try testing.expectEqualStrings("ação.zip", limparNome("ação.zip", &out));

    var longo: [2 * 100 + 4]u8 = undefined;
    for (0..100) |k| @memcpy(longo[2 * k ..][0..2], "á");
    @memcpy(longo[200..], ".zip");
    const l = limparNome(&longo, &out);
    try testing.expect(l.len <= max_nome);
    try testing.expect(std.mem.endsWith(u8, l, ".zip"));
    try testing.expect(std.unicode.utf8ValidateSlice(l));
}

test "de ponta a ponta: oferta, aceite, blocos, fim, recibo e o arquivo no lugar" {
    var p: Par = .init();
    defer p.deinit();
    const conteudo = "o modpack inteiro, em blocos de sete bytes";
    const id = try p.enviar("../modpack.zip", conteudo);
    const av = p.terminar(id, std.hash.Crc32.hash(conteudo)).?;
    try testing.expectEqual(.recebido, av.tipo);
    try testing.expectEqualStrings("modpack.zip", av.vista.nome());
    try testing.expectEqual(Estado.concluida, p.a.estadoEnvio(2, id).?);

    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings(conteudo, try lerArquivo(p.tmp.dir, "modpack.zip", &buf));
    try testing.expect(!existe(testing.io, p.tmp.dir, "modpack.zip.part"));
}

test "não sobrescreve: o segundo arquivo com o mesmo nome vira 'nome (1).ext'" {
    var p: Par = .init();
    defer p.deinit();
    try p.tmp.dir.writeFile(testing.io, .{ .sub_path = "mapa.zip", .data = "o que já estava" });
    const id = try p.enviar("mapa.zip", "novo");
    try testing.expectEqual(.recebido, p.terminar(id, std.hash.Crc32.hash("novo")).?.tipo);
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("o que já estava", try lerArquivo(p.tmp.dir, "mapa.zip", &buf));
    try testing.expectEqualStrings("novo", try lerArquivo(p.tmp.dir, "mapa (1).zip", &buf));
}

test "CRC errado: falha dos dois lados e o .part some" {
    var p: Par = .init();
    defer p.deinit();
    const id = try p.enviar("x.bin", "conteudo");
    const av = p.terminar(id, 1234).?;
    try testing.expectEqual(.falhou, av.tipo);
    try testing.expectEqual(Motivo.corrompido, av.vista.motivo);
    try testing.expectEqual(Estado.falhou, p.a.estadoEnvio(2, id).?);
    try testing.expect(!existe(testing.io, p.tmp.dir, "x.bin.part"));
    try testing.expect(!existe(testing.io, p.tmp.dir, "x.bin"));
}

test "blocos fora da regra: antes do aceite, fora de ordem e além do total" {
    var p: Par = .init();
    defer p.deinit();
    var buf: [max_controle]u8 = undefined;
    var bb: [cabecalho_bloco + 8]u8 = @splat('z');
    var s: Saida = .{};

    // Antes do aceite: nada é gravado e a oferta morre.
    const of = try p.a.oferecer(2, "a.txt", 4, p.agora, &buf);
    _ = p.b.receber(1, of.msg, p.agora, &s);
    s = .{};
    try testing.expectEqual(.falhou, p.b.receber(1, montarBloco(&bb, of.id, 0, 4), p.agora, &s).?.tipo);
    try testing.expectEqual(Op.recusa, @as(Op, @fromBackingInt(s.buf[0])));
    try testing.expect(!existe(testing.io, p.tmp.dir, "a.txt.part"));

    // Fora de ordem.
    const of3 = try p.a.oferecer(2, "c.txt", 4, p.agora, &buf);
    _ = p.b.receber(1, of3.msg, p.agora, &s);
    try p.b.aceitar(1, of3.id, try p.pasta(), p.agora, &s);
    s = .{};
    try testing.expectEqual(Motivo.dados, p.b.receber(1, montarBloco(&bb, of3.id, 2, 2), p.agora, &s).?.vista.motivo);
    try testing.expect(!existe(testing.io, p.tmp.dir, "c.txt.part"));

    // Além do total anunciado.
    const of4 = try p.a.oferecer(2, "d.txt", 4, p.agora, &buf);
    _ = p.b.receber(1, of4.msg, p.agora, &s);
    try p.b.aceitar(1, of4.id, try p.pasta(), p.agora, &s);
    s = .{};
    try testing.expectEqual(Motivo.dados, p.b.receber(1, montarBloco(&bb, of4.id, 0, 8), p.agora, &s).?.vista.motivo);
}

test "recusa, prazo da oferta, canal que cai e limite de ofertas por peer" {
    var p: Par = .init();
    defer p.deinit();
    var buf: [max_controle]u8 = undefined;
    var s: Saida = .{};

    // Recusa: quem envia vê "recusada".
    const of = try p.a.oferecer(2, "r.txt", 1, p.agora, &buf);
    _ = p.b.receber(1, of.msg, p.agora, &s);
    s = .{};
    try testing.expect(p.b.cancelar(1, of.id, true, p.agora, &s));
    try testing.expectEqual(.recusado, p.devolver(s).?.tipo);
    try testing.expectEqual(Estado.recusada, p.a.estadoEnvio(2, of.id).?);

    // Prazo: quem recebe expira a oferta e avisa; quem envia, sem resposta, também desiste.
    const of2 = try p.a.oferecer(2, "e.txt", 1, p.agora, &buf);
    _ = p.b.receber(1, of2.msg, p.agora, &s);
    var ss: Saidas = .{};
    p.b.passo(p.agora + prazo_oferta_ms, &ss);
    try testing.expectEqual(1, ss.n);
    try testing.expectEqual(.falhou, p.devolver(ss.itens[0].saida).?.tipo);
    try testing.expectEqual(Estado.falhou, p.a.estadoEnvio(2, of2.id).?);
    const of3 = try p.a.oferecer(2, "f.txt", 1, p.agora, &buf);
    ss = .{};
    p.a.passo(p.agora + prazo_oferta_ms + 10_000, &ss);
    try testing.expectEqual(Motivo.sem_resposta, p.a.achar(2, of3.id, false).?.motivo);

    // O canal cai no meio: o .part some.
    const of4 = try p.a.oferecer(2, "g.txt", 9, p.agora, &buf);
    _ = p.b.receber(1, of4.msg, p.agora, &s);
    try p.b.aceitar(1, of4.id, try p.pasta(), p.agora, &s);
    try testing.expect(existe(testing.io, p.tmp.dir, "g.txt.part"));
    p.b.tunelCaiu(1, p.agora);
    try testing.expect(!existe(testing.io, p.tmp.dir, "g.txt.part"));

    // No máximo duas ofertas pendentes do mesmo peer.
    for (0..max_ofertas_por_peer) |_| {
        const o = try p.a.oferecer(2, "h.txt", 1, p.agora, &buf);
        s = .{};
        try testing.expect(p.b.receber(1, o.msg, p.agora, &s) != null);
    }
    const o = try p.a.oferecer(2, "h.txt", 1, p.agora, &buf);
    s = .{};
    try testing.expect(p.b.receber(1, o.msg, p.agora, &s) == null);
    try testing.expectEqual(@backingInt(Motivo.ocupado), s.buf[5]);

    // Uma recusa com um motivo que não existe: vira "outro", sem pânico no nome.
    const o2 = try p.a.oferecer(2, "i.txt", 1, p.agora, &buf);
    const recusa_estranha = [_]u8{ @backingInt(Op.recusa), 0, 0, 0, 0, 200 };
    var rx = recusa_estranha;
    std.mem.writeInt(u32, rx[1..5], o2.id, .big);
    s = .{};
    const av = p.a.receber(2, &rx, p.agora, &s).?;
    try testing.expectEqualStrings("outro", av.vista.motivo.nome());
}

test "mensagens malformadas não derrubam nada" {
    var m: Mesa = .init(testing.io);
    defer m.deinit(0);
    var s: Saida = .{};
    // Nome com tamanho maior que a mensagem, curtas, op desconhecida.
    const casos = [_][]const u8{
        &.{ 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0xfa },
        &.{ 1, 0, 0, 0, 1 },
        &.{ 2, 0, 0, 0, 1, 0 },
        &.{ 3, 0, 0, 0, 1 },
        &.{ 99, 0, 0, 0, 1, 2, 3 },
        &.{},
    };
    for (casos) |c| try testing.expect(m.receber(7, c, 0, &s) == null);

    var rng = std.Random.DefaultPrng.init(42);
    var buf: [64]u8 = undefined;
    for (0..2000) |_| {
        const n = rng.random().uintAtMost(usize, buf.len);
        rng.random().bytes(buf[0..n]);
        if (n > 0) buf[0] = rng.random().intRangeAtMost(u8, 1, 7);
        s = .{};
        _ = m.receber(7, buf[0..n], 0, &s);
    }
}
