//! A sessão de anexação (propósito 4, spec 02 §7 e §9.2): depois do Login, espera o 21 e o 38
//! com o próprio IP, e então fica online. Online, manda o heartbeat a cada 10 s, aplica os
//! snapshots e atende aos avisos do servidor. O que se sabe das redes fica no `Modelo`, que a
//! janela (pelo daemon) lê.
const std = @import("std");
const Io = std.Io;
const controle = @import("controle.zig");
const sessao = @import("sessao.zig");
const tlv = @import("tlv.zig");
const sh = @import("sh.zig");
const log = std.log.scoped(.anexacao);

pub const intervalo_heartbeat_s = 10;
/// Quantas mensagens podem chegar, depois do Login, até a sessão ficar online (§7.1).
pub const max_mensagens_ate_online = 64;
/// Quantas redes públicas de uma página cabem na pilha; uma página maior vai para o heap.
pub const max_resultados_busca = 128;

pub const Rede = struct { nid: [16]u8, nome: []const u8, papel: ?controle.Papel };
pub const Peer = struct { rid: u64, nome: []const u8, vip: [4]u8, servidor: ?[4]u8, presenca: ?controle.Presenca };
pub const Associacao = struct { rid: u64, nid: [16]u8, papel: ?controle.Papel };

/// O que o cliente sabe das redes: o último snapshot com os avisos aplicados por cima, com os
/// textos já em UTF-8 e copiados. Tudo vive na arena, que zera a cada snapshot.
pub const Modelo = struct {
    arena: std.heap.ArenaAllocator,
    /// O RID deste dispositivo: um aviso de remoção dele é a saída da rede.
    eu_rid: u64 = 0,
    vip: ?[4]u8 = null,
    companion: ?[16]u8 = null,
    redes: std.ArrayList(Rede) = .empty,
    peers: std.ArrayList(Peer) = .empty,
    associacoes: std.ArrayList(Associacao) = .empty,
    /// Do 21: valem só para esta sessão (§7.2).
    servidor_id: ?u32 = null,
    /// Os hosts UES do 21 (spec 04 §3.1): o aceitante descobre por eles o endereço público
    /// para o op 3.
    ues: controle.HostsUes = .{},

    pub fn init(gpa: std.mem.Allocator) Modelo {
        return .{ .arena = .init(gpa) };
    }

    /// Alguém na rede `nid` (este computador incluído) é administrador. Rede pública não tem
    /// administrador, e o servidor não conta o tipo da rede: isto, junto do que este computador
    /// já sabe (entrou ou criou com senha), é o que diz que ela é privada.
    pub fn temAdmin(m: *const Modelo, nid: [16]u8) bool {
        const admin = struct {
            fn f(p: ?controle.Papel) bool {
                const x = p orelse return false;
                return x != .pendente and x != .membro;
            }
        }.f;
        for (m.redes.items) |r| if (std.mem.eql(u8, &r.nid, &nid)) {
            if (admin(r.papel)) return true;
            break;
        };
        for (m.associacoes.items) |as| if (std.mem.eql(u8, &as.nid, &nid) and admin(as.papel)) return true;
        return false;
    }

    pub fn deinit(m: *Modelo) void {
        m.arena.deinit();
    }

    /// Troca tudo pelo snapshot: o 38 traz o estado inteiro. Sem o VIP, o próprio fica o que era.
    pub fn aplicar(m: *Modelo, snap: controle.Snapshot) error{OutOfMemory}!void {
        _ = m.arena.reset(.retain_capacity);
        const a = m.arena.allocator();
        if (snap.vip) |v| m.vip = v;
        if (snap.companion) |cp| m.companion = cp;
        m.redes = .empty;
        m.peers = .empty;
        m.associacoes = .empty;
        var ir = snap.redes();
        while (ir.next()) |r| try m.redes.append(a, .{ .nid = r.nid, .nome = try copiar(a, r.nome), .papel = r.papel });
        var ip = snap.peers();
        while (ip.next()) |p| try m.peers.append(a, .{ .rid = p.rid, .nome = try copiar(a, p.nome), .vip = p.vip, .servidor = p.servidor, .presenca = p.presenca });
        var ia = snap.associacoes();
        while (ia.next()) |s| try m.associacoes.append(a, .{ .rid = s.rid, .nid = s.nid, .papel = s.papel });
    }

    /// Uma rede nova (a criada por este dispositivo, §7.10).
    pub fn adicionarRede(m: *Modelo, r: controle.Rede) error{OutOfMemory}!void {
        try m.porRede(r);
    }

    /// Junta um snapshot parcial (o do 37, que traz só a rede em que se entrou) ao que já se sabe.
    pub fn mesclar(m: *Modelo, snap: controle.Snapshot) error{OutOfMemory}!void {
        const a = m.arena.allocator();
        var ir = snap.redes();
        while (ir.next()) |r| try m.porRede(r);
        var ip = snap.peers();
        while (ip.next()) |p| try m.porPeer(p, p.presenca);
        var ia = snap.associacoes();
        while (ia.next()) |s| {
            if (m.associacao(s.nid, s.rid)) |as| as.papel = s.papel else try m.associacoes.append(a, .{ .rid = s.rid, .nid = s.nid, .papel = s.papel });
        }
    }

    /// Aplica os avisos do 41 (§7.6), na ordem em que vieram.
    pub fn aplicarMudancas(m: *Modelo, mud: controle.NetworksChanges) error{OutOfMemory}!void {
        const a = m.arena.allocator();
        var it = mud.mudancas();
        while (it.next()) |x| switch (x) {
            .membro => |u| {
                if (m.associacao(u.nid, u.rid)) |as| as.papel = u.papel else try m.associacoes.append(a, .{ .rid = u.rid, .nid = u.nid, .papel = u.papel });
                if (u.peer) |p| try m.porPeer(p, p.presencaInicial());
            },
            .rede => |r| try m.porRede(r),
            .papel => |e| {
                if (m.associacao(e.nid, e.alvo)) |as| as.papel = e.papel;
                if (e.alvo == m.eu_rid) if (m.rede(e.nid)) |r| {
                    r.papel = e.papel;
                };
            },
            .removido => |rm| {
                if (rm.alvo == m.eu_rid) m.tirarRede(rm.nid) else m.tirarAssociacao(rm.nid, rm.alvo);
            },
            .rede_excluida => |nid| m.tirarRede(nid),
            .presenca => |pr| if (m.peer(pr.rid)) |p| {
                p.presenca = pr.presenca;
            },
        };
    }

    /// Cria ou atualiza a rede pelo NID.
    fn porRede(m: *Modelo, r: controle.Rede) error{OutOfMemory}!void {
        const a = m.arena.allocator();
        const velha = m.rede(r.nid);
        const nova: Rede = .{ .nid = r.nid, .nome = try nomeNovo(a, if (velha) |v| v.nome else null, r.nome), .papel = r.papel };
        if (velha) |v| v.* = nova else try m.redes.append(a, nova);
    }

    /// Cria ou atualiza o peer pelo RID. Conhecido: nome e VIP sempre, o servidor e a presença
    /// só se vieram. Novo: com `presenca_nova`.
    fn porPeer(m: *Modelo, p: controle.Peer, presenca_nova: ?controle.Presenca) error{OutOfMemory}!void {
        const a = m.arena.allocator();
        if (m.peer(p.rid)) |velho| {
            velho.nome = try nomeNovo(a, velho.nome, p.nome);
            velho.vip = p.vip;
            if (p.servidor) |srv| velho.servidor = srv;
            if (p.presenca) |pr| velho.presenca = pr;
        } else {
            try m.peers.append(a, .{ .rid = p.rid, .nome = try copiar(a, p.nome), .vip = p.vip, .servidor = p.servidor, .presenca = presenca_nova });
        }
    }

    fn rede(m: *Modelo, nid: [16]u8) ?*Rede {
        for (m.redes.items) |*r| if (std.mem.eql(u8, &r.nid, &nid)) return r;
        return null;
    }

    fn peer(m: *Modelo, rid: u64) ?*Peer {
        for (m.peers.items) |*p| if (p.rid == rid) return p;
        return null;
    }

    pub fn associacao(m: *Modelo, nid: [16]u8, rid: u64) ?*Associacao {
        for (m.associacoes.items) |*s| if (s.rid == rid and std.mem.eql(u8, &s.nid, &nid)) return s;
        return null;
    }

    /// O membro sai da rede; o peer que ficar sem rede nenhuma é descartado (§7.6 d).
    pub fn tirarAssociacao(m: *Modelo, nid: [16]u8, rid: u64) void {
        var i: usize = 0;
        while (i < m.associacoes.items.len) {
            const s = m.associacoes.items[i];
            if (s.rid == rid and std.mem.eql(u8, &s.nid, &nid)) _ = m.associacoes.orderedRemove(i) else i += 1;
        }
        m.podarPeers();
    }

    /// A rede some com as associações dela (excluída, ou este dispositivo saiu), e com os peers
    /// que ficaram sem rede nenhuma (§7.6 d, e).
    pub fn tirarRede(m: *Modelo, nid: [16]u8) void {
        var i: usize = 0;
        while (i < m.redes.items.len) {
            if (std.mem.eql(u8, &m.redes.items[i].nid, &nid)) _ = m.redes.orderedRemove(i) else i += 1;
        }
        i = 0;
        while (i < m.associacoes.items.len) {
            if (std.mem.eql(u8, &m.associacoes.items[i].nid, &nid)) _ = m.associacoes.orderedRemove(i) else i += 1;
        }
        m.podarPeers();
    }

    /// Descarta os peers sem associação nenhuma, menos o próprio nó.
    fn podarPeers(m: *Modelo) void {
        var i: usize = 0;
        while (i < m.peers.items.len) {
            const rid = m.peers.items[i].rid;
            const tem_rede = for (m.associacoes.items) |s| {
                if (s.rid == rid) break true;
            } else false;
            if (rid != m.eu_rid and !tem_rede) _ = m.peers.orderedRemove(i) else i += 1;
        }
    }
};

fn copiar(a: std.mem.Allocator, t: tlv.Texto) error{OutOfMemory}![]const u8 {
    const buf = try a.alloc(u8, t.tamanhoUtf8());
    return t.utf8(buf) catch unreachable;
}

/// O nome em UTF-8, reaproveitando o que já estava se não mudou: a arena só zera no próximo
/// 38, e um peer que entra e sai muitas vezes não a faz crescer a cada aviso.
fn nomeNovo(a: std.mem.Allocator, velho: ?[]const u8, t: tlv.Texto) error{OutOfMemory}![]const u8 {
    if (velho) |v| if (t.igual(v)) return v;
    return copiar(a, t);
}

/// Uma entrada em rede em andamento (§7.9). A sequência é a mesma no pedido e em todas as
/// continuações do SH: o servidor guarda o estado por sessão e por sequência (§5).
const Entrada = struct {
    nome_buf: [controle.max_unidades_nome * 3]u8 = undefined,
    nome_len: usize = 0,
    /// A senha da rede em UTF-8 seguida do NUL (spec 01 §9.2).
    senha_buf: [1025]u8 = undefined,
    senha_len: usize = 0,
    id: u64 = 0,
    sequencia: u32 = 0,
    /// O SH com o servidor, na rede privada.
    sh: ?sh.Client = null,
    provado: bool = false,
    /// Quando o pedido saiu (ms), para o prazo da operação (§7.9.6).
    desde_ms: i64 = 0,

    fn nome(e: *const Entrada) []const u8 {
        return e.nome_buf[0..e.nome_len];
    }
};

/// Uma criação de rede em andamento.
const Criacao = struct {
    pedido: controle.Criacao,
    nome_buf: [controle.max_unidades_nome * 3]u8 = undefined,
    nome_len: usize = 0,
    blob_buf: [sh.max_verifier_blob]u8 = undefined,
    desde_ms: i64 = 0,
};

/// Uma gestão de rede em andamento (sair, expulsar, excluir, dar ou tirar admin).
const Saida = struct {
    pedido: controle.Gestao,
    nome_buf: [controle.max_unidades_nome * 3]u8 = undefined,
    nome_len: usize = 0,
    desde_ms: i64 = 0,
};

/// Uma rede pública devolvida pela busca, já copiada: a mensagem do servidor não vale depois.
pub const BuscaItem = struct {
    nome_buf: [96]u8 = undefined,
    nome_len: usize = 0,
    membros: u32 = 0,

    pub fn nome(i: *const BuscaItem) []const u8 {
        return i.nome_buf[0..i.nome_len];
    }
};

/// Como terminou um pedido de rede (entrar ou sair).
pub const Resultado = union(enum) {
    ok,
    /// O 37 com erro (§12.2).
    recusada: controle.CodigoErro,
    /// O 40 recusou antes do SH (§12.3): rede inexistente, exige senha, é pública...
    status: controle.StatusEntrada,
    senha_errada,
    falhou: anyerror,
};

/// Como a sessão acabou, e o que fazer depois (§7.5, §9.2, §9.4).
pub const Fim = union(enum) {
    /// Caiu a conexão, o handshake ou uma mensagem veio errada: reconecte com espera.
    caiu: anyerror,
    /// Op 16 com motivo 1: outra instância entrou com a mesma identidade. Não reconecte sozinho.
    substituida,
    /// Op 16 com outro motivo: reconecte com espera.
    encerrada: ?controle.Encerrada.Motivo,
    /// Op 12: conecte nesse outro servidor.
    redirect: [4]u8,
};

/// Uma operação fechada com `op_trava` presa, para avisar depois de soltá-la: quem é avisado
/// pode pedir outra operação (a lista de permitidos expulsa no `ao_mudar` e no `ao_gerir`), e
/// o `Io.Mutex` não é reentrante.
const Fechada = struct {
    op: union(enum) { entrada, criacao, gestao: controle.Acao },
    nome_buf: [controle.max_unidades_nome * 3]u8 = undefined,
    nome_len: usize = 0,
    r: Resultado,
    /// O modelo mudou junto (o snapshot do 37, a rede criada, a gestão concluída).
    mudou: bool = false,

    fn de(op: @FieldType(Fechada, "op"), n: []const u8, r: Resultado) Fechada {
        var f: Fechada = .{ .op = op, .nome_len = n.len, .r = r };
        @memcpy(f.nome_buf[0..n.len], n);
        return f;
    }

    fn nome(f: *const Fechada) []const u8 {
        return f.nome_buf[0..f.nome_len];
    }
};

pub const Anexacao = struct {
    io: Io,
    s: *sessao.Sessao,
    modelo: *Modelo,
    /// Protege o modelo: o laço escreve, quem mostra lê (o daemon passa a dele).
    trava: *Io.Mutex,
    /// Os envios saem um de cada vez (o heartbeat e os comandos).
    envio: Io.Mutex = .init,
    online: std.atomic.Value(bool) = .init(false),
    /// Chamado (com `ctx`) quando o modelo muda ou a sessão fica online.
    ao_mudar: ?*const fn (ctx: ?*anyopaque) void = null,
    /// Chamado (com `ctx`) quando o servidor informa mudança explícita de presença de um peer.
    ao_presenca: ?*const fn (ctx: ?*anyopaque, rid: u64, online: bool) void = null,
    ctx: ?*anyopaque = null,
    /// Chamado (com `ctx`) quando uma entrada em rede termina.
    ao_entrar: ?*const fn (ctx: ?*anyopaque, nome: []const u8, r: Resultado) void = null,
    /// Chamado (com `ctx`) com as mensagens do broker que chegam pela anexação: o 11, o 23 e
    /// os candidatos 6, 7 e 29 (spec 03 §2.4). A mensagem só vale durante a chamada.
    ao_broker: ?*const fn (ctx: ?*anyopaque, m: *const controle.DoServidor) void = null,
    /// Chamado (com `ctx`) quando a busca de redes públicas termina. `itens` só vale durante
    /// a chamada; `erro` nulo é sucesso.
    ao_busca: ?*const fn (ctx: ?*anyopaque, itens: []const BuscaItem, cursor: u64, erro: ?anyerror) void = null,
    /// A busca em andamento (uma de cada vez), pelo ID e desde quando saiu.
    busca: ?struct { id: u64, desde_ms: i64 = 0 } = null,
    /// Quando o último heartbeat saiu (ms; 0: nenhum esperando resposta) e o RTT medido.
    hb_ms: std.atomic.Value(i64) = .init(0),
    servidor_rtt_ms: std.atomic.Value(u32) = .init(0),
    /// Quando este nó, como aceitante, mandou o último op 22 (ms), e se um 44 ou 16 logo
    /// depois dele já mandou parar de pedir (§7.14).
    op22_ms: std.atomic.Value(i64) = .init(std.math.minInt(i64) / 2),
    sem_op22: std.atomic.Value(bool) = .init(false),
    /// Chamado (com `ctx`) quando uma gestão termina (sair, expulsar, excluir, dar ou tirar
    /// admin), com a ação pedida.
    ao_gerir: ?*const fn (ctx: ?*anyopaque, nome: []const u8, acao: controle.Acao, r: Resultado) void = null,
    /// Chamado (com `ctx`) quando uma criação de rede termina.
    ao_criar: ?*const fn (ctx: ?*anyopaque, nome: []const u8, r: Resultado) void = null,
    /// Os prazos das operações (ms), que os testes encurtam. A mutante vencida falha e derruba
    /// a sessão (§7.9.6 e §9.3, de 20 a 35 s); a busca vencida só falha (§7.8).
    prazo_operacao_ms: i64 = 30_000,
    prazo_busca_ms: i64 = 20_000,
    criacao: ?Criacao = null,
    /// A entrada e a gestão em andamento (uma de cada vez) e os contadores de ID e sequência (§5).
    entrada: ?Entrada = null,
    saida: ?Saida = null,
    /// Protege as operações pendentes. Nenhum aviso sai com ela presa (ver `Fechada`).
    op_trava: Io.Mutex = .init,
    /// A sessão acabou: as pendentes já falharam, e nenhuma operação nova começa.
    encerrada: bool = false,
    ids: controle.Contador = .{},

    /// Pede a entrada na rede `nome`: pública sem `senha`, privada com ela (o SH com o
    /// servidor, §7.9 e spec 01 §8.11). O resultado chega pelo `ao_entrar`.
    pub fn entrarEmRede(a: *Anexacao, nome: []const u8, senha: ?[]const u8) !void {
        try controle.validarNome(nome);
        try a.op_trava.lock(a.io);
        defer a.op_trava.unlock(a.io);
        if (a.encerrada) return error.SessaoEncerrada;
        if (a.entrada != null) return error.EntradaEmAndamento;
        if (nome.len > controle.max_unidades_nome * 3) return error.NomeInvalido;
        a.entrada = .{ .desde_ms = a.agoraMs() };
        const e = &a.entrada.?;
        errdefer a.entrada = null;
        @memcpy(e.nome_buf[0..nome.len], nome);
        e.nome_len = nome.len;
        // Um contador só para o ID e a sequência (§5), como no exemplo de §13.5.
        const n = a.ids.proximo();
        e.id = n;
        e.sequencia = @intCast(n);
        var hello_buf: [20]u8 = undefined;
        var hello: ?[]const u8 = null;
        if (senha) |p| {
            if (p.len + 1 > e.senha_buf.len) return error.SenhaLonga;
            @memcpy(e.senha_buf[0..p.len], p);
            e.senha_buf[p.len] = 0;
            e.senha_len = p.len + 1;
            e.sh = try sh.Client.init(try sh.networkId(nome), e.senha_buf[0..e.senha_len], .random(a.io));
            hello = e.sh.?.hello(&hello_buf);
        }
        var buf: [1024]u8 = undefined;
        try a.enviar(try (controle.PedidoEntrada{ .nome = nome, .hello = hello, .id = e.id, .sequencia = e.sequencia }).montar(&buf));
    }

    /// Pede a criação da rede `nome` (op 52, ação 1, §7.10): privada com `senha` (o servidor
    /// guarda só o verificador, spec 01 §9.3), pública sem. O resultado chega pelo `ao_criar`.
    pub fn criarRede(a: *Anexacao, nome: []const u8, senha: ?[]const u8) !void {
        try controle.validarNome(nome);
        try a.op_trava.lock(a.io);
        defer a.op_trava.unlock(a.io);
        if (a.encerrada) return error.SessaoEncerrada;
        if (a.criacao != null) return error.CriacaoEmAndamento;
        if (nome.len > controle.max_unidades_nome * 3) return error.NomeInvalido;
        a.criacao = .{ .pedido = undefined, .desde_ms = a.agoraMs() };
        const cr = &a.criacao.?;
        errdefer a.criacao = null;
        @memcpy(cr.nome_buf[0..nome.len], nome);
        cr.nome_len = nome.len;
        const n = a.ids.proximo();
        cr.pedido = .{ .id = n, .contexto = @intCast(n), .nome = cr.nome_buf[0..nome.len], .tipo = .publica };
        if (senha) |p| {
            // A senha em UTF-8 seguida do NUL, como na entrada (spec 01 §9.2).
            var sbuf: [1025]u8 = undefined;
            if (p.len + 1 > sbuf.len) return error.SenhaLonga;
            if (p.len < 6) return error.SenhaCurta;
            @memcpy(sbuf[0..p.len], p);
            sbuf[p.len] = 0;
            var salt: [sh.verifier_salt_length]u8 = undefined;
            a.io.random(&salt);
            cr.pedido.tipo = .{ .privada = try sh.verifierBlob(try sh.networkId(nome), sbuf[0 .. p.len + 1], &salt, &cr.blob_buf) };
        }
        var buf: [controle.max_criacao]u8 = undefined;
        try a.enviar(try cr.pedido.montar(&buf));
    }

    /// Procura redes públicas (op 43, §7.8). `cursor` é 0 na primeira página e, depois, o
    /// cursor devolvido pela página anterior. O resultado chega pelo `ao_busca`, inclusive a
    /// falta de resposta em `prazo_busca_ms`.
    pub fn buscarRedes(a: *Anexacao, texto: []const u8, cursor: u64) !void {
        if (texto.len > controle.max_unidades_nome * 3) return error.TextoLongo;
        try a.op_trava.lock(a.io);
        defer a.op_trava.unlock(a.io);
        if (a.encerrada) return error.SessaoEncerrada;
        const agora = a.agoraMs();
        if (a.busca) |b| {
            // Antes de a sessão ficar online ninguém confere o prazo: uma busca sem resposta
            // não pode ficar presa para sempre.
            if (agora - b.desde_ms < a.prazo_busca_ms) return error.BuscaEmAndamento;
            a.busca = null;
        }
        const n = a.ids.proximo();
        a.busca = .{ .id = n, .desde_ms = agora };
        errdefer a.busca = null;
        var buf: [controle.max_busca]u8 = undefined;
        try a.enviar(try (controle.BuscaPublica{ .id = n, .cursor = cursor, .texto = texto }).montar(&buf));
    }

    /// O servidor oficial preenche alguns nomes públicos com NUL/bytes de controle e um
    /// sufixo binário depois do nome de verdade. A leitura leniente já trocou cada controle
    /// por U+FFFD (e o UTF-8 que ela produz é sempre válido): corta no primeiro.
    fn corteControle(s: []const u8) []const u8 {
        return s[0 .. std.mem.find(u8, s, "\u{FFFD}") orelse s.len];
    }

    /// O prefixo de `s` que termina num ponto de código UTF-8 inteiro.
    fn limiteUtf8(s: []const u8) []const u8 {
        var i: usize = 0;
        while (i < s.len) {
            const n: usize = std.unicode.utf8ByteSequenceLength(s[i]) catch return s[0..i];
            if (i + n > s.len or !std.unicode.utf8ValidateSlice(s[i..][0..n])) return s[0..i];
            i += n;
        }
        return s;
    }

    fn recebeBusca(a: *Anexacao, p: controle.PublicNetworks) void {
        {
            a.op_trava.lockUncancelable(a.io);
            defer a.op_trava.unlock(a.io);
            const pendente = a.busca orelse return;
            if (pendente.id != p.id) return;
            a.busca = null;
        }
        const f = a.ao_busca orelse return;
        // A página vai inteira: o cursor é opaco (§7.8), e um item que ficasse de fora aqui
        // não voltaria em página nenhuma. A que não cabe na pilha vai para o heap do modelo.
        var pilha: [max_resultados_busca]BuscaItem = undefined;
        const total = p.quantas();
        const gpa = a.modelo.arena.child_allocator;
        const itens = if (total <= pilha.len) pilha[0..total] else gpa.alloc(BuscaItem, total) catch |e| return f(a.ctx, &.{}, 0, e);
        defer if (total > pilha.len) gpa.free(itens);
        var tmp: [tlv.max_texto_utf8]u8 = undefined;
        var it = p.redes();
        for (itens) |*item| {
            const r = it.next().?;
            const nome = corteControle(r.nome.utf8(&tmp) catch unreachable);
            // Um nome longo se corta no último ponto de código inteiro que cabe: o JSON e a
            // janela só aceitam UTF-8 inteiro.
            const valido = limiteUtf8(nome[0..@min(nome.len, item.nome_buf.len)]);
            @memcpy(item.nome_buf[0..valido.len], valido);
            item.nome_len = valido.len;
            item.membros = r.membros;
        }
        f(a.ctx, itens, p.cursor, null);
    }

    /// A busca pendente falha: a resposta veio malformada, ou a sessão acabou.
    fn falharBusca(a: *Anexacao, err: anyerror) void {
        {
            a.op_trava.lockUncancelable(a.io);
            defer a.op_trava.unlock(a.io);
            if (a.busca == null) return;
            a.busca = null;
        }
        if (a.ao_busca) |f| f(a.ctx, &.{}, 0, err);
    }

    /// Pede a saída da rede `nome` (op 52, ação 3, §7.11). O resultado chega pelo `ao_gerir`.
    pub fn sairDeRede(a: *Anexacao, nome: []const u8) !void {
        return a.gerirRede(nome, .sair);
    }

    /// Uma gestão da rede `nome` (op 52, §7.11): sair, expulsar, excluir, dar ou tirar admin.
    /// Uma de cada vez; o resultado chega pelo `ao_gerir`.
    pub fn gerirRede(a: *Anexacao, nome: []const u8, op: controle.Gestao.Operacao) !void {
        try a.op_trava.lock(a.io);
        defer a.op_trava.unlock(a.io);
        if (a.encerrada) return error.SessaoEncerrada;
        if (a.saida != null) return error.GestaoEmAndamento;
        if (nome.len > controle.max_unidades_nome * 3) return error.NomeInvalido;
        const nid = blk: {
            try a.trava.lock(a.io);
            defer a.trava.unlock(a.io);
            for (a.modelo.redes.items) |r| if (std.mem.eql(u8, r.nome, nome)) break :blk r.nid;
            return error.RedeDesconhecida;
        };
        const n = a.ids.proximo();
        a.saida = .{ .pedido = .{ .id = n, .contexto = @intCast(n), .nid = nid, .operacao = op }, .desde_ms = a.agoraMs() };
        const sd = &a.saida.?;
        errdefer a.saida = null;
        @memcpy(sd.nome_buf[0..nome.len], nome);
        sd.nome_len = nome.len;
        var buf: [256]u8 = undefined;
        try a.enviar(try sd.pedido.montar(&buf));
    }

    /// Um passo da entrada (40): a recusa, ou o próximo passo do SH da rede privada.
    fn passo(a: *Anexacao, p: controle.PassoEntrada) void {
        const f = blk: {
            a.op_trava.lockUncancelable(a.io);
            defer a.op_trava.unlock(a.io);
            break :blk a.passoTravado(p);
        };
        if (f) |*x| a.avisarFechada(x);
    }

    /// Com `op_trava`: o passo da entrada pendente. Volta a entrada, se ela fechou.
    fn passoTravado(a: *Anexacao, p: controle.PassoEntrada) ?Fechada {
        const e = &(a.entrada orelse return null);
        if (!p.corresponde(e.id, e.sequencia)) return null;
        switch (p.resultado) {
            .recusada => |st| return a.terminar(.{ .status = st }),
            .sh => |blob| {
                if (p.senhaErrada()) return a.terminar(.senha_errada);
                const cli = &(e.sh orelse return a.terminar(.{ .falhou = error.ShInesperado }));
                var out: [sh.prime_length + 12]u8 = undefined;
                const proximo_sh: ?[]const u8 = switch (cli.state) {
                    .group => cli.group(blob, &out) catch |err| return a.terminar(.{ .falhou = err }),
                    .public => cli.public(blob, &out) catch |err| return a.terminar(.{ .falhou = err }),
                    .finish => blk: {
                        _ = cli.finish(blob) catch |err| return a.terminar(.{ .falhou = err });
                        e.provado = true;
                        break :blk null;
                    },
                    else => return a.terminar(.{ .falhou = error.ShForaDeOrdem }),
                };
                if (proximo_sh) |r| {
                    var buf: [512]u8 = undefined;
                    const msg = (controle.ContinuacaoEntrada{ .blob = r, .sequencia = e.sequencia }).montar(&buf) catch |err| return a.terminar(.{ .falhou = err });
                    a.enviar(msg) catch |err| return a.terminar(.{ .falhou = err });
                }
                return null;
            },
        }
    }

    /// Uma resposta (37): da entrada, da criação ou da gestão pendente, pelo ID. O snapshot e
    /// os avisos que vêm junto atualizam o modelo pelo caminho de sempre.
    fn resposta(a: *Anexacao, r: controle.RespostaRede) void {
        const f = blk: {
            a.op_trava.lockUncancelable(a.io);
            defer a.op_trava.unlock(a.io);
            break :blk a.respostaTravada(r);
        };
        if (f) |*x| a.avisarFechada(x);
    }

    /// Com `op_trava`: fecha a operação de que a resposta é, se for de alguma.
    fn respostaTravada(a: *Anexacao, r: controle.RespostaRede) ?Fechada {
        if (a.entrada) |*e| entrada: {
            const pedido: controle.PedidoEntrada = .{ .nome = e.nome(), .hello = if (e.sh != null) "" else null, .id = e.id, .sequencia = e.sequencia };
            const desfecho = r.conferirEntrada(pedido, e.provado) catch |err| return a.terminar(.{ .falhou = err });
            switch (desfecho orelse break :entrada) {
                .entrou => |x| {
                    {
                        a.trava.lockUncancelable(a.io);
                        defer a.trava.unlock(a.io);
                        a.modelo.mesclar(x.snapshot) catch {};
                    }
                    var f = a.terminar(.ok);
                    f.mudou = true;
                    return f;
                },
                .recusada => |c| return a.terminar(.{ .recusada = c }),
                else => return a.terminar(.{ .falhou = error.RespostaIncoerente }),
            }
        }
        if (a.criacao) |*cr| criacao: {
            const desfecho = r.conferirCriacao(cr.pedido) catch |err| return a.terminarCriacao(.{ .falhou = err });
            switch (desfecho orelse break :criacao) {
                .criada => |rede| {
                    {
                        a.trava.lockUncancelable(a.io);
                        defer a.trava.unlock(a.io);
                        a.modelo.adicionarRede(rede) catch {};
                    }
                    var f = a.terminarCriacao(.ok);
                    f.mudou = true;
                    return f;
                },
                .recusada => |c| return a.terminarCriacao(.{ .recusada = c }),
                else => return a.terminarCriacao(.{ .falhou = error.RespostaIncoerente }),
            }
        }
        if (a.saida) |*sd| {
            const desfecho = r.conferirGestao(sd.pedido) catch |err| return a.terminarSaida(.{ .falhou = err });
            switch (desfecho orelse return null) {
                .concluida => {
                    {
                        a.trava.lockUncancelable(a.io);
                        defer a.trava.unlock(a.io);
                        // O 41 que o servidor manda depois diz o mesmo; aqui a tela já muda.
                        const nid = sd.pedido.nid;
                        switch (sd.pedido.operacao) {
                            .sair, .excluir => a.modelo.tirarRede(nid),
                            .expulsar => |rid| a.modelo.tirarAssociacao(nid, rid),
                            .conceder_admin => |rid| if (a.modelo.associacao(nid, rid)) |as| {
                                as.papel = .administrador;
                            },
                            .revogar_admin => |rid| if (a.modelo.associacao(nid, rid)) |as| {
                                as.papel = .membro;
                            },
                        }
                    }
                    var f = a.terminarSaida(.ok);
                    f.mudou = true;
                    return f;
                },
                .recusada => |c| return a.terminarSaida(.{ .recusada = c }),
                else => return a.terminarSaida(.{ .falhou = error.RespostaIncoerente }),
            }
        }
        return null;
    }

    /// Com `op_trava`: fecha a entrada pendente. O aviso sai depois, por `avisarFechada`.
    fn terminar(a: *Anexacao, r: Resultado) Fechada {
        const f: Fechada = .de(.entrada, a.entrada.?.nome(), r);
        a.entrada = null;
        return f;
    }

    /// Com `op_trava`: fecha a criação pendente.
    fn terminarCriacao(a: *Anexacao, r: Resultado) Fechada {
        const cr = &a.criacao.?;
        const f: Fechada = .de(.criacao, cr.nome_buf[0..cr.nome_len], r);
        a.criacao = null;
        return f;
    }

    /// Com `op_trava`: fecha a gestão pendente.
    fn terminarSaida(a: *Anexacao, r: Resultado) Fechada {
        const sd = &a.saida.?;
        const f: Fechada = .de(.{ .gestao = sd.pedido.operacao.acao() }, sd.nome_buf[0..sd.nome_len], r);
        a.saida = null;
        return f;
    }

    /// Avisa uma operação fechada, já sem `op_trava`: primeiro a mudança do modelo, depois o
    /// resultado.
    fn avisarFechada(a: *Anexacao, f: *const Fechada) void {
        if (f.mudou) a.avisar();
        switch (f.op) {
            .entrada => if (a.ao_entrar) |cb| cb(a.ctx, f.nome(), f.r),
            .criacao => if (a.ao_criar) |cb| cb(a.ctx, f.nome(), f.r),
            .gestao => |acao| if (a.ao_gerir) |cb| cb(a.ctx, f.nome(), acao, f.r),
        }
    }

    /// Confere os prazos das operações pendentes. A busca vencida só falha (§7.8). A operação
    /// mutante vencida falha e derruba a sessão: o resultado ficou incerto no servidor, e só o
    /// snapshot da reconexão diz o que valeu (§7.9.6). Não deduz sucesso.
    fn conferirPrazos(a: *Anexacao, agora: i64) ?Fim {
        var fechadas: [3]?Fechada = @splat(null);
        var busca_venceu = false;
        {
            a.op_trava.lockUncancelable(a.io);
            defer a.op_trava.unlock(a.io);
            if (a.busca) |b| if (agora - b.desde_ms >= a.prazo_busca_ms) {
                a.busca = null;
                busca_venceu = true;
            };
            if (a.entrada) |*e| if (agora - e.desde_ms >= a.prazo_operacao_ms) {
                fechadas[0] = a.terminar(.{ .falhou = error.SemResposta });
            };
            if (a.criacao) |*cr| if (agora - cr.desde_ms >= a.prazo_operacao_ms) {
                fechadas[1] = a.terminarCriacao(.{ .falhou = error.SemResposta });
            };
            if (a.saida) |*sd| if (agora - sd.desde_ms >= a.prazo_operacao_ms) {
                fechadas[2] = a.terminarSaida(.{ .falhou = error.SemResposta });
            };
        }
        if (busca_venceu) if (a.ao_busca) |f| f(a.ctx, &.{}, 0, error.SemResposta);
        var venceu = false;
        for (&fechadas) |*f| if (f.*) |*x| {
            a.avisarFechada(x);
            venceu = true;
        };
        return if (venceu) .{ .caiu = error.SemResposta } else null;
    }

    /// Ao sair de ONLINE, as operações pendentes falham (§9.2), com o motivo da queda, e
    /// nenhuma outra começa nesta sessão: a resposta chegaria a uma conexão que já se foi.
    fn encerrar(a: *Anexacao, fim: Fim) void {
        const motivo: anyerror = switch (fim) {
            .caiu => |e| e,
            else => error.SessaoEncerrada,
        };
        var fechadas: [3]?Fechada = @splat(null);
        {
            a.op_trava.lockUncancelable(a.io);
            defer a.op_trava.unlock(a.io);
            a.encerrada = true;
            if (a.entrada != null) fechadas[0] = a.terminar(.{ .falhou = motivo });
            if (a.criacao != null) fechadas[1] = a.terminarCriacao(.{ .falhou = motivo });
            if (a.saida != null) fechadas[2] = a.terminarSaida(.{ .falhou = motivo });
        }
        a.falharBusca(motivo);
        for (&fechadas) |*f| if (f.*) |*x| a.avisarFechada(x);
    }

    pub fn enviar(a: *Anexacao, msg: []const u8) !void {
        try a.envio.lock(a.io);
        defer a.envio.unlock(a.io);
        try a.s.enviar(msg);
    }

    fn agoraMs(a: *const Anexacao) i64 {
        return Io.Timestamp.now(a.io, .awake).toMilliseconds();
    }

    /// Do Login enviado até o fim da sessão. Ao voltar, as operações pendentes já falharam.
    pub fn rodar(a: *Anexacao) Fim {
        const fim = a.rodarOnline();
        a.encerrar(fim);
        return fim;
    }

    fn rodarOnline(a: *Anexacao) Fim {
        if (a.esperarOnline()) |fim| return fim;
        // O laço de recepção e a vigia (heartbeat e prazos) correm juntos, e o primeiro que
        // acabar encerra a sessão: só cancelando a leitura uma operação vencida a derruba.
        const Fio = union(enum) { laco: Fim, vigia: Fim };
        var buf: [2]Fio = undefined;
        var sel: Io.Select(Fio) = .init(a.io, &buf);
        defer sel.cancelDiscard();
        sel.concurrent(.laco, laco, .{a}) catch |e| return .{ .caiu = e };
        sel.concurrent(.vigia, vigiar, .{a}) catch |e| return .{ .caiu = e };
        return switch (sel.await() catch |e| return .{ .caiu = e }) {
            .laco, .vigia => |fim| fim,
        };
    }

    fn laco(a: *Anexacao) Fim {
        while (true) {
            const msg = a.s.receber() catch |e| return .{ .caiu = e };
            if (a.processar(msg)) |fim| return fim;
        }
    }

    /// O heartbeat e os prazos: o primeiro batimento sai assim que a sessão fica online,
    /// depois um a cada 10 s (§7.4); entre eles, confere as operações pendentes. Volta quando
    /// um envio falha ou uma operação mutante vence.
    fn vigiar(a: *Anexacao) Fim {
        var buf: [32]u8 = undefined;
        const hb = controle.montarHeartbeat(&buf) catch unreachable;
        // Um segundo basta para prazos de 20 s ou mais; os testes, com prazos curtos, conferem
        // mais vezes.
        const passo_ms = std.math.clamp(@divTrunc(@min(a.prazo_operacao_ms, a.prazo_busca_ms), 10), 10, 1000);
        var proximo_hb: i64 = 0;
        while (true) {
            const agora = a.agoraMs();
            if (agora >= proximo_hb) {
                a.hb_ms.store(agora, .monotonic);
                a.enviar(hb) catch |e| return .{ .caiu = e };
                proximo_hb = agora + intervalo_heartbeat_s * 1000;
            }
            if (a.conferirPrazos(agora)) |fim| return fim;
            a.io.sleep(.fromMilliseconds(passo_ms), .awake) catch |e| return .{ .caiu = e };
        }
    }

    /// A primeira mensagem tem de ser o 21 (ou o 12); depois vale cada 38, até um que traga o
    /// próprio VIP (§7.1). Devolve null quando a sessão fica online.
    fn esperarOnline(a: *Anexacao) ?Fim {
        var primeira = true;
        for (0..max_mensagens_ate_online) |_| {
            const msg = a.s.receber() catch |e| return .{ .caiu = e };
            const m = controle.lerDoServidor(msg) catch |e| return .{ .caiu = e };
            if (primeira and m != .login_complete and m != .redirect) return .{ .caiu = error.PrimeiraNaoFoi21 };
            primeira = false;
            switch (m) {
                .login_complete => |lc| {
                    a.modelo.servidor_id = lc.id_servidor;
                    a.modelo.ues = lc.ues;
                },
                .networks => |n| {
                    if (n.snapshot) |snap| a.aplicar(snap) catch |e| return .{ .caiu = e };
                    if (n.trazVipProprio()) {
                        a.online.store(true, .release);
                        a.avisar();
                        return null;
                    }
                },
                .redirect => |r| return .{ .redirect = r.host },
                .encerrada => |e| return fimDe(e),
                .mensagem => {},
                else => return .{ .caiu = error.MensagemInesperada },
            }
        }
        return .{ .caiu = error.NaoFicouOnline };
    }

    fn processar(a: *Anexacao, msg: []const u8) ?Fim {
        const m = controle.lerDoServidor(msg) catch |e| return a.malformada(msg, e);
        switch (m) {
            .networks => |n| if (n.snapshot) |snap| a.aplicar(snap) catch |e| return .{ .caiu = e },
            .networks_changes => |n| a.mudar(n) catch |e| return .{ .caiu = e },
            .passo_entrada => |p| a.passo(p),
            .resposta_rede => |r| a.resposta(r),
            // Um 44 ou 16 até 5 s depois de um op 22 do aceitante: registra, ignora e para de
            // mandar op 22 (§7.14).
            .encerrada => |e| if (a.logoAposOp22()) a.sem_op22.store(true, .release) else return fimDe(e),
            .recusa => if (a.logoAposOp22()) a.sem_op22.store(true, .release),
            .redirect => |r| return .{ .redirect = r.host },
            .new_connection, .oferta_relay, .candidatos_tcp, .endpoint_mapeado, .candidatos_udp => if (a.ao_broker) |f| f(a.ctx, &m),
            .public_networks => |p| a.recebeBusca(p),
            .heartbeat => a.medirServidor(),
            .mensagem, .login_complete, .registered, .join_approved, .outro => {},
        }
        return null;
    }

    /// Uma mensagem que não passou na leitura estrita. A regra é a de §2.7 e §9.2: mensagem
    /// inválida derruba a sessão, e as operações pendentes falham com o erro dela (um 37 ou um
    /// 40 malformado fecha assim a operação de que é). As exceções não mexem no modelo: as do
    /// broker, que são de uma tentativa de peer e não da sessão (§8.3 e §8.6); o 44, que aqui
    /// só se registra (§7.14); o 42, que esta sessão não usa; e o 45, que só fecha a busca
    /// pendente como falha (§7.8).
    fn malformada(a: *Anexacao, msg: []const u8, err: anyerror) ?Fim {
        const m = tlv.lerMensagem(msg, .servidor) catch return .{ .caiu = err };
        switch (@as(controle.OpServidor, @fromBackingInt(m.op))) {
            .new_connection, .oferta_relay, .candidatos_tcp, .endpoint_mapeado, .candidatos_udp, .join_approved => {},
            .recusa => if (a.logoAposOp22()) a.sem_op22.store(true, .release),
            .public_networks => a.falharBusca(err),
            else => return .{ .caiu = err },
        }
        log.warn("o op {d} veio malformado ({s}): descartado", .{ m.op, @errorName(err) });
        return null;
    }

    /// Manda o op 22 do aceitante, a menos que um 44 ou 16 já tenha mandado parar (§7.14).
    pub fn pedirRelay(a: *Anexacao, msg: []const u8) !void {
        if (a.sem_op22.load(.acquire)) return error.SemOp22;
        a.op22_ms.store(a.agoraMs(), .release);
        try a.enviar(msg);
    }

    fn logoAposOp22(a: *Anexacao) bool {
        return a.agoraMs() - a.op22_ms.load(.acquire) < 5000;
    }

    /// O heartbeat voltou: o RTT do servidor é o tempo desde o envio. Só a primeira resposta
    /// de cada envio conta; uma resposta atrasada depois do prazo é ignorada.
    fn medirServidor(a: *Anexacao) void {
        const enviado = a.hb_ms.swap(0, .monotonic);
        if (enviado <= 0) return;
        const ms = a.agoraMs() - enviado;
        if (ms >= 0 and ms < 5000) a.servidor_rtt_ms.store(@intCast(ms), .monotonic);
    }

    /// A latência do último heartbeat até o servidor, em ms (0: ainda não mediu).
    pub fn servidorRtt(a: *const Anexacao) u32 {
        return a.servidor_rtt_ms.load(.monotonic);
    }

    fn aplicar(a: *Anexacao, snap: controle.Snapshot) !void {
        {
            try a.trava.lock(a.io);
            defer a.trava.unlock(a.io);
            try a.modelo.aplicar(snap);
        }
        a.avisar();
    }

    fn mudar(a: *Anexacao, n: controle.NetworksChanges) !void {
        if (n.erro) |e| log.warn("o op 41 trouxe {d} entrada(s) malformada(s) ({s}): ignoradas", .{ n.descartadas, @errorName(e) });
        const PresEv = struct { rid: u64, on: bool };
        var pres_evs: [64]PresEv = undefined;
        var pres_n: usize = 0;
        {
            try a.trava.lock(a.io);
            defer a.trava.unlock(a.io);
            var it = n.mudancas();
            while (it.next()) |x| switch (x) {
                .presenca => |pr| if (pres_n < pres_evs.len) {
                    pres_evs[pres_n] = .{ .rid = pr.rid, .on = pr.presenca.discavel() };
                    pres_n += 1;
                },
                .membro => |u| if (u.peer) |p| if (p.presenca) |pr| if (pres_n < pres_evs.len) {
                    pres_evs[pres_n] = .{ .rid = p.rid, .on = pr.discavel() };
                    pres_n += 1;
                },
                else => {},
            };
            try a.modelo.aplicarMudancas(n);
        }
        if (a.ao_presenca) |f| for (pres_evs[0..pres_n]) |ev| f(a.ctx, ev.rid, ev.on);
        a.avisar();
    }

    fn avisar(a: *Anexacao) void {
        if (a.ao_mudar) |f| f(a.ctx);
    }
};

fn fimDe(e: controle.Encerrada) Fim {
    return if (e.motivo == .substituida) .substituida else .{ .encerrada = e.motivo };
}

/// A espera antes de reconectar (§9.4): 1, 2, 4, 8, 16 e 30 s, com teto de 30 s.
pub fn espera(tentativa: u32) u32 {
    return @min(30, @as(u32, 1) << @intCast(@min(tentativa, 5)));
}

// --- Testes --------------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;
const rsa = @import("rsa.zig");

const rid_teste: u64 = 0x14a2b3c4d5e;
const credencial_teste = hex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf");

/// O 21 e o 38 de spec 02 §13.9 e §13.11, o 17 e um 16 com motivo 1.
const login_complete = hex("00000004" ++ "01000320" ++ "00000015" ++
    "00000004" ++ "0100025b" ++ "00000c1d");
const networks = hex("00000004" ++ "01000320" ++ "00000026" ++
    "0000010e" ++ "00001316" ++
    "00000004" ++ "01000305" ++ "1a2b3c4d" ++
    "00000010" ++ "09000305" ++ "fdfd000000000000000000001a2b3c4d" ++
    "0000003c" ++ "00001315" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000010" ++ "03000306" ++ "004f0066006900630069006e00610001" ++ "00000004" ++ "0100030a" ++ "00000002" ++
    "00000062" ++ "00001317" ++
    "00000008" ++ "020001e1" ++ "0000010000abcdef" ++
    "00000012" ++ "03000304" ++ "004e006f007400650062006f006f006b0001" ++
    "00000004" ++ "01000305" ++ "1a0a0b0c" ++
    "00000018" ++ "030001c9" ++ "003200300033002e0030002e003100310033002e00340001" ++
    "00000004" ++ "010003a0" ++ "00000001" ++
    "00000034" ++ "00001318" ++
    "00000008" ++ "020001e1" ++ "0000010000abcdef" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000004" ++ "0100030a" ++ "00000001");
const resposta_heartbeat = hex("00000004" ++ "01000320" ++ "00000011");
const substituida = hex("00000004" ++ "01000320" ++ "00000010" ++ "00000004" ++ "010001d2" ++ "00000001");

const AuthAnexacao = struct {
    fn segredo(_: *anyopaque, proposito: rsa.Purpose, id: u64) ?sessao.Segredo {
        if (proposito != .attach or id != rid_teste) return null;
        return .{ .senha = &credencial_teste };
    }
};

/// O servidor de teste: handshake, Login, 21 e 38; espera o primeiro heartbeat, responde e
/// encerra a sessão como se outra instância tivesse entrado.
fn servidorAnexacao(io: Io, server: *Io.net.Server) !void {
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
    var ac = try sessao.aceitarServidor(&sr.interface, &sw.interface, &rx, &tx, &chave, .{ .ptr = &nada, .segredo = AuthAnexacao.segredo }, &salt, .random(io));
    try testing.expectEqual(@as(u32, 20), (try tlv.lerMensagem(try ac.sessao.receber(), .cliente)).op);
    try ac.sessao.enviar(&login_complete);
    try ac.sessao.enviar(&networks);
    try testing.expectEqual(@as(u32, 4), (try tlv.lerMensagem(try ac.sessao.receber(), .cliente)).op);
    try ac.sessao.enviar(&resposta_heartbeat);
    // Do broker: um 7 com o CID 0, malformado, que se descarta sem derrubar a sessão, e o 29
    // só com o opcode e o CID, como o servidor oficial manda.
    try ac.sessao.enviar(&hex("00000004" ++ "01000320" ++ "00000007" ++ "00000008" ++ "020001c1" ++ "0000000000000000"));
    try ac.sessao.enviar(&hex("00000004" ++ "01000320" ++ "0000001d" ++ "00000008" ++ "020001c1" ++ "1122334455667788"));
    try ac.sessao.enviar(&substituida);
}

/// Conta as mensagens do broker que a anexação entrega.
const ContaBroker = struct {
    n: usize = 0,
    udp_vazio: bool = false,

    fn ao(p: ?*anyopaque, m: *const controle.DoServidor) void {
        const self: *ContaBroker = @ptrCast(@alignCast(p.?));
        self.n += 1;
        if (m.* == .candidatos_udp) self.udp_vazio = m.candidatos_udp.candidatos.lista().len == 0 and m.candidatos_udp.nonce == null;
    }
};

test "anexação de ponta a ponta: 21, 38 com o próprio VIP, heartbeat e a sessão substituída" {
    const io = testing.io;
    var addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var fut = try io.concurrent(servidorAnexacao, .{ io, &server });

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
    var s = try sessao.abrirCliente(&sr.interface, &sw.interface, &rx, &tx, &chave, .attach, rid_teste, &credencial_teste, &sorteio);
    try @import("cliente.zig").entrar(&s, "Bancada-07", 12);

    var modelo: Modelo = .init(testing.allocator);
    defer modelo.deinit();
    var trava: Io.Mutex = .init;
    var cb: ContaBroker = .{};
    var a: Anexacao = .{ .io = io, .s = &s, .modelo = &modelo, .trava = &trava, .ao_broker = ContaBroker.ao, .ctx = &cb };
    const fim = a.rodar();
    try testing.expect(fim == .substituida);
    try testing.expect(a.online.load(.acquire));
    // Só o 29 chegou à malha; o 7 malformado ficou de fora.
    try testing.expectEqual(@as(usize, 1), cb.n);
    try testing.expect(cb.udp_vazio);
    try testing.expectEqual(@as(?[4]u8, .{ 26, 43, 60, 77 }), modelo.vip);
    try testing.expectEqual(@as(?u32, 0xc1d), modelo.servidor_id);
    try testing.expectEqual(@as(usize, 1), modelo.redes.items.len);
    try testing.expectEqualStrings("Oficina", modelo.redes.items[0].nome);
    try testing.expectEqual(@as(usize, 1), modelo.peers.items.len);
    try testing.expectEqualStrings("Notebook", modelo.peers.items[0].nome);
    try testing.expectEqual([4]u8{ 26, 10, 11, 12 }, modelo.peers.items[0].vip);
    try testing.expectEqual(@as(?controle.Presenca, .online), modelo.peers.items[0].presenca);
    try fut.await(io);
}

/// O 39, o 37 e o 42 de spec 02 §13.5 (entrada pública em `Sala Azul`, ID e sequência 9).
const pedido_sala_azul = hex("00000004" ++ "0100031f" ++ "00000027" ++
    "00000044" ++ "0000131c" ++
    "00000014" ++ "03000306" ++ "00530061006c006100200041007a0075006c0001" ++
    "00000004" ++ "0b00033f" ++ "00000001" ++
    "00000008" ++ "02000340" ++ "0000000000000009" ++
    "00000004" ++ "010003be" ++ "00000009");
const resposta_sala_azul = hex("00000004" ++ "01000320" ++ "00000025" ++
    "0000006c" ++ "0000131a" ++
    "00000004" ++ "0100030c" ++ "00000002" ++
    "00000008" ++ "02000340" ++ "0000000000000009" ++
    "00000048" ++ "00001316" ++
    "00000040" ++ "00001315" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000014" ++ "03000306" ++ "00530061006c006100200041007a0075006c0001" ++
    "00000004" ++ "0100030a" ++ "00000001");
const aprovada_sala_azul = hex("00000004" ++ "01000320" ++ "0000002a" ++
    "0000003c" ++ "0000131f" ++
    "00000034" ++ "0000131e" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000008" ++ "020001e1" ++ "0000010000abcdef" ++
    "00000004" ++ "0100030a" ++ "00000002");

/// O servidor da entrada: 21 e 38, espera o 39 (pulando os heartbeats), confere byte a byte,
/// responde com o 37 e o 42 de §13.5 e encerra a sessão.
fn servidorEntrada(io: Io, server: *Io.net.Server) !void {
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
    var ac = try sessao.aceitarServidor(&sr.interface, &sw.interface, &rx, &tx, &chave, .{ .ptr = &nada, .segredo = AuthAnexacao.segredo }, &salt, .random(io));
    _ = try ac.sessao.receber(); // o Login
    try ac.sessao.enviar(&login_complete);
    try ac.sessao.enviar(&networks);
    // O 39 e o primeiro heartbeat, em qualquer ordem: fechar com um deles ainda a caminho
    // faria o kernel responder com RST, e o cliente perderia o 16.
    var viu_pedido = false;
    var viu_hb = false;
    while (!viu_pedido or !viu_hb) {
        const msg = try ac.sessao.receber();
        if ((try tlv.lerMensagem(msg, .cliente)).op == 4) {
            viu_hb = true;
            continue;
        }
        try testing.expectEqualSlices(u8, &pedido_sala_azul, msg);
        viu_pedido = true;
    }
    try ac.sessao.enviar(&resposta_sala_azul);
    try ac.sessao.enviar(&aprovada_sala_azul);
    try ac.sessao.enviar(&substituida);
}

const EsperaEntrada = struct {
    pronto: Io.Event = .unset,
    entrou: bool = false,

    fn ao(p: ?*anyopaque, nome: []const u8, r: Resultado) void {
        const self: *EsperaEntrada = @ptrCast(@alignCast(p.?));
        self.entrou = r == .ok and std.mem.eql(u8, nome, "Sala Azul");
        self.pronto.set(testing.io);
    }
};

fn rodarAnexacao(a: *Anexacao) Fim {
    return a.rodar();
}

test "entrada em rede pública de ponta a ponta (§13.5): 39, 37 e a rede no modelo" {
    const io = testing.io;
    var addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var srv = try io.concurrent(servidorEntrada, .{ io, &server });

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
    var s = try sessao.abrirCliente(&sr.interface, &sw.interface, &rx, &tx, &chave, .attach, rid_teste, &credencial_teste, &sorteio);
    try @import("cliente.zig").entrar(&s, "Bancada-07", 12);

    var modelo: Modelo = .init(testing.allocator);
    defer modelo.deinit();
    var trava: Io.Mutex = .init;
    var res: EsperaEntrada = .{};
    var a: Anexacao = .{ .io = io, .s = &s, .modelo = &modelo, .trava = &trava, .ao_entrar = EsperaEntrada.ao, .ctx = &res };
    a.ids.ultimo = 8;
    var sess = try io.concurrent(rodarAnexacao, .{&a});
    while (!a.online.load(.acquire)) try io.sleep(.fromMilliseconds(5), .awake);
    try a.entrarEmRede("Sala Azul", null);
    try res.pronto.wait(io);
    try testing.expect(res.entrou);
    try testing.expect(sess.await(io) == .substituida);
    try srv.await(io);
    var achou = false;
    for (modelo.redes.items) |r| achou = achou or std.mem.eql(u8, r.nome, "Sala Azul");
    try testing.expect(achou);
    // Os exemplos 13.11 e 13.5 usam o mesmo NID: a rede nova toma o lugar da "Oficina".
    try testing.expectEqual(@as(usize, 1), modelo.redes.items.len);
}

test "a espera entre reconexões" {
    try testing.expectEqual(@as(u32, 1), espera(0));
    try testing.expectEqual(@as(u32, 16), espera(4));
    try testing.expectEqual(@as(u32, 30), espera(5));
    try testing.expectEqual(@as(u32, 30), espera(40));
}

// --- Operações pendentes: avisos, respostas malformadas e prazos ---------------------------

const relay = @import("relay.zig");

/// O servidor de teste até a sessão ficar online (Login, o 21 e o 38 de §13.11), e depois o
/// `roteiro` com a sessão.
fn servidorCom(io: Io, server: *Io.net.Server, roteiro: *const fn (s: *sessao.Sessao) anyerror!void) !void {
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
    var ac = try sessao.aceitarServidor(&sr.interface, &sw.interface, &rx, &tx, &chave, .{ .ptr = &nada, .segredo = AuthAnexacao.segredo }, &salt, .random(io));
    _ = try ac.sessao.receber(); // o Login
    try ac.sessao.enviar(&login_complete);
    try ac.sessao.enviar(&networks);
    try roteiro(&ac.sessao);
}

/// O cliente de teste, depois do handshake e do Login. Fica no heap: a sessão aponta para o
/// leitor e o escritor daqui.
const ClienteTeste = struct {
    stream: Io.net.Stream,
    rb: [4096]u8,
    wb: [4096]u8,
    sr: Io.net.Stream.Reader,
    sw: Io.net.Stream.Writer,
    rx: [65536]u8,
    tx: [65536]u8,
    s: sessao.Sessao,
    fechado: bool = false,

    fn abrir(io: Io, server: *Io.net.Server) !*ClienteTeste {
        const c = try testing.allocator.create(ClienteTeste);
        errdefer testing.allocator.destroy(c);
        c.stream = try server.socket.address.connect(io, .{ .mode = .stream });
        errdefer c.stream.close(io);
        c.fechado = false;
        c.sr = c.stream.reader(io, &c.rb);
        c.sw = c.stream.writer(io, &c.wb);
        const chave = try rsa.PublicKey.init(&rsa.teste.n);
        const sorteio = sessao.Sorteio.novo(io, &chave);
        c.s = try sessao.abrirCliente(&c.sr.interface, &c.sw.interface, &c.rx, &c.tx, &chave, .attach, rid_teste, &credencial_teste, &sorteio);
        try @import("cliente.zig").entrar(&c.s, "Bancada-07", 12);
        return c;
    }

    /// Fecha a conexão (o servidor de teste lê até ela fechar). Pode ser chamado de novo.
    fn fechar(c: *ClienteTeste, io: Io) void {
        if (c.fechado) return;
        c.fechado = true;
        c.stream.close(io);
    }

    fn liberar(c: *ClienteTeste, io: Io) void {
        c.fechar(io);
        testing.allocator.destroy(c);
    }
};

const PedidoVisto = struct { id: u64, contexto: u32 };

/// Lê até o pedido `op` do cliente e o primeiro heartbeat, em qualquer ordem: fechar com um
/// deles ainda a caminho faria o kernel responder com RST. Volta o ID e o contexto do pedido.
fn esperarPedido(s: *sessao.Sessao, op: u32, tag_pedido: u32) !PedidoVisto {
    var pedido: ?PedidoVisto = null;
    var viu_hb = false;
    while (pedido == null or !viu_hb) {
        const m = try tlv.lerMensagem(try s.receber(), .cliente);
        if (m.op == 4) {
            viu_hb = true;
            continue;
        }
        if (m.op != op) continue;
        const c = try (try m.raiz.obrigatorio(tag_pedido)).conteiner();
        pedido = .{
            .id = try (try c.obrigatorio(controle.tag.id_requisicao)).int64(),
            .contexto = try (try c.obrigatorio(controle.tag.contexto)).int32(),
        };
    }
    return pedido.?;
}

/// Um 37 de gestão para `pedido`, com o RID 0 (que vale como ausente) e o contexto dado.
fn resposta37(buf: []u8, acao: controle.Acao, id: u64, contexto: u32) ![]const u8 {
    var w: Io.Writer = .fixed(buf);
    var e = try tlv.Codificador.mensagem(&w, .servidor, @backingInt(controle.OpServidor.resposta_rede));
    try e.abrir(controle.tag.resposta_rede);
    try e.int32(controle.tag.acao, @backingInt(acao));
    try e.int64(controle.tag.id_requisicao, id);
    try e.int32(controle.tag.contexto, contexto);
    try e.guid(controle.tag.nid, hex("5f3a9c10e2b74d0a8c6e11f0a2b3c4d5"));
    try e.int64(controle.tag.rid, 0);
    e.fechar();
    return w.buffered();
}

/// Lê até o cliente fechar a conexão.
fn ateFechar(s: *sessao.Sessao) void {
    while (true) _ = s.receber() catch return;
}

/// Responde à saída com um 37 válido (RID 0), depois o 17 e o 16.
fn roteiroSair(s: *sessao.Sessao) anyerror!void {
    const p = try esperarPedido(s, 52, controle.tag.gestao);
    var buf: [256]u8 = undefined;
    try s.enviar(try resposta37(&buf, .sair, p.id, p.contexto));
    try s.enviar(&resposta_heartbeat);
    try s.enviar(&substituida);
}

/// Responde à saída com um 37 de contexto 0, malformado, e espera o cliente fechar.
fn roteiroSairMalformado(s: *sessao.Sessao) anyerror!void {
    const p = try esperarPedido(s, 52, controle.tag.gestao);
    var buf: [256]u8 = undefined;
    try s.enviar(try resposta37(&buf, .sair, p.id, 0));
    ateFechar(s);
}

/// Não responde a nada: espera o cliente fechar.
fn roteiroMudo(s: *sessao.Sessao) anyerror!void {
    ateFechar(s);
}

/// Os avisos de uma gestão. De dentro deles, pede outra gestão, como a lista de permitidos do
/// daemon faz: com `op_trava` presa, isso travaria a sessão para sempre.
const Avisos = struct {
    a: *Anexacao = undefined,
    pronto: Io.Event = .unset,
    acao: ?controle.Acao = null,
    resultado: ?Resultado = null,
    gerir_reentrou: bool = false,
    mudar_reentrou: bool = false,
    busca_erro: ?anyerror = null,
    busca_pronta: Io.Event = .unset,

    fn reentrar(self: *Avisos) bool {
        self.a.gerirRede("Nenhuma", .excluir) catch |e| return e == error.RedeDesconhecida or e == error.SessaoEncerrada;
        return false;
    }

    fn aoMudar(p: ?*anyopaque) void {
        const self: *Avisos = @ptrCast(@alignCast(p.?));
        if (self.reentrar()) self.mudar_reentrou = true;
    }

    fn aoGerir(p: ?*anyopaque, _: []const u8, acao: controle.Acao, r: Resultado) void {
        const self: *Avisos = @ptrCast(@alignCast(p.?));
        self.gerir_reentrou = self.reentrar();
        self.acao = acao;
        self.resultado = r;
        self.pronto.set(testing.io);
    }

    fn aoBusca(p: ?*anyopaque, _: []const BuscaItem, _: u64, erro: ?anyerror) void {
        const self: *Avisos = @ptrCast(@alignCast(p.?));
        self.busca_erro = erro;
        self.busca_pronta.set(testing.io);
    }
};

test "sair: o 37 válido, mesmo com o RID 0, fecha a gestão sem derrubar a sessão, e os avisos podem pedir outra" {
    const io = testing.io;
    var addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var srv = try io.concurrent(servidorCom, .{ io, &server, &roteiroSair });
    defer srv.cancel(io) catch {};
    const c = try ClienteTeste.abrir(io, &server);
    defer c.liberar(io);

    var modelo: Modelo = .init(testing.allocator);
    defer modelo.deinit();
    modelo.eu_rid = rid_teste;
    var trava: Io.Mutex = .init;
    var av: Avisos = .{};
    var a: Anexacao = .{ .io = io, .s = &c.s, .modelo = &modelo, .trava = &trava, .ao_mudar = Avisos.aoMudar, .ao_gerir = Avisos.aoGerir, .ctx = &av };
    av.a = &a;
    var sess = try io.concurrent(rodarAnexacao, .{&a});
    defer _ = sess.cancel(io);
    while (!a.online.load(.acquire)) try io.sleep(.fromMilliseconds(5), .awake);
    try a.sairDeRede("Oficina");
    try relay.comPrazo(io, .fromSeconds(10), Io.Event.wait, .{ &av.pronto, io });
    try testing.expect(av.resultado.? == .ok);
    try testing.expectEqual(controle.Acao.sair, av.acao.?);
    try testing.expect(av.gerir_reentrou);
    try testing.expect(av.mudar_reentrou);
    // A sessão seguiu até o 16 do servidor.
    try testing.expect(sess.await(io) == .substituida);
    try srv.await(io);
    try testing.expectEqual(@as(usize, 0), modelo.redes.items.len);
    // O peer ficou sem rede nenhuma: descartado (§7.6).
    try testing.expectEqual(@as(usize, 0), modelo.peers.items.len);
}

test "um 37 malformado da gestão pendente: a gestão falha e a sessão cai" {
    const io = testing.io;
    var addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var srv = try io.concurrent(servidorCom, .{ io, &server, &roteiroSairMalformado });
    defer srv.cancel(io) catch {};
    const c = try ClienteTeste.abrir(io, &server);
    defer c.liberar(io);

    var modelo: Modelo = .init(testing.allocator);
    defer modelo.deinit();
    var trava: Io.Mutex = .init;
    var av: Avisos = .{};
    var a: Anexacao = .{ .io = io, .s = &c.s, .modelo = &modelo, .trava = &trava, .ao_gerir = Avisos.aoGerir, .ctx = &av };
    av.a = &a;
    var sess = try io.concurrent(rodarAnexacao, .{&a});
    defer _ = sess.cancel(io);
    while (!a.online.load(.acquire)) try io.sleep(.fromMilliseconds(5), .awake);
    try a.sairDeRede("Oficina");
    const fim = sess.await(io);
    try testing.expectEqual(@as(anyerror, error.CorrelacaoInvalida), fim.caiu);
    try testing.expectEqual(@as(anyerror, error.CorrelacaoInvalida), av.resultado.?.falhou);
    // Sem deduzir sucesso: a rede fica até o snapshot da reconexão.
    try testing.expectEqual(@as(usize, 1), modelo.redes.items.len);
    // Depois do fim, nenhuma operação nova começa.
    try testing.expectError(error.SessaoEncerrada, a.sairDeRede("Oficina"));
    c.fechar(io);
    try srv.await(io);
}

test "prazos: a busca sem resposta só falha; a gestão sem resposta falha e derruba a sessão" {
    const io = testing.io;
    var addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var srv = try io.concurrent(servidorCom, .{ io, &server, &roteiroMudo });
    defer srv.cancel(io) catch {};
    const c = try ClienteTeste.abrir(io, &server);
    defer c.liberar(io);

    var modelo: Modelo = .init(testing.allocator);
    defer modelo.deinit();
    var trava: Io.Mutex = .init;
    var av: Avisos = .{};
    var a: Anexacao = .{
        .io = io,
        .s = &c.s,
        .modelo = &modelo,
        .trava = &trava,
        .ao_gerir = Avisos.aoGerir,
        .ao_busca = Avisos.aoBusca,
        .ctx = &av,
        .prazo_busca_ms = 100,
        .prazo_operacao_ms = 1000,
    };
    av.a = &a;
    var sess = try io.concurrent(rodarAnexacao, .{&a});
    defer _ = sess.cancel(io);
    while (!a.online.load(.acquire)) try io.sleep(.fromMilliseconds(5), .awake);
    try a.buscarRedes("", 0);
    try a.sairDeRede("Oficina");
    try testing.expectError(error.BuscaEmAndamento, a.buscarRedes("", 0));
    try testing.expectError(error.GestaoEmAndamento, a.sairDeRede("Oficina"));
    // A busca vence primeiro e falha, com a sessão de pé.
    try relay.comPrazo(io, .fromSeconds(10), Io.Event.wait, .{ &av.busca_pronta, io });
    try testing.expectEqual(@as(?anyerror, error.SemResposta), av.busca_erro);
    try testing.expect(av.resultado == null);
    // Depois, a gestão: falha, e a sessão cai para recarregar o snapshot.
    const fim = sess.await(io);
    try testing.expectEqual(@as(anyerror, error.SemResposta), fim.caiu);
    try testing.expectEqual(@as(anyerror, error.SemResposta), av.resultado.?.falhou);
    try testing.expectEqual(controle.Acao.sair, av.acao.?);
    c.fechar(io);
    try srv.await(io);
}

/// O que o `ao_busca` recebeu.
const Pagina = struct {
    n: usize = 0,
    cursor: u64 = 0,
    erro: ?anyerror = null,
    ultimo_buf: [96]u8 = undefined,
    ultimo_len: usize = 0,
    longo_buf: [96]u8 = undefined,
    longo_len: usize = 0,

    fn ao(p: ?*anyopaque, itens: []const BuscaItem, cursor: u64, erro: ?anyerror) void {
        const self: *Pagina = @ptrCast(@alignCast(p.?));
        self.n = itens.len;
        self.cursor = cursor;
        self.erro = erro;
        if (itens.len == 0) return;
        const longo = itens[0].nome();
        @memcpy(self.longo_buf[0..longo.len], longo);
        self.longo_len = longo.len;
        const ultimo = itens[itens.len - 1].nome();
        @memcpy(self.ultimo_buf[0..ultimo.len], ultimo);
        self.ultimo_len = ultimo.len;
    }
};

test "busca: a página inteira chega à janela, com o nome longo cortado num ponto de código inteiro" {
    // 130 redes, mais que a pilha: a primeira com um nome de 100 bytes em UTF-8 ("a" e 33 "€"),
    // e a última com o enchimento de controle que o servidor oficial às vezes põe.
    const longo = "a" ++ comptime repetir("€", 33);
    var buf: [16384]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var e = try tlv.Codificador.mensagem(&w, .servidor, @backingInt(controle.OpServidor.public_networks));
    try e.abrir(controle.tag.resultado);
    try e.int64(controle.tag.id_requisicao, 7);
    try e.int64(controle.tag.cursor, 999);
    for (0..130) |i| {
        try e.abrir(controle.tag.rede_publica);
        var nb: [16]u8 = undefined;
        var fio: [256]u8 = undefined;
        const nome = if (i == 0) longo else if (i == 129) "Ultima\x00lixo" else try std.fmt.bufPrint(&nb, "Rede {d}", .{i});
        try e.registro(controle.tag.nome_rede, nomeCru(&fio, nome));
        try e.int32(controle.tag.contagem_membros, @intCast(i));
        e.fechar();
    }
    e.fechar();
    const p = (try controle.lerDoServidor(w.buffered())).public_networks;

    var modelo: Modelo = .init(testing.allocator);
    defer modelo.deinit();
    var trava: Io.Mutex = .init;
    var pg: Pagina = .{};
    var a: Anexacao = .{ .io = testing.io, .s = undefined, .modelo = &modelo, .trava = &trava, .ao_busca = Pagina.ao, .ctx = &pg };
    // Uma resposta de outra busca não é desta.
    a.busca = .{ .id = 8 };
    a.recebeBusca(p);
    try testing.expectEqual(@as(usize, 0), pg.n);
    a.busca = .{ .id = 7 };
    a.recebeBusca(p);
    try testing.expectEqual(@as(?anyerror, null), pg.erro);
    try testing.expectEqual(@as(usize, 130), pg.n);
    try testing.expectEqual(@as(u64, 999), pg.cursor);
    // 96 bytes cortariam o 32º "€" no meio: fica o "a" e 31 "€".
    try testing.expectEqualStrings("a" ++ comptime repetir("€", 31), pg.longo_buf[0..pg.longo_len]);
    try testing.expectEqualStrings("Ultima", pg.ultimo_buf[0..pg.ultimo_len]);
    try testing.expectEqual(@as(?@TypeOf(a.busca.?), null), a.busca);
}

fn repetir(comptime s: []const u8, comptime n: usize) []const u8 {
    var out: []const u8 = "";
    for (0..n) |_| out = out ++ s;
    return out;
}

/// Um nome de terceiro como vem do fio (UTF-16BE e o terminador `00 01`), sem a leitura
/// estrita: o NUL passa.
fn nomeCru(buf: []u8, s: []const u8) []const u8 {
    var i: usize = 0;
    var it = (std.unicode.Utf8View.init(s) catch unreachable).iterator();
    while (it.nextCodepoint()) |cp| : (i += 2) std.mem.writeInt(u16, buf[i..][0..2], @intCast(cp), .big);
    buf[i] = 0;
    buf[i + 1] = 1;
    return buf[0 .. i + 2];
}

test "modelo: o peer que fica sem rede é descartado, e um nome que não mudou não cresce a arena" {
    var modelo: Modelo = .init(testing.allocator);
    defer modelo.deinit();
    modelo.eu_rid = rid_teste;
    try modelo.aplicar((try controle.lerDoServidor(&networks)).networks.snapshot.?);
    try testing.expectEqual(@as(usize, 1), modelo.peers.items.len);

    // O upsert do mesmo peer, com o mesmo nome: o nome guardado é o mesmo.
    const nome_antes = modelo.peers.items[0].nome.ptr;
    const upsert = hex("00000004" ++ "01000320" ++ "00000029" ++
        "00000062" ++ "0000131f" ++
        "0000005a" ++ "0000131e" ++
        "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
        "00000004" ++ "0100030a" ++ "00000001" ++
        "00000008" ++ "020001e1" ++ "0000010000abcdef" ++
        "00000012" ++ "03000304" ++ "004e006f007400650062006f006f006b0001" ++
        "00000004" ++ "01000305" ++ "1a0a0b0c");
    try modelo.aplicarMudancas((try controle.lerDoServidor(&upsert)).networks_changes);
    try testing.expectEqual(nome_antes, modelo.peers.items[0].nome.ptr);

    // Expulso da única rede que dividia com este nó: o peer some junto (§7.6 d).
    const expulso = hex("00000004" ++ "01000320" ++ "00000029" ++ "00000040" ++ "0000131f" ++
        "00000038" ++ "0000131d" ++ "00000008" ++ "020001e1" ++ "0000010000abcdef" ++ "00000008" ++ "020001e1" ++ "0000014a2b3c4d5e" ++
        "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5");
    try modelo.aplicarMudancas((try controle.lerDoServidor(&expulso)).networks_changes);
    try testing.expectEqual(@as(usize, 1), modelo.redes.items.len);
    try testing.expectEqual(@as(usize, 0), modelo.associacoes.items.len);
    try testing.expectEqual(@as(usize, 0), modelo.peers.items.len);
}
