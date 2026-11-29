//! A janela conversa com o daemon (`larperd servico`) pelo socket local: a cada mudança chega
//! o estado inteiro, que vira o modelo que a tela mostra. Sem daemon, a tela fica nos dados de
//! exemplo e tenta de novo a cada 2 s. Pela mesma conexão, a janela manda os comandos.
const std = @import("std");
const Io = std.Io;
const lk = @import("larperkit");
const larper = @import("larper");
const mo = @import("modelo.zig");

/// Um modelo vindo do daemon, com a memória dele.
pub const Real = struct {
    arena: std.heap.ArenaAllocator,
    modelo: mo.Modelo,

    pub fn liberar(r: *Real, gpa: std.mem.Allocator) void {
        r.arena.deinit();
        gpa.destroy(r);
    }
};

/// Onde a thread do socket deixa o modelo novo para a janela pegar no próximo quadro.
pub const Caixa = struct {
    trava: Io.Mutex = .init,
    novo: ?*Real = null,
    /// A conexão com o daemon caiu (ou nunca abriu): a janela volta aos dados de exemplo.
    caiu: bool = false,
    /// A conexão aberta, para os comandos.
    stream: ?Io.net.Stream = null,
    /// A janela está fechando: a conversa não tenta de novo.
    parando: bool = false,
};

/// Encerra a conversa: o `shutdown` acorda a leitura parada no socket (o cancelamento do `Io`
/// não a interrompe), e `escutar` sai em vez de tentar de novo.
pub fn parar(io: Io, caixa: *Caixa) void {
    caixa.trava.lockUncancelable(io);
    defer caixa.trava.unlock(io);
    caixa.parando = true;
    if (caixa.stream) |st| st.shutdown(io, .both) catch {};
}

/// Manda um comando ao daemon (uma linha JSON). Falso se não houver daemon. Pega a trava da
/// caixa (que não é recursiva): quem já a segura copia o que precisa, solta e só então manda.
pub fn enviar(io: Io, caixa: *Caixa, cmd: larper.ipc.Comando) bool {
    caixa.trava.lockUncancelable(io);
    defer caixa.trava.unlock(io);
    const st = caixa.stream orelse return false;
    return escrever(io, st, cmd);
}

/// Manda um comando por uma conexão própria, para um daemon com que a janela não está
/// conversando (o serviço que vai passar para o systemd, por exemplo).
pub fn enviarAvulso(io: Io, caminho: []const u8, cmd: larper.ipc.Comando) bool {
    larper.ipc.conferirPasta(caminho) catch return false;
    const ua = Io.net.UnixAddress.init(caminho) catch return false;
    const st = ua.connect(io) catch return false;
    defer st.close(io);
    return escrever(io, st, cmd);
}

fn escrever(io: Io, st: Io.net.Stream, cmd: larper.ipc.Comando) bool {
    var buf: [2048]u8 = undefined;
    var sw = st.writer(io, &buf);
    std.json.Stringify.value(cmd, .{ .emit_null_optional_fields = false }, &sw.interface) catch return false;
    sw.interface.writeByte('\n') catch return false;
    sw.interface.flush() catch return false;
    return true;
}

pub fn escutar(io: Io, gpa: std.mem.Allocator, caminho: []const u8, caixa: *Caixa) Io.Cancelable!void {
    while (true) {
        conversar(io, gpa, caminho, caixa) catch |e| if (e == error.Canceled) return error.Canceled;
        caixa.trava.lockUncancelable(io);
        caixa.caiu = true;
        const parando = caixa.parando;
        caixa.trava.unlock(io);
        if (parando) return;
        lk.window.wake(2);
        try io.sleep(.fromSeconds(2), .awake);
    }
}

fn conversar(io: Io, gpa: std.mem.Allocator, caminho: []const u8, caixa: *Caixa) !void {
    // Sem XDG_RUNTIME_DIR o socket mora em /tmp: a pasta tem de ser só deste usuário, ou a janela
    // mandaria senhas para quem a criou.
    larper.ipc.conferirPasta(caminho) catch |e| {
        std.log.warn("a pasta do socket {s} não é segura ({s}): sem conversa com o daemon", .{ caminho, @errorName(e) });
        return e;
    };
    const ua = try Io.net.UnixAddress.init(caminho);
    const st = try ua.connect(io);
    defer st.close(io);
    caixa.trava.lockUncancelable(io);
    caixa.stream = st;
    caixa.trava.unlock(io);
    defer {
        caixa.trava.lockUncancelable(io);
        caixa.stream = null;
        caixa.trava.unlock(io);
    }
    // Uma linha é o estado inteiro: com muitas redes, passa de 64 KiB.
    const buf = try gpa.alloc(u8, 4 << 20);
    defer gpa.free(buf);
    var sr = st.reader(io, buf);
    while (true) {
        const linha = try sr.interface.takeDelimiterExclusive('\n');
        sr.interface.toss(1);
        const real = try montar(gpa, linha);
        caixa.trava.lockUncancelable(io);
        if (caixa.novo) |velho| velho.liberar(gpa);
        caixa.novo = real;
        caixa.caiu = false;
        caixa.trava.unlock(io);
        lk.window.wake(1);
    }
}

/// Se há um daemon atendendo no socket agora.
pub fn ativo(io: Io, caminho: []const u8) bool {
    const ua = Io.net.UnixAddress.init(caminho) catch return false;
    const st = ua.connect(io) catch return false;
    st.close(io);
    return true;
}

/// Lê um estado só e devolve (o modo de foto usa, para mostrar o daemon de verdade).
pub fn lerUmaVez(io: Io, gpa: std.mem.Allocator, caminho: []const u8) !*Real {
    const ua = try Io.net.UnixAddress.init(caminho);
    const st = try ua.connect(io);
    defer st.close(io);
    // O mesmo tamanho da conversa: com muitas redes, a linha passa de 64 KiB.
    const buf = try gpa.alloc(u8, 4 << 20);
    defer gpa.free(buf);
    var sr = st.reader(io, buf);
    return montar(gpa, try sr.interface.takeDelimiterExclusive('\n'));
}

/// A geração de cada modelo montado (ver `Modelo.geracao`): 0 fica para o modelo sem daemon.
var geracoes: std.atomic.Value(u64) = .init(0);

/// Um campo do estado que o daemon pode ainda não ter (o protocolo cresce aos poucos): sem
/// ele no `ipc.Estado`, o valor padrão.
fn campo(e: *const larper.ipc.Estado, comptime nome: []const u8) []const u8 {
    return if (@hasField(larper.ipc.Estado, nome)) @field(e.*, nome) else "";
}

/// Um nome de busca que a janela e o protocolo aceitam. Se o servidor mandar um nome
/// truncado no meio de um caractere (ou o JSON virar bytes), fica só o ASCII imprimível.
fn nomeValido(a: std.mem.Allocator, s: []const u8) ![]const u8 {
    if (std.unicode.utf8ValidateSlice(s)) return s;
    var i: usize = 0;
    while (i < s.len) {
        const n: usize = std.unicode.utf8ByteSequenceLength(s[i]) catch break;
        if (i + n > s.len or !std.unicode.utf8ValidateSlice(s[i..][0..n])) break;
        if (s[i] < 0x20 or s[i] == 0x7f) break;
        i += n;
    }
    if (i > 0) return try a.dupe(u8, s[0..i]);
    var out = try a.alloc(u8, s.len);
    var n: usize = 0;
    for (s) |ch| if (ch >= 0x20 and ch < 0x7f) {
        out[n] = ch;
        n += 1;
    };
    return out[0..n];
}

fn montar(gpa: std.mem.Allocator, linha: []const u8) !*Real {
    const r = try gpa.create(Real);
    r.arena = .init(gpa);
    errdefer r.liberar(gpa);
    const a = r.arena.allocator();
    const e = try std.json.parseFromSliceLeaky(larper.ipc.Estado, a, linha, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
    const redes = try a.alloc(mo.Rede, e.redes.len);
    for (e.redes, redes) |er, *rd| {
        const peers = try a.alloc(mo.Peer, er.peers.len);
        for (er.peers, peers) |ep, *p| {
            p.* = .{
                .nome = ep.nome,
                .ip = ep.ip,
                .ipv6 = "",
                // O daemon conta o transporte do canal: "tcp" e "udp" são diretos.
                .rota = if (!ep.conectado) (if (ep.online) .online else .offline) else if (std.mem.eql(u8, ep.rota, "tcp") or std.mem.eql(u8, ep.rota, "udp")) .direta else .relay,
                .ping = @floatFromInt(ep.ms),
                .perda = @as(f32, @floatFromInt(ep.perda_pm)) / 1000.0,
                .jitter = @floatFromInt(ep.jitter_ms),
                .lan_jogo = ep.lan_jogo,
                .lan_porta = ep.lan_porta,
                .rid = ep.rid,
                .admin = std.mem.eql(u8, ep.papel, "admin"),
                .pendente = std.mem.eql(u8, ep.papel, "pendente"),
                .rx = @floatFromInt(ep.rx),
                .tx = @floatFromInt(ep.tx),
                .minutos = ep.segundos / 60,
            };
            if (ep.ms > 0) p.hist = @splat(@floatFromInt(ep.ms));
        }
        rd.* = .{ .nome = er.nome, .privada = er.privada, .peers = peers, .admin = std.mem.eql(u8, er.papel, "admin"), .pausada = er.pausada };
    }
    const buscas = try a.alloc(mo.Busca, e.busca.len);
    for (e.busca, buscas) |eb, *b| b.* = .{ .nome = nomeValido(a, eb.nome) catch "", .membros = eb.membros };
    const transf = try a.alloc(mo.Transferencia, e.transferencias.len);
    var nt: usize = 0;
    for (e.transferencias) |et| {
        const est = std.meta.stringToEnum(mo.EstadoArq, et.estado) orelse continue;
        transf[nt] = .{ .id = et.id, .rid = et.rid, .peer = et.peer, .recebendo = et.recebendo, .estado = est, .motivo = et.motivo, .nome = et.nome, .total = et.total, .feitos = et.feitos, .bps = et.bps };
        nt += 1;
    }
    const eventos = try a.alloc(mo.Evento, e.eventos.len);
    // "entrou" e "saiu" também vêm do daemon (são eles que viram aviso do sistema); um tipo
    // que a janela ainda não conhece fica como canal caído.
    const TipoEvento = @FieldType(mo.Evento, "tipo");
    for (e.eventos, eventos) |ee, *ev| ev.* = .{
        .tipo = std.meta.stringToEnum(TipoEvento, ee.tipo) orelse .caiu,
        .quem = ee.quem,
        .rede = ee.rede,
        .minutos = ee.segundos / 60,
    };
    r.modelo = .{
        .eu = .{ .nome = e.nome, .ip = e.ip, .ipv6 = e.ipv6, .servidor_ms = @floatFromInt(e.servidor_ms) },
        .eventos = eventos,
        .redes = redes,
        .exemplo = false,
        .conexao = std.meta.stringToEnum(mo.Conexao, e.conexao) orelse .conectando,
        .aviso = e.aviso,
        .rede_virtual = e.rede_virtual,
        .lan = e.lan,
        .escudo = e.escudo,
        .escudo_portas = e.escudo_portas,
        .escudo_bloqueados = e.escudo_bloqueados,
        .dscp = e.dscp,
        .dns_magico = e.dns_magico,
        .dns_ativo = e.dns_ativo,
        .dns_endereco = e.dns_endereco,
        .dns_erro = e.dns_erro,
        .web_ativo = e.web_ativo,
        .web_url = e.web_url,
        .transferencias = transf[0..nt],
        .pasta_recebidos = e.pasta_recebidos,
        .identidade_ativa = e.identidade_ativa,
        .identidades = e.identidades,
        .aviso_n = e.aviso_n,
        .aviso_ok = e.aviso_ok,
        .aviso_cmd = campo(&e, "aviso_cmd"),
        .aviso_rede = campo(&e, "aviso_rede"),
        .geracao = geracoes.fetchAdd(1, .monotonic) + 1,
        .busca = buscas,
        .busca_cursor = e.busca_cursor,
        .busca_ok = e.busca_ok,
        .busca_erro = e.busca_erro,
        .busca_versao = e.busca_versao,
    };
    return r;
}
