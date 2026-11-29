//! As preferências da interface (tema, modo claro ou escuro, idioma e modo avançado), num
//! arquivo de texto na pasta de dados que a SDL indica para o app
//! (~/.local/share/larper/larperradmin no Linux, %APPDATA%\larper\larperradmin no Windows).
//! Os dois arquivos (prefs.txt e extras.txt, que guarda senhas de rede) são gravados de uma
//! vez, por um temporário que troca de nome, e só o usuário lê (0600 fora do Windows).
const std = @import("std");
const builtin = @import("builtin");
const lk = @import("larperkit");
const c = lk.c;

/// Quantas redes a ordem guardada acompanha; as que passarem disso vão no fim, na ordem do
/// daemon.
pub const max_redes = 64;

pub const Prefs = struct {
    tema: u8 = 0,
    /// 0 escuro, 1 claro, 2 o do sistema.
    modo: u8 = 2,
    /// 0 português, 1 inglês.
    idioma: u8 = 0,
    avancado: bool = false,
    /// A janela sobe o daemon quando abre, se ele não estiver rodando.
    servico_auto: bool = true,
    /// Fechar a janela esconde na bandeja em vez de sair (só vale se a bandeja existir).
    fechar_bandeja: bool = true,
    /// Abrir já escondida na bandeja (só vale se a bandeja existir).
    iniciar_minimizado: bool = false,
    /// Notificações do sistema (apenas entrada/saída em redes privadas pequenas).
    notificacoes: bool = true,
    /// Notificar quando um amigo favoritado ficar online/conectar.
    notificar_favoritos: bool = true,
    /// Filtro rápido da lista de peers: 0 = todos, 1 = conectados, 2 = ocultar offline.
    filtro_lista: u8 = 0,
    /// A largura da lista no layout largo (0: automática).
    lista: u16 = 0,
    /// A ordem das redes na lista: índices em `Modelo.redes` (o arquivo guarda por nome).
    ordem: [max_redes]u8 = blk: {
        var o: [max_redes]u8 = undefined;
        for (&o, 0..) |*x, i| x.* = @intCast(i);
        break :blk o;
    },

    /// Garante que `ordem[0..n]` tem cada rede uma vez; o que faltar entra no fim.
    pub fn normalizar(p: *Prefs, n_redes: usize) void {
        const n = @min(n_redes, p.ordem.len);
        var visto: [max_redes]bool = @splat(false);
        var out: [max_redes]u8 = undefined;
        var k: usize = 0;
        for (p.ordem[0..n]) |i| if (i < n and !visto[i]) {
            visto[i] = true;
            out[k] = i;
            k += 1;
        };
        for (0..n) |i| if (!visto[i]) {
            out[k] = @intCast(i);
            k += 1;
        };
        @memcpy(p.ordem[0..n], out[0..n]);
    }
};

const modos = [_][]const u8{ "escuro", "claro", "sistema" };

/// A ordem por nome ("a|b|c"), a última que se soube: a do arquivo, e depois a de cada
/// gravação com redes. Sem daemon (nenhuma rede), é ela que volta para o arquivo e que se
/// aplica quando as redes chegam.
var ordem_salva: [8192]u8 = undefined;
var ordem_salva_len: usize = 0;

/// Os nomes de `redes` na ordem de `p`, juntos por "|", em `buf`. Sem redes, a última ordem
/// conhecida. Um nome com "|" ou controle não entra (vai para o fim ao ler).
pub fn ordemTexto(p: *const Prefs, redes: []const []const u8, buf: []u8) []const u8 {
    if (redes.len == 0) {
        const n = @min(ordem_salva_len, buf.len);
        @memcpy(buf[0..n], ordem_salva[0..n]);
        return buf[0..n];
    }
    var w: std.Io.Writer = .fixed(buf);
    var primeiro = true;
    for (p.ordem[0..@min(redes.len, p.ordem.len)]) |i| {
        const nome = redes[i];
        if (std.mem.findScalar(u8, nome, '|') != null or temControle(nome)) continue;
        w.print("{s}{s}", .{ if (primeiro) "" else "|", nome }) catch break;
        primeiro = false;
    }
    return w.buffered();
}

/// Põe em `p.ordem` a ordem por nome de `texto` para as redes de agora; as que o texto não
/// cita vão para o fim, na ordem do daemon.
pub fn aplicarOrdem(p: *Prefs, texto: []const u8, redes: []const []const u8) void {
    var n: usize = 0;
    var nomes = std.mem.splitScalar(u8, texto, '|');
    while (nomes.next()) |nome| {
        if (n == p.ordem.len) break;
        for (redes[0..@min(redes.len, p.ordem.len)], 0..) |r, i| if (std.mem.eql(u8, r, nome)) {
            if (std.mem.findScalar(u8, p.ordem[0..n], @intCast(i)) == null) {
                p.ordem[n] = @intCast(i);
                n += 1;
            }
            break;
        };
    }
    // Marca o resto como "fora" para o `normalizar` completar na ordem do daemon.
    for (p.ordem[n..]) |*o| o.* = std.math.maxInt(u8);
    p.normalizar(redes.len);
}

/// Guarda a ordem por nome como a última conhecida (a que volta quando não há redes).
pub fn lembrarOrdem(texto: []const u8) void {
    ordem_salva_len = @min(texto.len, ordem_salva.len);
    @memcpy(ordem_salva[0..ordem_salva_len], texto[0..ordem_salva_len]);
}

fn caminho(buf: []u8) ?[:0]const u8 {
    const base = c.SDL_GetPrefPath("larper", "larperradmin") orelse return null;
    defer c.SDL_free(base);
    return std.fmt.bufPrintSentinel(buf, "{s}prefs.txt", .{std.mem.span(base)}, 0) catch null;
}

/// As preferências guardadas. O que faltar fica no padrão; o idioma padrão é o do sistema.
/// `redes`: os nomes das redes, para a ordem guardada (por nome) virar índices.
pub fn ler(temas: []const []const u8, redes: []const []const u8) Prefs {
    var p: Prefs = .{ .idioma = if (sistemaEmPortugues()) 0 else 1 };
    var buf: [1024]u8 = undefined;
    const path = caminho(&buf) orelse return p;
    var len: usize = 0;
    const raw = c.SDL_LoadFile(path.ptr, &len) orelse return p;
    defer c.SDL_free(raw);
    const data: [*]const u8 = @ptrCast(raw);
    var it = std.mem.splitScalar(u8, data[0..len], '\n');
    var viu_segundo_plano = false;
    while (it.next()) |linha| {
        const eq = std.mem.findScalar(u8, linha, '=') orelse continue;
        const k = std.mem.trim(u8, linha[0..eq], " \r\t");
        const v = std.mem.trim(u8, linha[eq + 1 ..], " \r\t");
        if (std.mem.eql(u8, k, "tema")) {
            for (temas, 0..) |t, i| if (std.mem.eql(u8, t, v)) {
                p.tema = @intCast(i);
            };
        } else if (std.mem.eql(u8, k, "modo")) {
            for (modos, 0..) |m, i| if (std.mem.eql(u8, m, v)) {
                p.modo = @intCast(i);
            };
        } else if (std.mem.eql(u8, k, "idioma")) {
            p.idioma = if (std.mem.eql(u8, v, "en")) 1 else 0;
        } else if (std.mem.eql(u8, k, "avancado")) {
            p.avancado = std.mem.eql(u8, v, "sim");
        } else if (std.mem.eql(u8, k, "servico")) {
            p.servico_auto = !std.mem.eql(u8, v, "manual");
        } else if (std.mem.eql(u8, k, "segundo_plano")) {
            p.fechar_bandeja = !std.mem.eql(u8, v, "nao");
            viu_segundo_plano = true;
        } else if (std.mem.eql(u8, k, "bandeja")) {
            if (!viu_segundo_plano and std.mem.eql(u8, v, "sim")) p.fechar_bandeja = true;
        } else if (std.mem.eql(u8, k, "minimizado")) {
            p.iniciar_minimizado = std.mem.eql(u8, v, "sim");
        } else if (std.mem.eql(u8, k, "notificacoes")) {
            p.notificacoes = !std.mem.eql(u8, v, "nao");
        } else if (std.mem.eql(u8, k, "notificar_favoritos")) {
            p.notificar_favoritos = !std.mem.eql(u8, v, "nao");
        } else if (std.mem.eql(u8, k, "filtro_lista")) {
            p.filtro_lista = @min(@as(u8, 2), std.fmt.parseInt(u8, v, 10) catch 0);
        } else if (std.mem.eql(u8, k, "lista")) {
            p.lista = std.fmt.parseInt(u16, v, 10) catch 0;
        } else if (std.mem.eql(u8, k, "ordem")) {
            lembrarOrdem(v);
        }
    }
    aplicarOrdem(&p, ordem_salva[0..ordem_salva_len], redes);
    return p;
}

pub fn gravar(io: std.Io, p: Prefs, temas: []const []const u8, redes: []const []const u8) void {
    var buf: [1024]u8 = undefined;
    const path = caminho(&buf) orelse return;
    var ob: [8192]u8 = undefined;
    const ordem = ordemTexto(&p, redes, &ob);
    lembrarOrdem(ordem);
    var out: [12288]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    w.print("tema={s}\nmodo={s}\nidioma={s}\navancado={s}\nservico={s}\nbandeja={s}\nsegundo_plano={s}\nminimizado={s}\nnotificacoes={s}\nnotificar_favoritos={s}\nfiltro_lista={d}\nlista={d}\nordem={s}\n", .{
        temas[p.tema],
        modos[p.modo],
        if (p.idioma == 1) "en" else "pt",
        if (p.avancado) "sim" else "nao",
        if (p.servico_auto) "auto" else "manual",
        if (p.fechar_bandeja) "sim" else "nao",
        if (p.fechar_bandeja) "sim" else "nao",
        if (p.iniciar_minimizado) "sim" else "nao",
        if (p.notificacoes) "sim" else "nao",
        if (p.notificar_favoritos) "sim" else "nao",
        p.filtro_lista,
        p.lista,
        ordem,
    }) catch return;
    gravarPrivado(io, path, w.buffered()) catch |e| std.log.warn("não gravei as preferências: {s}", .{@errorName(e)});
}

const permissao_privada: std.Io.File.Permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600);

/// Grava `dados` em `path` de uma vez: um temporário na mesma pasta troca de nome por cima
/// do antigo (um corte no meio não deixa o arquivo pela metade), só com leitura do usuário.
fn gravarPrivado(io: std.Io, path: []const u8, dados: []const u8) !void {
    var af = try std.Io.Dir.cwd().createFileAtomic(io, path, .{ .permissions = permissao_privada, .replace = true });
    defer af.deinit(io);
    try af.file.writeStreamingAll(io, dados);
    try af.replace(io);
}

fn sistemaEmPortugues() bool {
    var n: c_int = 0;
    const locs = c.SDL_GetPreferredLocales(&n) orelse return true;
    defer c.SDL_free(@ptrCast(locs));
    if (n == 0) return true;
    return std.mem.eql(u8, std.mem.span(locs[0].*.language), "pt");
}

/// Tem um caractere de controle (tab, quebra de linha…): no extras.txt viraria outro campo ou
/// outra linha.
fn temControle(s: []const u8) bool {
    for (s) |ch| if (ch < 0x20 or ch == 0x7f) return true;
    return false;
}

// --- Dados locais extras: apelidos, favoritos, lobbies recentes e senhas para QR ------------

pub const NotaPeer = struct {
    rid: u64 = 0,
    apelido_buf: [48]u8 = @splat(0),
    apelido_len: u8 = 0,
    favorito: bool = false,

    pub fn apelido(n: *const NotaPeer) []const u8 {
        return n.apelido_buf[0..n.apelido_len];
    }
};

pub const Recente = struct {
    nome_buf: [96]u8 = @splat(0),
    nome_len: u8 = 0,
    privada: bool = false,

    pub fn nome(r: *const Recente) []const u8 {
        return r.nome_buf[0..r.nome_len];
    }
};

pub const SenhaRede = struct {
    nome_buf: [96]u8 = @splat(0),
    nome_len: u8 = 0,
    senha_buf: [96]u8 = @splat(0),
    senha_len: u8 = 0,

    pub fn nome(s: *const SenhaRede) []const u8 {
        return s.nome_buf[0..s.nome_len];
    }

    pub fn senha(s: *const SenhaRede) []const u8 {
        return s.senha_buf[0..s.senha_len];
    }
};

pub const Extras = struct {
    notas: [128]NotaPeer = @splat(.{}),
    n_notas: usize = 0,
    recentes: [12]Recente = @splat(.{}),
    n_recentes: usize = 0,
    senhas: [16]SenhaRede = @splat(.{}),
    n_senhas: usize = 0,
    sujo: bool = false,

    pub fn apelido(e: *const Extras, rid: u64) ?[]const u8 {
        if (rid == 0) return null;
        for (e.notas[0..e.n_notas]) |*n| if (n.rid == rid) {
            return if (n.apelido_len > 0) n.apelido() else null;
        };
        return null;
    }

    pub fn favorito(e: *const Extras, rid: u64) bool {
        if (rid == 0) return false;
        for (e.notas[0..e.n_notas]) |n| if (n.rid == rid) return n.favorito;
        return false;
    }

    pub fn definirApelido(e: *Extras, rid: u64, texto: []const u8) void {
        if (rid == 0) return;
        // Sem controles: um tab ou uma quebra de linha abririam outro campo no arquivo.
        var lb: [48]u8 = undefined;
        var ln: usize = 0;
        for (std.mem.trim(u8, texto, " \t\r\n")) |ch| {
            if (ln == lb.len) break;
            if (ch < 0x20 or ch == 0x7f) continue;
            lb[ln] = ch;
            ln += 1;
        }
        const limpo = lb[0..ln];
        for (e.notas[0..e.n_notas]) |*n| if (n.rid == rid) {
            @memcpy(n.apelido_buf[0..limpo.len], limpo);
            n.apelido_len = @intCast(limpo.len);
            e.sujo = true;
            return;
        };
        if (limpo.len == 0 or e.n_notas == e.notas.len) return;
        var novo: NotaPeer = .{ .rid = rid };
        @memcpy(novo.apelido_buf[0..limpo.len], limpo);
        novo.apelido_len = @intCast(limpo.len);
        e.notas[e.n_notas] = novo;
        e.n_notas += 1;
        e.sujo = true;
    }

    pub fn alternarFavorito(e: *Extras, rid: u64) bool {
        if (rid == 0) return false;
        for (e.notas[0..e.n_notas]) |*n| if (n.rid == rid) {
            n.favorito = !n.favorito;
            e.sujo = true;
            return n.favorito;
        };
        if (e.n_notas == e.notas.len) return false;
        e.notas[e.n_notas] = .{ .rid = rid, .favorito = true };
        e.n_notas += 1;
        e.sujo = true;
        return true;
    }

    pub fn registrarRecente(e: *Extras, nome: []const u8, privada: bool) void {
        const limpo = std.mem.trim(u8, nome, " \t\r\n");
        if (limpo.len == 0 or limpo.len > 96 or temControle(limpo)) return;
        var idx: ?usize = null;
        for (e.recentes[0..e.n_recentes], 0..) |r, i| {
            if (std.mem.eql(u8, r.nome(), limpo)) {
                idx = i;
                break;
            }
        }
        if (idx) |i| {
            const item = e.recentes[i];
            var k = i;
            while (k > 0) : (k -= 1) e.recentes[k] = e.recentes[k - 1];
            e.recentes[0] = item;
            e.recentes[0].privada = privada or item.privada;
            e.sujo = true;
            return;
        }
        const n = @min(e.n_recentes + 1, e.recentes.len);
        var k = n - 1;
        while (k > 0) : (k -= 1) e.recentes[k] = e.recentes[k - 1];
        var novo: Recente = .{ .privada = privada, .nome_len = @intCast(limpo.len) };
        @memcpy(novo.nome_buf[0..limpo.len], limpo);
        e.recentes[0] = novo;
        e.n_recentes = n;
        e.sujo = true;
    }

    pub fn salvarSenhaRede(e: *Extras, nome: []const u8, senha: []const u8) void {
        const nm = std.mem.trim(u8, nome, " \t\r\n");
        if (nm.len == 0 or nm.len > 96 or senha.len == 0 or senha.len > 96 or temControle(nm) or temControle(senha)) return;
        for (e.senhas[0..e.n_senhas]) |*s| if (std.mem.eql(u8, s.nome(), nm)) {
            if (std.mem.eql(u8, s.senha(), senha)) return;
            @memcpy(s.senha_buf[0..senha.len], senha);
            s.senha_len = @intCast(senha.len);
            e.sujo = true;
            return;
        };
        if (e.n_senhas == e.senhas.len) return;
        var novo: SenhaRede = .{ .nome_len = @intCast(nm.len), .senha_len = @intCast(senha.len) };
        @memcpy(novo.nome_buf[0..nm.len], nm);
        @memcpy(novo.senha_buf[0..senha.len], senha);
        e.senhas[e.n_senhas] = novo;
        e.n_senhas += 1;
        e.sujo = true;
    }

    pub fn senhaRede(e: *const Extras, nome: []const u8) ?[]const u8 {
        for (e.senhas[0..e.n_senhas]) |*s| if (std.mem.eql(u8, s.nome(), nome)) return s.senha();
        return null;
    }

    /// Apaga a senha guardada da rede (o arquivo é regravado no próximo quadro).
    pub fn esquecerSenhaRede(e: *Extras, nome: []const u8) void {
        for (e.senhas[0..e.n_senhas], 0..) |*s, i| if (std.mem.eql(u8, s.nome(), nome)) {
            @memset(&s.senha_buf, 0);
            std.mem.copyForwards(SenhaRede, e.senhas[i .. e.n_senhas - 1], e.senhas[i + 1 .. e.n_senhas]);
            e.n_senhas -= 1;
            e.senhas[e.n_senhas] = .{};
            e.sujo = true;
            return;
        };
    }
};

fn caminhoExtras(buf: []u8) ?[:0]const u8 {
    const base = c.SDL_GetPrefPath("larper", "larperradmin") orelse return null;
    defer c.SDL_free(base);
    return std.fmt.bufPrintSentinel(buf, "{s}extras.txt", .{std.mem.span(base)}, 0) catch null;
}

pub fn lerExtras() Extras {
    var e: Extras = .{};
    var buf: [1024]u8 = undefined;
    const path = caminhoExtras(&buf) orelse return e;
    var len: usize = 0;
    const raw = c.SDL_LoadFile(path.ptr, &len) orelse return e;
    defer c.SDL_free(raw);
    const data: [*]const u8 = @ptrCast(raw);
    var it = std.mem.splitScalar(u8, data[0..len], '\n');
    while (it.next()) |linha| {
        const l = std.mem.trimEnd(u8, linha, "\r");
        if (l.len < 3) continue;
        var campos = std.mem.splitScalar(u8, l, '\t');
        const tipo = campos.next() orelse continue;
        if (std.mem.eql(u8, tipo, "P")) {
            const rid = std.fmt.parseInt(u64, campos.next() orelse continue, 10) catch continue;
            const fav = std.mem.eql(u8, campos.next() orelse "0", "1");
            const ap = campos.next() orelse "";
            if (rid == 0 or e.n_notas == e.notas.len) continue;
            var nt: NotaPeer = .{ .rid = rid, .favorito = fav };
            const al = @min(ap.len, nt.apelido_buf.len);
            @memcpy(nt.apelido_buf[0..al], ap[0..al]);
            nt.apelido_len = @intCast(al);
            e.notas[e.n_notas] = nt;
            e.n_notas += 1;
        } else if (std.mem.eql(u8, tipo, "R")) {
            const priv = std.mem.eql(u8, campos.next() orelse "0", "1");
            const nm = campos.next() orelse continue;
            if (nm.len == 0 or nm.len > 96 or e.n_recentes == e.recentes.len) continue;
            var r: Recente = .{ .privada = priv, .nome_len = @intCast(nm.len) };
            @memcpy(r.nome_buf[0..nm.len], nm);
            e.recentes[e.n_recentes] = r;
            e.n_recentes += 1;
        } else if (std.mem.eql(u8, tipo, "S")) {
            const nm = campos.next() orelse continue;
            const pw = campos.next() orelse continue;
            if (nm.len == 0 or nm.len > 96 or pw.len == 0 or pw.len > 96 or e.n_senhas == e.senhas.len) continue;
            var s: SenhaRede = .{ .nome_len = @intCast(nm.len), .senha_len = @intCast(pw.len) };
            @memcpy(s.nome_buf[0..nm.len], nm);
            @memcpy(s.senha_buf[0..pw.len], pw);
            e.senhas[e.n_senhas] = s;
            e.n_senhas += 1;
        }
    }
    e.sujo = false;
    return e;
}

pub fn gravarExtras(io: std.Io, e: *Extras) void {
    var buf: [1024]u8 = undefined;
    const path = caminhoExtras(&buf) orelse return;
    // Sujo continua sujo se não gravou: tenta de novo no próximo quadro que mudar algo.
    if (gravarExtrasEm(io, e, path, true)) e.sujo = false;
}

/// Um campo do extras.txt: tab e quebra de linha viram espaço (cada linha é um registro, e
/// os campos são separados por tab).
fn escreverCampo(w: *std.Io.Writer, s: []const u8) !void {
    for (s) |ch| try w.writeByte(if (ch == '\t' or ch == '\n' or ch == '\r') ' ' else ch);
}

/// `com_senhas`: as senhas de rede ("S") só vão para o extras.txt da pasta do app, nunca
/// para o arquivo ao lado do backup.
fn gravarExtrasEm(io: std.Io, e: *const Extras, path: []const u8, com_senhas: bool) bool {
    var out: [16384]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    montarExtras(&w, e, com_senhas) catch {
        std.log.warn("não gravei extras: grande demais", .{});
        return false;
    };
    gravarPrivado(io, path, w.buffered()) catch |err| {
        std.log.warn("não gravei extras em {s}: {s}", .{ path, @errorName(err) });
        return false;
    };
    return true;
}

fn montarExtras(w: *std.Io.Writer, e: *const Extras, com_senhas: bool) !void {
    for (e.notas[0..e.n_notas]) |n| {
        if (!n.favorito and n.apelido_len == 0) continue;
        try w.print("P\t{d}\t{d}\t", .{ n.rid, @intFromBool(n.favorito) });
        try escreverCampo(w, n.apelido());
        try w.writeByte('\n');
    }
    for (e.recentes[0..e.n_recentes]) |r| {
        try w.print("R\t{d}\t", .{@intFromBool(r.privada)});
        try escreverCampo(w, r.nome());
        try w.writeByte('\n');
    }
    if (!com_senhas) return;
    for (e.senhas[0..e.n_senhas]) |s| {
        try w.writeAll("S\t");
        try escreverCampo(w, s.nome());
        try w.writeByte('\t');
        try escreverCampo(w, s.senha());
        try w.writeByte('\n');
    }
}

/// Exporta apelidos, favoritos e recentes ao lado do backup da identidade (`<arquivo>.extras`),
/// sem as senhas de rede: o cofre é cifrado, este arquivo não. Falso se não gravou.
pub fn exportarExtrasSidecar(io: std.Io, e: *const Extras, arquivo_cofre: []const u8) bool {
    if (arquivo_cofre.len == 0) return false;
    var buf: [1100]u8 = undefined;
    const path = std.fmt.bufPrint(&buf, "{s}.extras", .{arquivo_cofre}) catch return false;
    return gravarExtrasEm(io, e, path, false);
}

/// Restaura apelidos, favoritos e recentes se existir `<arquivo>.extras` junto do backup
/// (senhas que um arquivo antigo tenha ficam de fora). Falso se não havia o que restaurar.
pub fn importarExtrasSidecar(io: std.Io, e: *Extras, arquivo_cofre: []const u8) bool {
    if (arquivo_cofre.len == 0) return false;
    var buf: [1100]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&buf, "{s}.extras", .{arquivo_cofre}, 0) catch return false;
    var len: usize = 0;
    const raw = c.SDL_LoadFile(path.ptr, &len) orelse return false;
    defer c.SDL_free(raw);
    const data: [*]const u8 = @ptrCast(raw);
    var it = std.mem.splitScalar(u8, data[0..len], '\n');
    while (it.next()) |linha| {
        const l = std.mem.trimEnd(u8, linha, "\r");
        if (l.len < 3) continue;
        var campos = std.mem.splitScalar(u8, l, '\t');
        const tipo = campos.next() orelse continue;
        if (std.mem.eql(u8, tipo, "P")) {
            const rid = std.fmt.parseInt(u64, campos.next() orelse continue, 10) catch continue;
            const fav = std.mem.eql(u8, campos.next() orelse "0", "1");
            const ap = campos.next() orelse "";
            if (ap.len > 0) e.definirApelido(rid, ap);
            if (fav and !e.favorito(rid)) _ = e.alternarFavorito(rid);
        } else if (std.mem.eql(u8, tipo, "R")) {
            const priv = std.mem.eql(u8, campos.next() orelse "0", "1");
            const nm = campos.next() orelse continue;
            e.registrarRecente(nm, priv);
        }
    }
    gravarExtras(io, e);
    return true;
}
