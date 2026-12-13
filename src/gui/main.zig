//! A interface do larperRadmin, feita com o LarperKit. O estado vem do daemon, por um socket
//! local, e cada mudança acorda o laço com `lk.window.wake`. Sem daemon, a janela o sobe (se a
//! preferência deixar) ou mostra o serviço parado, com o botão para iniciar.
//!   zig build run-gui
//! --new-window: abre uma janela nova mesmo havendo outra instância (é o que o .desktop usa;
//! no Wayland a instância antiga não consegue levantar/focar a própria janela).
//! --fonts <pasta> ou LARPER_FONTS: as fontes (padrão: ../share/larper-radmin/fonts a partir
//! do binário).
//! LARPER_GUI_SHOT=<png>: desenha sem janela (com SDL_VIDEO_DRIVER=offscreen), grava o quadro
//! e sai, sem ler nem gravar as preferências. Junto: LARPER_GUI_SIZE=LxA, LARPER_GUI_MOUSE=x,y,
//! LARPER_GUI_TELA=redes|atividade|ajustes, LARPER_GUI_AVANCADO=1, LARPER_GUI_TEMA=<tema>,
//! LARPER_GUI_MODO=escuro|claro, LARPER_GUI_LANG=en, LARPER_GUI_FOLHA=1, LARPER_GUI_MENU=x,y
//! (o menu do botão direito do primeiro peer), LARPER_GUI_DIALOGO=<nome da rede> (o diálogo de
//! entrar em rede, com o nome; "!" no fim mostra o erro de senha; com LARPER_GUI_CRIAR=1, o de
//! criar; LARPER_GUI_REGISTRAR=1, o de registrar), LARPER_GUI_CONFIRMAR=<texto> (a confirmação),
//! LARPER_GUI_VAZIO=1 (sem os dados de exemplo: a tela do serviço parado), LARPER_GUI_ARQ=1 (os
//! cartões de transferência de arquivo de exemplo), LARPER_GUI_ARRASTO=x,y (um arquivo sendo
//! arrastado por cima da janela, nesse ponto), LARPER_GUI_DNS=<código> (o DNS ligado com esse
//! erro), LARPER_GUI_LIMPO=1 (sem o selo de dados de exemplo, para as imagens da documentação).
const std = @import("std");
const builtin = @import("builtin");
const lk = @import("larperkit");
const ui = @import("ui.zig");
const pc = @import("pecas.zig");
const pr = @import("prefs.zig");
const modelo = @import("modelo.zig");
const daemon = @import("daemon.zig");
const servico = @import("servico.zig");
const larper = @import("larper");
const c = lk.c;
const d = lk.draw;
const tr = lk.i18n.tr;

/// A bandeja e a janela que ela mostra. O filtro de eventos só esconde a janela quando a
/// preferência está ligada; sem bandeja, o fechar continua saindo.
var bandeja: ?*c.SDL_Tray = null;
var tray_status: ?*c.SDL_TrayEntry = null;
var tray_ip: ?*c.SDL_TrayEntry = null;
var tray_toggle: ?*c.SDL_TrayEntry = null;
var janela_global: ?*c.SDL_Window = null;
var app_global: ?*App = null;
var bandeja_fechar: std.atomic.Value(bool) = .init(true);
var saindo_bandeja: std.atomic.Value(bool) = .init(false);
var ip_bandeja: [64]u8 = @splat(0);
var ip_bandeja_len: usize = 0;
var hud_salvo_w: c_int = 1180;
var hud_salvo_h: c_int = 760;

/// Outra instância pediu para mostrar a janela. A thread do socket de instância só marca e
/// acorda o laço (`wake_mostrar`): a SDL mexe na janela só pela thread principal.
var pedido_mostrar: std.atomic.Value(bool) = .init(false);
const wake_mostrar: i32 = 4;
/// O seletor de arquivos do sistema respondeu (`escolha`).
const wake_arquivo: i32 = 5;

/// A resposta do seletor de arquivos, que pode chegar de outra thread: quem responde escreve o
/// caminho e depois `pronto` (1: escolheu, 2: o seletor não abriu, 3: desistiu); a thread
/// principal lê, zera e só então libera outro seletor (`escolhendo`).
const Escolha = struct {
    pronto: std.atomic.Value(u8) = .init(0),
    rid: u64 = 0,
    buf: [4096]u8 = undefined,
    len: usize = 0,
};
var escolha: Escolha = .{};
var escolhendo: std.atomic.Value(bool) = .init(false);

/// Os arquivos soltos em cima da janela e o arrasto em andamento. O vigia dos eventos roda na
/// thread principal para os eventos de arrastar (vêm do sistema, no laço de eventos).
const Solto = struct { x: f32, y: f32, len: usize, buf: [4096]u8 };
var soltos: [8]Solto = undefined;
var n_soltos: usize = 0;
var arrasto_ativo = false;
var arrasto_x: f32 = 0;
var arrasto_y: f32 = 0;

/// O Mini-HUD: a janela pequena e sempre no topo. Falso se o sistema não deixou ficar no topo
/// (o Wayland não tem como pedir isso): a janela encolhe assim mesmo, e a tela avisa.
fn definirHud(ativo: bool) bool {
    const w = janela_global orelse return false;
    defer lk.window.wake(3);
    if (ativo) {
        _ = c.SDL_GetWindowSize(w, &hud_salvo_w, &hud_salvo_h);
        _ = c.SDL_SetWindowMinimumSize(w, 270, 220);
        _ = c.SDL_SetWindowSize(w, 310, 350);
        // Sem suporte no driver, a SDL devolve "deu certo" sem fazer nada: vale a flag.
        const ok = c.SDL_SetWindowAlwaysOnTop(w, true);
        return ok and (c.SDL_GetWindowFlags(w) & c.SDL_WINDOW_ALWAYS_ON_TOP) != 0;
    }
    _ = c.SDL_SetWindowAlwaysOnTop(w, false);
    _ = c.SDL_SetWindowMinimumSize(w, 380, 540);
    _ = c.SDL_SetWindowSize(w, @max(@as(c_int, 380), hud_salvo_w), @max(@as(c_int, 540), hud_salvo_h));
    return true;
}

fn mostrarJanela() void {
    if (janela_global) |w| {
        _ = c.SDL_ShowWindow(w);
        _ = c.SDL_RestoreWindow(w);
        _ = c.SDL_RaiseWindow(w);
        lk.window.wake(3);
    }
}

fn ocultarJanela() void {
    if (janela_global) |w| _ = c.SDL_HideWindow(w);
}

fn aoBandejaMostrar(_: ?*anyopaque, _: ?*c.SDL_TrayEntry) callconv(.c) void {
    mostrarJanela();
}

fn aoBandejaOcultar(_: ?*anyopaque, _: ?*c.SDL_TrayEntry) callconv(.c) void {
    ocultarJanela();
}

fn aoBandejaCopiarIp(_: ?*anyopaque, _: ?*c.SDL_TrayEntry) callconv(.c) void {
    if (ip_bandeja_len > 0) _ = c.SDL_SetClipboardText(@ptrCast(&ip_bandeja));
}

fn aoBandejaAlternar(_: ?*anyopaque, _: ?*c.SDL_TrayEntry) callconv(.c) void {
    const app = app_global orelse return;
    switch (app.s.m.conexao) {
        .online, .conectando, .espera => _ = daemon.enviar(app.io, &app.caixa, .{ .cmd = "desligar" }),
        .desligado, .parado => _ = daemon.enviar(app.io, &app.caixa, .{ .cmd = "ligar" }),
        .sem_daemon => servico.iniciar(app.io, app.socket) catch {},
        else => mostrarJanela(),
    }
    lk.window.wake(2);
}

fn aoBandejaSair(_: ?*anyopaque, _: ?*c.SDL_TrayEntry) callconv(.c) void {
    saindo_bandeja.store(true, .release);
    var ev: c.SDL_Event = std.mem.zeroes(c.SDL_Event);
    ev.type = c.SDL_EVENT_QUIT;
    _ = c.SDL_PushEvent(&ev);
    lk.window.wake(1);
}

/// Abre o seletor de arquivos do sistema para mandar um arquivo a `rid`. Falso só quando não há
/// janela; se o seletor não abrir, a resposta vem com `pronto = 2` e a janela pede o caminho.
fn escolherArquivo(rid: u64) bool {
    const w = janela_global orelse return false;
    // Um seletor por vez: o segundo clique, com um aberto, não faz nada.
    if (escolhendo.swap(true, .acq_rel)) return true;
    escolha.rid = rid;
    c.SDL_ShowOpenFileDialog(aoEscolher, null, w, null, 0, null, false);
    return true;
}

fn aoEscolher(_: ?*anyopaque, lista: [*c]const [*c]const u8, _: c_int) callconv(.c) void {
    if (lista == null) {
        std.log.warn("o seletor de arquivos não abriu: {s}", .{c.SDL_GetError()});
        escolha.pronto.store(2, .release);
    } else if (lista[0] == null) {
        escolha.pronto.store(3, .release);
    } else {
        const caminho = std.mem.span(lista[0]);
        if (caminho.len > escolha.buf.len) {
            escolha.pronto.store(3, .release);
        } else {
            @memcpy(escolha.buf[0..caminho.len], caminho);
            escolha.len = caminho.len;
            escolha.pronto.store(1, .release);
        }
    }
    lk.window.wake(wake_arquivo);
}

/// O arrastar de arquivos por cima da janela: onde está e o que foi solto.
fn vigiaArrasto(_: ?*anyopaque, ev: [*c]c.SDL_Event) callconv(.c) bool {
    const t = ev.*.type;
    if (t == c.SDL_EVENT_DROP_BEGIN) {
        arrasto_ativo = true;
    } else if (t == c.SDL_EVENT_DROP_POSITION) {
        arrasto_ativo = true;
        arrasto_x = ev.*.drop.x;
        arrasto_y = ev.*.drop.y;
    } else if (t == c.SDL_EVENT_DROP_FILE) {
        const caminho = if (ev.*.drop.data) |p| std.mem.span(p) else "";
        if (caminho.len > 0 and caminho.len <= soltos[0].buf.len and n_soltos < soltos.len) {
            const s = &soltos[n_soltos];
            s.x = ev.*.drop.x;
            s.y = ev.*.drop.y;
            @memcpy(s.buf[0..caminho.len], caminho);
            s.len = caminho.len;
            n_soltos += 1;
        }
    } else if (t == c.SDL_EVENT_DROP_COMPLETE) {
        arrasto_ativo = false;
    }
    return true;
}

/// Abre `caminho` no gerenciador de arquivos (uma URL `file://`, com o que não é seguro numa
/// URL em `%XX`).
fn abrirPasta(caminho: []const u8) bool {
    var buf: [4400]u8 = undefined;
    const pre = if (builtin.os.tag == .windows) "file:///" else "file://";
    @memcpy(buf[0..pre.len], pre);
    var n: usize = pre.len;
    for (caminho) |ch0| {
        const ch = if (ch0 == '\\') '/' else ch0;
        if (n + 4 >= buf.len) return false;
        if (std.ascii.isAlphanumeric(ch) or std.mem.findScalar(u8, "-._~/:", ch) != null) {
            buf[n] = ch;
            n += 1;
        } else {
            _ = std.fmt.bufPrint(buf[n..][0..3], "%{X:0>2}", .{ch}) catch return false;
            n += 3;
        }
    }
    buf[n] = 0;
    return c.SDL_OpenURL(&buf);
}

/// O que o seletor e o arrastar trouxeram, entregue à tela (na thread principal).
fn pegarArquivos(app: *App, now_ms: i64) void {
    app.s.arrasto_arq = arrasto_ativo;
    app.s.arrasto_x = arrasto_x;
    app.s.arrasto_y = arrasto_y;
    for (soltos[0..n_soltos]) |*s| ui.arquivoSolto(&app.s, now_ms, s.x, s.y, s.buf[0..s.len]);
    n_soltos = 0;
    const pronto = escolha.pronto.swap(0, .acq_rel);
    if (pronto == 0) return;
    switch (pronto) {
        1 => ui.arquivoEscolhido(&app.s, now_ms, escolha.rid, escolha.buf[0..escolha.len]),
        2 => ui.seletorFalhou(&app.s, now_ms, escolha.rid),
        else => {},
    }
    escolhendo.store(false, .release);
}

fn filtroBandeja(_: ?*anyopaque, ev: [*c]c.SDL_Event) callconv(.c) bool {
    if (saindo_bandeja.load(.acquire)) return true;
    if (ev.*.type == c.SDL_EVENT_WINDOW_CLOSE_REQUESTED and bandeja_fechar.load(.acquire)) {
        ocultarJanela();
        return false;
    }
    return true;
}

fn criarBandeja(png: []const u8, ingles: bool) bool {
    const surf = c.SDL_LoadPNG_IO(c.SDL_IOFromConstMem(png.ptr, png.len), true) orelse {
        std.log.warn("bandeja: falha ao carregar ícone: {s}", .{c.SDL_GetError()});
        return false;
    };
    defer c.SDL_DestroySurface(surf);
    const t = c.SDL_CreateTray(surf, "larperRadmin") orelse {
        std.log.warn("bandeja: SDL_CreateTray falhou: {s}", .{c.SDL_GetError()});
        return false;
    };
    const menu = c.SDL_CreateTrayMenu(t) orelse {
        c.SDL_DestroyTray(t);
        return false;
    };
    const lbl_st: [*:0]const u8 = if (ingles) "Connecting…" else "Conectando…";
    const lbl_ip: [*:0]const u8 = if (ingles) "Copy my IP" else "Copiar meu IP";
    const lbl_abrir: [*:0]const u8 = if (ingles) "Open larperRadmin" else "Abrir larperRadmin";
    const lbl_ocultar: [*:0]const u8 = if (ingles) "Hide to background" else "Minimizar para segundo plano";
    const lbl_tog: [*:0]const u8 = if (ingles) "Disconnect" else "Desconectar";
    const lbl_sair: [*:0]const u8 = if (ingles) "Quit" else "Sair";
    tray_status = c.SDL_InsertTrayEntryAt(menu, -1, lbl_st, c.SDL_TRAYENTRY_BUTTON | c.SDL_TRAYENTRY_DISABLED);
    tray_ip = c.SDL_InsertTrayEntryAt(menu, -1, lbl_ip, c.SDL_TRAYENTRY_BUTTON);
    if (tray_ip) |e| c.SDL_SetTrayEntryCallback(e, aoBandejaCopiarIp, null);
    _ = c.SDL_InsertTrayEntryAt(menu, -1, null, 0);
    if (c.SDL_InsertTrayEntryAt(menu, -1, lbl_abrir, c.SDL_TRAYENTRY_BUTTON)) |e|
        c.SDL_SetTrayEntryCallback(e, aoBandejaMostrar, null);
    if (c.SDL_InsertTrayEntryAt(menu, -1, lbl_ocultar, c.SDL_TRAYENTRY_BUTTON)) |e|
        c.SDL_SetTrayEntryCallback(e, aoBandejaOcultar, null);
    tray_toggle = c.SDL_InsertTrayEntryAt(menu, -1, lbl_tog, c.SDL_TRAYENTRY_BUTTON);
    if (tray_toggle) |e| c.SDL_SetTrayEntryCallback(e, aoBandejaAlternar, null);
    _ = c.SDL_InsertTrayEntryAt(menu, -1, null, 0);
    if (c.SDL_InsertTrayEntryAt(menu, -1, lbl_sair, c.SDL_TRAYENTRY_BUTTON)) |e|
        c.SDL_SetTrayEntryCallback(e, aoBandejaSair, null);
    bandeja = t;
    return true;
}

fn atualizarBandeja(app: *App) void {
    const t = bandeja orelse return;
    const en = app.s.prefs.idioma == 1;
    const m = app.s.m;
    const cnt = m.contar();
    const ativos = cnt.diretas + cnt.relay;
    var st_buf: [96]u8 = undefined;
    const st: [:0]const u8 = switch (m.conexao) {
        .online => if (en)
            std.fmt.bufPrintSentinel(&st_buf, "Connected · {d} tunnels ({d} online)", .{ ativos, cnt.online }, 0) catch "Online"
        else
            std.fmt.bufPrintSentinel(&st_buf, "Conectado · {d} túneis ({d} online)", .{ ativos, cnt.online }, 0) catch "Online",
        .conectando => if (en) "Connecting…" else "Conectando…",
        .espera => if (en) "Reconnecting…" else "Reconectando…",
        .desligado => if (en) "Disconnected" else "Desconectado",
        .sem_daemon => if (en) "Service stopped" else "Serviço parado",
        .sem_identidade => if (en) "No identity" else "Sem identidade",
        .parado => if (en) "Signed in elsewhere" else "Entrou em outro lugar",
        .exemplo => "larperRadmin",
    };
    if (tray_status) |e| c.SDL_SetTrayEntryLabel(e, st.ptr);
    c.SDL_SetTrayTooltip(t, st.ptr);

    const ip = m.eu.ip;
    ip_bandeja_len = @min(ip.len, ip_bandeja.len - 1);
    @memcpy(ip_bandeja[0..ip_bandeja_len], ip[0..ip_bandeja_len]);
    ip_bandeja[ip_bandeja_len] = 0;
    if (tray_ip) |e| {
        var ib: [96]u8 = undefined;
        const lbl: [:0]const u8 = if (ip.len > 0) (if (en)
            std.fmt.bufPrintSentinel(&ib, "Copy IP: {s}", .{ip}, 0) catch "IP"
        else
            std.fmt.bufPrintSentinel(&ib, "Copiar IP: {s}", .{ip}, 0) catch "IP") else if (en) "Copy my IP (—)" else "Copiar meu IP (—)";
        c.SDL_SetTrayEntryLabel(e, lbl.ptr);
        c.SDL_SetTrayEntryEnabled(e, ip.len > 0);
    }
    if (tray_toggle) |e| {
        const ligado = m.conexao == .online or m.conexao == .conectando or m.conexao == .espera;
        const lbl: [*:0]const u8 = if (ligado) (if (en) "Disconnect" else "Desconectar") else (if (en) "Connect" else "Conectar");
        c.SDL_SetTrayEntryLabel(e, lbl);
    }
}

/// Socket de instância única da janela: se já existe um `larper-gui` rodando (mesmo oculto na
/// bandeja), manda "mostrar" para ele e devolve `true` para esta segunda instância sair.
/// Fica em $XDG_RUNTIME_DIR, que é só do usuário. Sem ele, em /tmp, que é de todos: com o UID
/// no nome, e só se o que estiver lá for deste usuário (`socketNosso`). Fora do Linux, sem
/// $XDG_RUNTIME_DIR, a janela sobe sem instância única.
const Instancia = struct { path: []const u8, compartilhada: bool };

fn caminhoInstancia(arena: std.mem.Allocator, env: *const std.process.Environ.Map) ?Instancia {
    if (env.get("XDG_RUNTIME_DIR")) |dir| return .{ .path = std.fs.path.join(arena, &.{ dir, "larperradmin-gui.sock" }) catch return null, .compartilhada = false };
    if (builtin.os.tag != .linux) return null;
    return .{ .path = std.fmt.allocPrint(arena, "/tmp/larperradmin-gui-{d}.sock", .{std.os.linux.getuid()}) catch return null, .compartilhada = true };
}

/// Num diretório de todos: o caminho está livre ou é um socket deste usuário. Um arquivo de
/// outro (largado ali para tomar o nome) não é tocado: em vez de mandar "mostrar" para quem
/// não é a janela e sair, ela sobe sem a instância única.
fn socketNosso(path: []const u8) bool {
    return donoDoArquivo(path, .socket) != .outro;
}

/// De quem é o arquivo em `path` (sem seguir link), conferindo o tipo: `.livre` se não há
/// nada lá; `.outro` se é de outro usuário, de outro tipo, ou se não deu para saber.
fn donoDoArquivo(path: []const u8, tipo: enum { socket, comum }) enum { livre, nosso, outro } {
    if (builtin.os.tag != .linux) return .outro;
    const linux = std.os.linux;
    var z: [1025]u8 = undefined;
    const pz = std.fmt.bufPrintSentinel(&z, "{s}", .{path}, 0) catch return .outro;
    var st: linux.Statx = undefined;
    const rc = linux.statx(linux.AT.FDCWD, pz.ptr, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .UID = true }, &st);
    return switch (linux.errno(rc)) {
        .SUCCESS => blk: {
            const tipo_ok = if (tipo == .socket) linux.S.ISSOCK(st.mode) else linux.S.ISREG(st.mode);
            break :blk if (tipo_ok and st.uid == linux.getuid()) .nosso else .outro;
        },
        .NOENT => .livre,
        else => .outro,
    };
}

/// Tira de grupo e outros o acesso ao arquivo (fora do Windows, onde não há o modo).
fn somenteUsuario(io: std.Io, path: []const u8) void {
    if (builtin.os.tag == .windows) return;
    std.Io.Dir.cwd().setFilePermissions(io, path, .fromMode(0o600), .{}) catch {};
}

fn tentarTrazerInstancia(io: std.Io, path: []const u8) bool {
    if (builtin.os.tag == .windows) return false;
    const ua = std.Io.net.UnixAddress.init(path) catch return false;
    const st = ua.connect(io) catch return false;
    defer st.close(io);
    var wb: [32]u8 = undefined;
    var sw = st.writer(io, &wb);
    sw.interface.writeAll("mostrar\n") catch {};
    sw.interface.flush() catch {};
    return true;
}

fn escutarInstancia(io: std.Io, srv: *std.Io.net.Server) std.Io.Cancelable!void {
    while (true) {
        const st = srv.accept(io) catch |e| switch (e) {
            error.Canceled => return error.Canceled,
            // Um erro que não passa sozinho (sem descritores, o socket apagado): espera um
            // pouco em vez de girar a CPU.
            else => {
                try io.sleep(.fromSeconds(1), .awake);
                continue;
            },
        };
        st.close(io);
        pedido_mostrar.store(true, .release);
        lk.window.wake(wake_mostrar);
    }
}

const fontes_tema = [_]struct { id: []const u8, nome: []const u8, nome_en: []const u8, src: []const u8 }{
    .{ .id = "violeta", .nome = "Violeta", .nome_en = "Violet", .src = @embedFile("temas/violeta.kdl") },
    .{ .id = "vidro", .nome = "Vidro", .nome_en = "Glass", .src = @embedFile("temas/vidro.kdl") },
    .{ .id = "floresta", .nome = "Floresta", .nome_en = "Forest", .src = @embedFile("temas/floresta.kdl") },
    .{ .id = "oceano", .nome = "Oceano", .nome_en = "Ocean", .src = @embedFile("temas/oceano.kdl") },
    .{ .id = "radar", .nome = "Radar", .nome_en = "Radar", .src = @embedFile("temas/radar.kdl") },
    .{ .id = "terminal", .nome = "Terminal", .nome_en = "Terminal", .src = @embedFile("temas/terminal.kdl") },
    .{ .id = "grafite", .nome = "Grafite", .nome_en = "Graphite", .src = @embedFile("temas/grafite.kdl") },
};
const ids = blk: {
    var out: [fontes_tema.len][]const u8 = undefined;
    for (fontes_tema, &out) |t, *o| o.* = t.id;
    break :blk out;
};

const App = struct {
    /// Cada tema nas versões escura e clara.
    temas: [fontes_tema.len][2]lk.theme.Theme,
    info: [fontes_tema.len]ui.Tema,
    /// O tema em uso: uma cópia de um dos de cima, que é para onde a janela aponta.
    atual: lk.theme.Theme,
    aplicado: ?[2]usize = null,
    s: ui.Estado,
    salvo: pr.Prefs,
    gravar: bool,
    /// Ao trocar de tema, a tela nova aparece num esmaecer rápido.
    troca: f32 = 0,
    io: std.Io,
    gpa: std.mem.Allocator,
    env: *const std.process.Environ.Map,
    /// O que a thread do daemon entrega, e o modelo dele em uso (null: o modelo sem daemon).
    caixa: daemon.Caixa = .{},
    real: ?*daemon.Real = null,
    apelidos_sync: bool = false,
    /// O idioma que o daemon já sabe (para os avisos dele): null até contar a um daemon novo.
    idioma_enviado: ?u8 = null,
    sem_daemon: *modelo.Modelo,
    /// O socket do daemon e um "reiniciar" pedido pelo serviço (reiniciar, dar a permissão):
    /// quando o daemon sair, a janela sobe outro. Os pedidos de identidade que reiniciam o
    /// daemon ficam em `s.pedido` (ver `ui.daemonCaiu`).
    socket: []const u8 = "",
    reiniciar: bool = false,
    /// Modo de foto (LARPER_GUI_ATUALIZAR=1): um estado novo do daemon chega entre os quadros,
    /// como chegaria a cada segundo com canais abertos.
    foto_atualizar: ?[]const u8 = null,
    /// A assinatura do último evento já visto, para o aviso do sistema não repetir.
    evento_visto: [160]u8 = undefined,
    evento_visto_len: usize = 0,
    evento_pronto: bool = false,
    ultimo_aviso_ms: i64 = 0,
    /// As ofertas de arquivo e os recebidos já avisados no sistema (cada um uma vez), e se a
    /// lista do daemon de agora já virou a base (o que já estava lá ao abrir não avisa).
    arq_avisados: [32]u64 = @splat(0),
    n_arq_avisados: usize = 0,
    arq_base: bool = false,
    /// Favoritos que estavam online no modelo anterior (para notificação só de favoritos), e
    /// os que ficaram online e ainda esperam o aviso (que junta quem chega em seguida).
    fav_online: [128]u64 = @splat(0),
    fav_online_n: usize = 0,
    fav_pronto: bool = false,
    fav_pend: [16]u64 = @splat(0),
    fav_pend_n: usize = 0,
    ultimo_fav_aviso_ms: i64 = 0,
    /// Gravar o extras.txt falhou: espera até aqui para tentar de novo (sem tentar a cada quadro).
    extras_proxima_ms: i64 = 0,
};

fn acaoServico(p: ?*anyopaque, a: ui.AcaoServico) ?[]const u8 {
    const app: *App = @ptrCast(@alignCast(p.?));
    const nao_respondeu = tr("O serviço não respondeu", "The service didn't answer");
    switch (a) {
        .iniciar => {
            servico.iniciar(app.io, app.socket) catch |e| {
                std.log.warn("o serviço não subiu: {s}", .{@errorName(e)});
                return tr("O serviço não subiu", "The service didn't start");
            };
            return null;
        },
        .parar => {
            // Parar é parar: nenhum reinício pendente sobe outro daemon depois.
            app.reiniciar = false;
            app.s.pedido = null;
            return if (daemon.enviar(app.io, &app.caixa, .{ .cmd = "encerrar" })) null else nao_respondeu;
        },
        .reiniciar => {
            // O systemd não sobe de novo um serviço que saiu com 0: ele mesmo reinicia.
            if (servico.unidadeAtiva(app.io, app.gpa))
                return if (servico.reiniciarUnidade(app.io, app.gpa)) null else tr("O systemctl não reiniciou o serviço", "systemctl didn't restart the service");
            app.reiniciar = true;
            if (daemon.enviar(app.io, &app.caixa, .{ .cmd = "encerrar" })) return null;
            app.reiniciar = false;
            return nao_respondeu;
        },
        .com_sistema, .sem_sistema => {
            const ok = servico.definirComSistema(app.io, app.gpa, a == .com_sistema);
            app.s.com_sistema = servico.comSistema(app.io, app.gpa);
            if (!ok) return tr("O systemctl não deu certo", "systemctl failed");
            // Ligar não derruba o daemon de agora (os túneis cairiam): sem nenhum rodando, o
            // systemd já sobe o dele; com um, assume no próximo login.
            if (a == .com_sistema and builtin.os.tag == .linux) return passarParaSystemd(app, false);
            return null;
        },
        .instalar_unidade => {
            servico.instalarUnidade(app.io, app.gpa, app.env) catch |e| {
                std.log.warn("a unidade do systemd não foi instalada: {s}", .{@errorName(e)});
                app.s.tem_unidade = servico.temUnidade(app.env);
                return tr("Não consegui instalar o serviço systemd (veja o log da janela)", "Failed to install the systemd service (see the window's log)");
            };
            app.s.tem_unidade = servico.temUnidade(app.env);
            app.s.com_sistema = servico.comSistema(app.io, app.gpa);
            return passarParaSystemd(app, true);
        },
        // No Linux, o pkexec dá a permissão ao binário e o serviço reinicia para usá-la; no
        // Windows, o serviço sobe de novo como administrador.
        // A regra do polkit do DNS `.larper`; depois, o daemon tenta de novo.
        .permitir_dns => {
            if (!servico.permitirDns(app.io, app.env.get("USER") orelse ""))
                return tr("A permissão do DNS não foi instalada", "The DNS permission wasn't installed");
            _ = daemon.enviar(app.io, &app.caixa, .{ .cmd = "dns", .valor = true });
            return null;
        },
        .permissao => {
            if (!servico.darPermissao(app.io, app.gpa)) return tr("A permissão não foi dada", "The permission wasn't granted");
            if (servico.unidadeAtiva(app.io, app.gpa))
                return if (servico.reiniciarUnidade(app.io, app.gpa)) null else tr("Permissão dada, mas o systemctl não reiniciou o serviço", "Permission granted, but systemctl didn't restart the service");
            app.reiniciar = true;
            if (!daemon.enviar(app.io, &app.caixa, .{ .cmd = "encerrar" })) {
                app.reiniciar = false;
                servico.iniciar(app.io, app.socket) catch return tr("Permissão dada, mas o serviço não subiu", "Permission granted, but the service didn't start");
            }
            return null;
        },
    }
}

/// Depois de habilitar a unidade, o systemd passa a cuidar do daemon. O de agora (subido pela
/// janela, ou à mão) segura o socket e a identidade: um segundo sairia na hora ("já tem um
/// rodando") e o systemd tentaria de novo a cada 3 s. Então, com `trocar`, o de agora sai
/// primeiro e o systemd sobe o dele; sem, o de agora fica (e o systemd só sobe o dele se não
/// houver nenhum). Devolve o que deu errado, para a tela contar.
fn passarParaSystemd(app: *App, trocar: bool) ?[]const u8 {
    if (servico.unidadeAtiva(app.io, app.gpa)) return null;
    if (daemon.ativo(app.io, app.socket)) {
        if (!trocar) return null;
        app.reiniciar = false;
        app.s.pedido = null;
        const cmd: larper.ipc.Comando = .{ .cmd = "encerrar" };
        if (!daemon.enviar(app.io, &app.caixa, cmd) and !daemon.enviarAvulso(app.io, app.socket, cmd))
            return tr("Serviço habilitado, mas o larperd de agora não respondeu: o systemd assume no próximo login", "Service enabled, but the running larperd didn't answer: systemd takes over at next login");
        var espera: usize = 0;
        while (daemon.ativo(app.io, app.socket)) : (espera += 1) {
            if (espera == 30) return tr("Serviço habilitado, mas o larperd de agora não saiu: o systemd assume no próximo login", "Service enabled, but the running larperd didn't exit: systemd takes over at next login");
            app.io.sleep(.fromMilliseconds(100), .awake) catch {};
        }
    }
    const falhou = tr("Serviço habilitado, mas o systemd não o subiu: veja systemctl --user status larperd", "Service enabled, but systemd didn't start it: see systemctl --user status larperd");
    if (!servico.iniciarUnidade(app.io, app.gpa)) return falhou;
    // O `start` volta assim que o processo nasce: confere que ele ficou de pé.
    app.io.sleep(.fromMilliseconds(400), .awake) catch {};
    if (!servico.unidadeAtiva(app.io, app.gpa)) return falhou;
    return null;
}

fn mandarComando(p: ?*anyopaque, cmd: larper.ipc.Comando) bool {
    const app: *App = @ptrCast(@alignCast(p.?));
    return daemon.enviar(app.io, &app.caixa, cmd);
}

/// Lê o fim do larperd.log (`servico.caminhoLog`) em `out`: só os últimos `out.len` bytes, a
/// partir da primeira linha inteira. O arquivo de um daemon que roda há dias pode ser grande,
/// e isto roda no quadro.
fn lerLogDaemon(p: ?*anyopaque, out: []u8) []const u8 {
    const app: *App = @ptrCast(@alignCast(p.?));
    if (app.socket.len == 0) return "";
    var pbuf: [1024]u8 = undefined;
    const path = servico.caminhoLog(&pbuf, app.socket) orelse return "";
    // No /tmp, só o log deste usuário (um arquivo largado ali por outro não vira diagnóstico).
    if (std.mem.startsWith(u8, path, "/tmp/") and donoDoArquivo(path, .comum) != .nosso) return "";
    var zbuf: [1025]u8 = undefined;
    const pz = std.fmt.bufPrintSentinel(&zbuf, "{s}", .{path}, 0) catch return "";
    const arq = c.SDL_IOFromFile(pz.ptr, "rb") orelse return "";
    defer _ = c.SDL_CloseIO(arq);
    const tam = c.SDL_GetIOSize(arq);
    if (tam <= 0) return "";
    const ini: i64 = @max(0, tam - @as(i64, @intCast(out.len)));
    if (c.SDL_SeekIO(arq, ini, c.SDL_IO_SEEK_SET) < 0) return "";
    var n: usize = 0;
    while (n < out.len) {
        const lido = c.SDL_ReadIO(arq, out[n..].ptr, out.len - n);
        if (lido == 0) break;
        n += lido;
    }
    var corpo = out[0..n];
    // Começou no meio de uma linha: a primeira fica de fora.
    if (ini > 0) if (std.mem.findScalar(u8, corpo, '\n')) |nl| {
        corpo = corpo[nl + 1 ..];
    };
    return corpo;
}

/// O que está escolhido na tela, por nome: os índices do modelo novo podem ser outros, e o
/// modelo velho é liberado antes de procurar no novo.
const Selecao = struct {
    rede_buf: [128]u8 = undefined,
    rede_len: usize = 0,
    nome_buf: [128]u8 = undefined,
    nome_len: usize = 0,
    rid: u64 = 0,
    valida: bool = false,

    fn de(m: *const modelo.Modelo, ri: usize, pi: ?usize) Selecao {
        var s: Selecao = .{};
        if (ri >= m.redes.len) return s;
        const r = &m.redes[ri];
        s.rede_len = @min(r.nome.len, s.rede_buf.len);
        @memcpy(s.rede_buf[0..s.rede_len], r.nome[0..s.rede_len]);
        if (pi) |i| {
            if (i >= r.peers.len) return s;
            const p = &r.peers[i];
            s.nome_len = @min(p.nome.len, s.nome_buf.len);
            @memcpy(s.nome_buf[0..s.nome_len], p.nome[0..s.nome_len]);
            s.rid = p.rid;
        }
        s.valida = true;
        return s;
    }

    fn rede(m: *const modelo.Modelo, s: *const Selecao) ?usize {
        if (!s.valida) return null;
        for (m.redes, 0..) |r, ri| if (std.mem.eql(u8, r.nome, s.rede_buf[0..s.rede_len])) return ri;
        return null;
    }

    /// O peer na mesma rede, pelo RID (ou pelo nome, sem RID).
    fn peer(m: *const modelo.Modelo, s: *const Selecao) ?[2]usize {
        const ri = rede(m, s) orelse return null;
        for (m.redes[ri].peers, 0..) |p, pi| {
            const igual = if (s.rid != 0) p.rid == s.rid else std.mem.eql(u8, p.nome, s.nome_buf[0..s.nome_len]);
            if (igual) return .{ ri, pi };
        }
        return null;
    }
};

fn hashNome(nome: []const u8) u64 {
    return std.hash.Wyhash.hash(0, nome);
}

/// Pega o modelo novo que o daemon mandou (ou volta ao modelo sem daemon, se ele sumiu). Só
/// aqui, na thread principal, o modelo da tela muda; o que a tela guarda por índice (o peer
/// escolhido, o alvo do menu, a rede arrastada, as recolhidas, a ordem) é achado de novo por
/// nome no modelo que chega.
fn trocarModelo(app: *App, now_ms: i64) void {
    // Com a trava, só o que a thread do daemon deixou: o resto (inclusive mandar comandos,
    // que pegam a mesma trava, que não é recursiva) vem depois de soltar.
    app.caixa.trava.lockUncancelable(app.io);
    const chegou = app.caixa.novo;
    app.caixa.novo = null;
    // Um estado e a queda juntos: o último estado antes de cair. O estado vai agora, e a
    // queda fica marcada para a próxima vez.
    const marcou_queda = app.caixa.caiu;
    if (chegou == null) app.caixa.caiu = false;
    app.caixa.trava.unlock(app.io);
    const caiu = chegou == null and marcou_queda and app.real != null;
    if (chegou == null and !caiu) return;

    // O peer escolhido e o alvo do menu, para achar de novo no modelo que chega (o daemon manda
    // um por segundo com canais abertos: a folha e o menu não podem fechar a cada um).
    const velho_m = app.s.m;
    const sel = Selecao.de(velho_m, app.s.rede, app.s.peer);
    const sel_menu: ?Selecao = if (app.s.menu) |mn| switch (mn.alvo) {
        .peer => |rp| Selecao.de(velho_m, rp[0], rp[1]),
        .rede => |ri| Selecao.de(velho_m, ri, null),
        .eu => null,
    } else null;
    const sel_arrasto: ?Selecao = if (app.s.arrasto) |ri| Selecao.de(velho_m, ri, null) else null;
    var ordem_buf: [8192]u8 = undefined;
    const ordem = pr.ordemTexto(&app.s.prefs, nomesRedes(velho_m), &ordem_buf);
    if (velho_m.redes.len > 0) pr.lembrarOrdem(ordem);
    var fechadas: [pr.max_redes]u64 = undefined;
    var nf: usize = 0;
    for (velho_m.redes[0..@min(velho_m.redes.len, app.s.fechada.len)], 0..) |r, ri| if (app.s.fechada[ri]) {
        fechadas[nf] = hashNome(r.nome);
        nf += 1;
    };

    const m: *modelo.Modelo = if (chegou) |n| blk: {
        if (app.real) |velho| {
            modelo.herdarHistorico(app.gpa, &n.modelo, &velho.modelo);
            velho.liberar(app.gpa);
        }
        app.real = n;
        break :blk &n.modelo;
    } else blk: {
        app.real.?.liberar(app.gpa);
        app.real = null;
        app.s.m = app.sem_daemon;
        app.apelidos_sync = false;
        // Um daemon novo conta os avisos do zero.
        app.s.aviso_visto = null;
        // O daemon saiu por um "reiniciar" (do serviço, ou de um pedido de identidade que deu
        // certo): sobe o novo.
        const pedido = ui.daemonCaiu(&app.s, now_ms);
        app.arq_base = false;
        if (app.reiniciar or pedido) {
            app.reiniciar = false;
            // Com a unidade do systemd habilitada, é ela que sobe o daemon de novo (ele sai com
            // 75 na troca de identidade): um segundo daqui só esperaria a trava e sairia.
            if (!(builtin.os.tag == .linux and app.s.com_sistema))
                servico.iniciar(app.io, app.socket) catch |e| std.log.warn("o serviço não subiu: {s}", .{@errorName(e)});
        }
        break :blk app.sem_daemon;
    };
    app.s.m = m;

    if (app.real != null and !app.apelidos_sync) {
        app.apelidos_sync = true;
        for (app.s.extras.notas[0..app.s.extras.n_notas]) |*nt| {
            if (nt.rid != 0 and nt.apelido_len > 0) {
                _ = daemon.enviar(app.io, &app.caixa, .{ .cmd = "apelido", .rid = nt.rid, .nome = nt.apelido() });
            }
        }
    }
    pr.aplicarOrdem(&app.s.prefs, ordem, nomesRedes(m));
    @memset(&app.s.fechada, false);
    for (m.redes[0..@min(m.redes.len, app.s.fechada.len)], 0..) |r, ri| {
        app.s.fechada[ri] = std.mem.findScalar(u64, fechadas[0..nf], hashNome(r.nome)) != null;
    }
    if (Selecao.peer(m, &sel)) |ix| {
        app.s.rede = ix[0];
        app.s.peer = ix[1];
    } else {
        // Saiu da lista: nada escolhido (o detalhe pede um peer, e Ctrl+C/Ctrl+P não fazem nada).
        app.s.rede = ui.nenhum;
        app.s.peer = ui.nenhum;
        app.s.folha = false;
    }
    if (app.s.menu) |*mn| {
        const alvo: ?ui.Alvo = switch (mn.alvo) {
            .peer => if (Selecao.peer(m, &sel_menu.?)) |ix| .{ .peer = ix } else null,
            .rede => if (Selecao.rede(m, &sel_menu.?)) |ri| .{ .rede = ri } else null,
            .eu => .eu,
        };
        if (alvo) |a| mn.alvo = a else app.s.menu = null;
    }
    if (sel_arrasto) |sa| {
        app.s.arrasto = Selecao.rede(m, &sa);
        if (app.s.arrasto == null) app.s.arrastando = false;
    }
    atualizarBandeja(app);
}

/// Os nomes das redes, na ordem do modelo (as preferências guardam a ordem por nome).
fn nomesRedes(m: *const modelo.Modelo) []const []const u8 {
    const S = struct {
        var nomes: [pr.max_redes][]const u8 = undefined;
    };
    const n = @min(m.redes.len, S.nomes.len);
    for (m.redes[0..n], S.nomes[0..n]) |r, *o| o.* = r.nome;
    return S.nomes[0..n];
}

fn modoEfetivo(p: pr.Prefs) usize {
    return switch (p.modo) {
        0 => 0,
        1 => 1,
        else => if (c.SDL_GetSystemTheme() == c.SDL_SYSTEM_THEME_LIGHT) 1 else 0,
    };
}

fn aplicarTema(app: *App) void {
    const alvo: [2]usize = .{ app.s.prefs.tema, modoEfetivo(app.s.prefs) };
    if (app.aplicado) |a| if (a[0] == alvo[0] and a[1] == alvo[1]) return;
    if (app.aplicado != null) app.troca = 1;
    app.aplicado = alvo;
    app.atual = app.temas[alvo[0]][alvo[1]];
}

fn esperarNotificacao(io: std.Io, filho: std.process.Child) void {
    var f = filho;
    _ = f.wait(io) catch {};
}

/// Um aviso do sistema quando chega um evento novo (no Linux, pelo notify-send; no Windows
/// fica o balão da janela). Só notifica entrada/saída em redes privadas pequenas (≤ 20 peers):
/// lobbies públicos e abertura/queda de túneis nunca lotam o sistema de notificações.
fn avisarEvento(app: *App, now_ms: i64) void {
    if (builtin.os.tag != .linux or !app.gravar) return;
    // Sem daemon, o próximo que chegar começa do zero: o evento mais novo dele vira a base.
    if (app.real == null) app.evento_pronto = false;
    if (!app.s.prefs.notificacoes or app.s.m.exemplo or app.s.m.eventos.len == 0) return;
    const e = app.s.m.eventos[0];
    var sig_buf: [160]u8 = undefined;
    const sig = std.fmt.bufPrint(&sig_buf, "{s}|{s}|{s}|{d}", .{ @tagName(e.tipo), e.quem, e.rede, e.minutos }) catch return;
    if (app.evento_visto_len == sig.len and std.mem.eql(u8, app.evento_visto[0..app.evento_visto_len], sig)) return;
    @memcpy(app.evento_visto[0..sig.len], sig);
    app.evento_visto_len = sig.len;
    if (!app.evento_pronto) {
        app.evento_pronto = true;
        return;
    }
    if (e.minutos > 1) return;
    // Trocas de canal (direta/relay/caiu) e a própria entrada ficam só na aba Atividade.
    if (e.tipo != .entrou and e.tipo != .saiu) return;
    // Nunca notifica para redes públicas ou redes grandes (> 20 peers).
    const rede_ok = for (app.s.m.redes) |r| {
        if (std.mem.eql(u8, r.nome, e.rede)) break r.privada and r.peers.len <= 20;
    } else false;
    if (!rede_ok) return;
    if (now_ms - app.ultimo_aviso_ms < 5000) return;
    app.ultimo_aviso_ms = now_ms;
    var body_buf: [200]u8 = undefined;
    const body = switch (e.tipo) {
        .entrou => lk.i18n.fmt(&body_buf, "{s} entrou em {s}", "{s} joined {s}", .{ e.quem, e.rede }),
        .saiu => lk.i18n.fmt(&body_buf, "{s} saiu de {s}", "{s} left {s}", .{ e.quem, e.rede }),
        else => return,
    };
    dispararNotificacao(app, body);
}

/// O aviso do sistema de uma oferta de arquivo que chegou (o cartão na janela tem aceitar e
/// recusar) e de um arquivo recebido, uma vez cada. O que já estava na lista quando a conversa
/// com o daemon começou não avisa de novo, menos as ofertas, que ainda esperam alguém.
fn avisarTransferencias(app: *App) void {
    if (app.real == null) return;
    const base = !app.arq_base;
    app.arq_base = true;
    for (app.s.m.transferencias) |*t| {
        if (!t.recebendo) continue;
        const fase: u64 = switch (t.estado) {
            .oferta => 1,
            .concluida => 2,
            else => continue,
        };
        const chave = (t.rid *% 0x9E3779B97F4A7C15) ^ (@as(u64, t.id) << 2) ^ fase;
        if (std.mem.findScalar(u64, app.arq_avisados[0..app.n_arq_avisados], chave) != null) continue;
        if (app.n_arq_avisados == app.arq_avisados.len) {
            std.mem.copyForwards(u64, app.arq_avisados[0 .. app.arq_avisados.len - 1], app.arq_avisados[1..]);
            app.n_arq_avisados -= 1;
        }
        app.arq_avisados[app.n_arq_avisados] = chave;
        app.n_arq_avisados += 1;
        if (base and fase == 2) continue;
        const quem = app.s.extras.apelido(t.rid) orelse (if (t.peer.len > 0) t.peer else "?");
        var b: [320]u8 = undefined;
        var tb: [24]u8 = undefined;
        const body = if (fase == 1)
            lk.i18n.fmt(&b, "{s} quer te enviar {s} ({s}). Abra o larperRadmin para aceitar.", "{s} wants to send you {s} ({s}). Open larperRadmin to accept.", .{ quem, t.nome, ui.tamanhoTexto(&tb, t.total) })
        else
            lk.i18n.fmt(&b, "Arquivo recebido de {s}: {s}", "File received from {s}: {s}", .{ quem, t.nome });
        dispararNotificacao(app, body);
    }
}

fn dispararNotificacao(app: *App, body: []const u8) void {
    if (builtin.os.tag != .linux) return;
    // O `--` antes do texto: um nome de peer que começa com "-" não vira opção do notify-send.
    var filho = std.process.spawn(app.io, .{
        .argv = &.{ "notify-send", "-a", "larperRadmin", "--", "larperRadmin", body },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .create_no_window = true,
    }) catch return;
    _ = app.io.concurrent(esperarNotificacao, .{ app.io, filho }) catch {
        filho.kill(app.io);
    };
}

/// O nome (com o apelido) e a rede de um peer, pelo RID.
fn acharFavorito(app: *App, rid: u64) ?struct { []const u8, []const u8 } {
    for (app.s.m.redes) |r| for (r.peers) |p| if (p.rid == rid) return .{ app.s.extras.apelido(rid) orelse p.nome, r.nome };
    return null;
}

/// Notificação focada só em amigos favoritados: avisa quando um favorito entra/fica online,
/// mesmo em redes grandes ou com as notificações gerais desligadas. No máximo um aviso a cada
/// 3 s: quem fica online nesse meio-tempo entra no próximo, junto.
fn avisarFavoritos(app: *App, now_ms: i64) void {
    if (builtin.os.tag != .linux or !app.gravar) return;
    const m = app.s.m;
    // Só com a sessão de pé: depois de o daemon reiniciar ou reconectar ao servidor, todo mundo
    // "fica online" de uma vez, e isso não é novidade. O primeiro estado online vira a base.
    if (!app.s.prefs.notificar_favoritos or m.exemplo or app.real == null or m.conexao != .online) {
        app.fav_pronto = false;
        app.fav_pend_n = 0;
        return;
    }
    var atuais: [128]u64 = undefined;
    var n: usize = 0;
    for (m.redes) |r| for (r.peers) |p| {
        if (p.rid == 0 or p.rota == .offline or !app.s.extras.favorito(p.rid)) continue;
        if (n == atuais.len or std.mem.findScalar(u64, atuais[0..n], p.rid) != null) continue;
        atuais[n] = p.rid;
        n += 1;
        const novo = app.fav_pronto and std.mem.findScalar(u64, app.fav_online[0..app.fav_online_n], p.rid) == null;
        if (novo and app.fav_pend_n < app.fav_pend.len and std.mem.findScalar(u64, app.fav_pend[0..app.fav_pend_n], p.rid) == null) {
            app.fav_pend[app.fav_pend_n] = p.rid;
            app.fav_pend_n += 1;
        }
    };
    @memcpy(app.fav_online[0..n], atuais[0..n]);
    app.fav_online_n = n;
    app.fav_pronto = true;
    // Quem caiu de novo antes do aviso sai da fila.
    var k: usize = 0;
    for (app.fav_pend[0..app.fav_pend_n]) |rid| if (std.mem.findScalar(u64, atuais[0..n], rid) != null) {
        app.fav_pend[k] = rid;
        k += 1;
    };
    app.fav_pend_n = k;
    if (k == 0) return;
    if (now_ms - app.ultimo_fav_aviso_ms < 3000) {
        lk.anim.at(app.ultimo_fav_aviso_ms + 3000);
        return;
    }
    app.ultimo_fav_aviso_ms = now_ms;
    defer app.fav_pend_n = 0;
    var b: [240]u8 = undefined;
    if (k == 1) {
        const nome, const rede = acharFavorito(app, app.fav_pend[0]) orelse return;
        return dispararNotificacao(app, lk.i18n.fmt(&b, "★ {s} ficou online em {s}", "★ {s} is online in {s}", .{ nome, rede }));
    }
    // Vários: os três primeiros pelo nome, o resto contado.
    var nb: [160]u8 = undefined;
    var w: std.Io.Writer = .fixed(&nb);
    for (app.fav_pend[0..@min(k, 3)], 0..) |rid, i| {
        const nome, _ = acharFavorito(app, rid) orelse continue;
        w.print("{s}{s}", .{ if (i > 0) ", " else "", nome }) catch break;
    }
    const nomes = w.buffered();
    const body = if (k > 3)
        lk.i18n.fmt(&b, "★ {s} e mais {d} ficaram online", "★ {s} and {d} more are online", .{ nomes, k - 3 })
    else
        lk.i18n.fmt(&b, "★ {s} ficaram online", "★ {s} are online", .{nomes});
    dispararNotificacao(app, body);
}

/// O estado novo do daemon e o que vem dele: o modelo, as respostas aos pedidos, os avisos
/// do sistema. Roda a cada `wake` (`aoAcordar`, mesmo com a janela minimizada, quando o kit
/// não desenha) e no começo de cada quadro; sem nada novo, não faz nada.
fn processarEstado(app: *App, now_ms: i64) void {
    trocarModelo(app, now_ms);
    ui.processarDaemon(&app.s, now_ms);
    pegarArquivos(app, now_ms);
    avisarTransferencias(app);
    // O daemon escreve os avisos no idioma da janela: conta ao conectar e quando ele muda.
    if (app.real == null) {
        app.idioma_enviado = null;
    } else if (app.idioma_enviado != app.s.prefs.idioma) {
        if (daemon.enviar(app.io, &app.caixa, .{ .cmd = "idioma", .nome = if (app.s.prefs.idioma == 1) "en" else "pt" }))
            app.idioma_enviado = app.s.prefs.idioma;
    }
    avisarEvento(app, now_ms);
    avisarFavoritos(app, now_ms);
}

/// Na thread principal, a cada `wake`, antes do quadro: mostra a janela que outra instância
/// pediu, e pega o estado novo do daemon (bandeja e avisos seguem em dia sem quadro).
fn aoAcordar(_: i32) void {
    if (pedido_mostrar.swap(false, .acq_rel)) mostrarJanela();
    if (app_global) |app| processarEstado(app, @intCast(c.SDL_GetTicks()));
}

/// Grava o que mudou nas preferências e nos extras (no fim de um arrasto, no fechar).
fn gravarMudancas(app: *App, now_ms: i64) void {
    if (!std.meta.eql(app.s.prefs, app.salvo)) {
        if (app.gravar) pr.gravar(app.io, app.s.prefs, &ids, nomesRedes(app.s.m));
        app.salvo = app.s.prefs;
    }
    if (app.s.extras.sujo and app.gravar and now_ms >= app.extras_proxima_ms) {
        pr.gravarExtras(app.io, &app.s.extras);
        if (app.s.extras.sujo) app.extras_proxima_ms = now_ms + 5000;
    }
}

fn desenhaApp(app: *App, ctx: *d.Ctx) void {
    bandeja_fechar.store(app.s.prefs.fechar_bandeja, .release);
    processarEstado(app, ctx.now_ms);
    // Escondida na bandeja: não monta a interface invisível. (O kit ainda apresenta um quadro
    // vazio a cada `wake`: pular o quadro inteiro com a janela escondida é com o laço dele.)
    if (app.gravar) if (janela_global) |w| if ((c.SDL_GetWindowFlags(w) & c.SDL_WINDOW_HIDDEN) != 0) return;
    aplicarTema(app);
    ui.desenha(&app.s, ctx);
    // Grava quando o botão solta: arrastando a divisória, a largura muda a cada quadro.
    if (!c.ImGui_IsMouseDown(0)) gravarMudancas(app, ctx.now_ms);
    if (app.troca > 0) {
        app.troca = lk.anim.step(app.troca, 0, 9);
        d.rect(ctx.fg, ctx.win, ctx.col(.bg).alpha(app.troca * 0.85), 0);
    }
}

pub fn main(init: std.process.Init) !void {
    lk.app.name = "larperRadmin";
    lk.app.folder = "larperradmin";
    lk.components.register();
    const env = init.environ_map;
    const foto = env.get("LARPER_GUI_SHOT");
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var janela_nova = false;
    for (args[1..]) |a| {
        if (std.mem.eql(u8, a, "--new-window")) janela_nova = true;
    }
    // Instância única: se já houver uma janela rodando (mesmo escondida na bandeja), traz pra frente e sai.
    // `--new-window` pula isso: é o que o .desktop usa, porque no Wayland a instância antiga
    // não consegue levantar/focar a janela dela (SDL_RaiseWindow segue a política do compositor).
    var inst_path: ?[]const u8 = null;
    var inst_srv: ?std.Io.net.Server = null;
    if (builtin.os.tag != .windows and foto == null and !janela_nova) {
        if (caminhoInstancia(init.arena.allocator(), env)) |inst| {
            if (inst.compartilhada and !socketNosso(inst.path)) {
                std.log.warn("{s} não é deste usuário: a janela sobe sem a instância única", .{inst.path});
            } else {
                if (tentarTrazerInstancia(init.io, inst.path)) return;
                std.Io.Dir.cwd().deleteFile(init.io, inst.path) catch {};
                if (std.Io.net.UnixAddress.init(inst.path)) |ua| {
                    if (ua.listen(init.io, .{})) |srv| {
                        inst_srv = srv;
                        inst_path = inst.path;
                        // No /tmp, só este usuário conecta.
                        if (inst.compartilhada) somenteUsuario(init.io, inst.path);
                    } else |_| {}
                } else |_| {}
            }
        }
    }
    defer {
        if (inst_srv) |*s| s.deinit(init.io);
        if (inst_path) |ip| std.Io.Dir.cwd().deleteFile(init.io, ip) catch {};
    }

    const app = try init.gpa.create(App);
    defer init.gpa.destroy(app);
    // O `create` devolve memória crua: os valores padrão dos campos só valem assim.
    app.* = .{ .temas = undefined, .info = undefined, .atual = undefined, .s = undefined, .salvo = .{}, .gravar = foto == null, .io = init.io, .gpa = init.gpa, .env = env, .sem_daemon = undefined };
    // As cores do pywal, para o vidro se tingir com o wallpaper (os outros temas não usam).
    const wal = if (env.get("LARPER_GUI_SEM_WAL") == null) lerWal(env) else null;
    for (fontes_tema, &app.temas, &app.info) |t, *par, *info| {
        for (par, [_]lk.theme.Mode{ .dark, .light }) |*th, modo| {
            var diag: lk.theme.Diagnostic = .{};
            th.* = lk.theme.loadWith(init.gpa, t.src, .{ .mode = modo, .wal = if (wal) |*w| w else null }, &diag) catch |e| {
                std.log.err("tema {s} ({t}) {d}:{d}: {s}", .{ t.id, modo, diag.line, diag.column, diag.message });
                return e;
            };
        }
        for (par) |th| for (th.warnings) |w| std.log.warn("tema {s} {d}:{d}: {s}", .{ t.id, w.line, w.col, w.message });
        info.* = .{ .id = t.id, .nome = t.nome, .nome_en = t.nome_en, .escuro = &par[0], .claro = &par[1] };
    }
    defer for (&app.temas) |*par| for (par) |*th| th.deinit();

    // Os dados de exemplo só no modo de foto (LARPER_GUI_DAEMON troca pelos do daemon).
    var m = if (foto != null and env.get("LARPER_GUI_VAZIO") == null) modelo.exemplo() else modelo.vazio();
    // LARPER_GUI_DNS=<código>: o DNS ligado com esse erro (sem_permissao, recusou...).
    if (foto != null) if (env.get("LARPER_GUI_DNS")) |cod| {
        m.dns_magico = true;
        m.dns_erro = cod;
        // As Configurações só mostram o DNS com um daemon de verdade.
        m.exemplo = false;
        m.conexao = .online;
    };
    if (foto != null and env.get("LARPER_GUI_ARQ") != null) {
        m.transferencias = &modelo.transferencias_exemplo;
        m.pasta_recebidos = "/home/voce/Downloads/larperRadmin";
    }
    if (foto != null) if (ponto(env.get("LARPER_GUI_ARRASTO"))) |p| {
        arrasto_ativo = true;
        arrasto_x = p[0];
        arrasto_y = p[1];
    };
    var prefs: pr.Prefs = if (foto == null) pr.ler(&ids, nomesRedes(&m)) else .{};
    if (foto != null) {
        if (env.get("LARPER_GUI_AVANCADO") != null) prefs.avancado = true;
        if (env.get("LARPER_GUI_LANG")) |l| prefs.idioma = if (std.mem.eql(u8, l, "en")) 1 else 0;
        if (env.get("LARPER_GUI_MODO")) |md| prefs.modo = if (std.mem.eql(u8, md, "claro")) 1 else 0;
        if (env.get("LARPER_GUI_TEMA")) |t| for (ids, 0..) |id, i| if (std.mem.eql(u8, id, t)) {
            prefs.tema = @intCast(i);
        };
    }
    const extras: pr.Extras = if (foto == null) pr.lerExtras() else .{};
    app.s = .{ .m = &m, .prefs = prefs, .extras = extras, .temas = &app.info, .io = init.io, .comando = mandarComando, .comando_ctx = app, .acao_servico = acaoServico, .ler_log = lerLogDaemon, .definir_hud = if (foto == null) definirHud else null };
    app_global = app;
    app.sem_daemon = &m;
    app.salvo = prefs;
    if (foto != null) {
        // As fotos mostram o primeiro peer escolhido (o detalhe e a folha cheios).
        app.s.rede = 0;
        app.s.peer = 0;
        if (env.get("LARPER_GUI_HUD") != null) app.s.hud = true;
        if (env.get("LARPER_GUI_TELA")) |t| app.s.aba = std.meta.stringToEnum(ui.Aba, t) orelse .redes;
        if (env.get("LARPER_GUI_FOLHA") != null) app.s.folha = true;
        if (env.get("LARPER_GUI_LIMPO") != null) app.s.sem_selo_exemplo = true;
        if (ponto(env.get("LARPER_GUI_MENU"))) |p| {
            app.s.menu = .{ .alvo = .{ .peer = .{ 0, 0 } }, .x = p[0], .y = p[1] };
            app.s.menu_desde = 1000;
        }
        if (env.get("LARPER_GUI_CONFIRMAR")) |t| {
            var cf: ui.Confirmacao = .{ .cmd = "sair", .botao = if (prefs.idioma == 1) "Leave" else "Sair" };
            cf.texto_len = @min(t.len, cf.texto_buf.len);
            @memcpy(cf.texto_buf[0..cf.texto_len], t[0..cf.texto_len]);
            app.s.confirmacao = cf;
        }
        if (env.get("LARPER_GUI_CONVITE")) |n| {
            var dg: ui.Dialogo = .{ .tipo = .convite, .aberto_em = 0 };
            const txt = lk.i18n.fmt(&dg.convite, "larperRadmin\nRede: {s}", "larperRadmin\nNetwork: {s}", .{n});
            dg.convite_len = txt.len;
            dg.qr = larper.qr.encode(txt) catch null;
            app.s.dialogo = dg;
        }
        if (env.get("LARPER_GUI_LOBBIES") != null) {
            app.s.dialogo = .{ .tipo = .entrar, .aba = .lobbies, .aberto_em = 0 };
        }
        if (env.get("LARPER_GUI_DIALOGO")) |n| {
            app.s.dialogo = .{ .tipo = if (env.get("LARPER_GUI_CRIAR") != null) .criar else if (env.get("LARPER_GUI_REGISTRAR") != null) .registrar else .entrar };
            const erro = std.mem.endsWith(u8, n, "!");
            const nome = if (erro) n[0 .. n.len - 1] else n;
            @memcpy(app.s.dialogo.?.nome[0..@min(nome.len, 127)], nome[0..@min(nome.len, 127)]);
            if (erro) {
                @memcpy(app.s.dialogo.?.senha[0..6], "senha1");
                app.s.dialogo.?.falhar(if (prefs.idioma == 1) "Wrong password for Oficina" else "Senha errada para Oficina");
            }
        }
    }
    lk.i18n.set(if (prefs.idioma == 1) "en" else "pt");
    aplicarTema(app);

    // `--fonts <pasta>`: o `zig build run-gui` aponta para as fontes do build.
    var fontes_arg: ?[]const u8 = null;
    for (args[1..], 1..) |a, i| if (std.mem.eql(u8, a, "--fonts") and i + 1 < args.len) {
        fontes_arg = args[i + 1];
    };
    var pasta_buf: [1024]u8 = undefined;
    const pasta = fontes_arg orelse env.get("LARPER_FONTS") orelse pastaFontes(&pasta_buf);
    const tamanho = medida(env.get("LARPER_GUI_SIZE")) orelse .{ 1180, 760 };
    const opts: lk.window.Options = .{
        .title = "larperRadmin",
        .width = tamanho[0],
        .height = tamanho[1],
        .theme = &app.atual,
        .fonts = .{
            .dir = pasta,
            .mono = .{ "JetBrainsMono-Regular.ttf", "JetBrainsMono-Medium.ttf", "JetBrainsMono-Medium.ttf", "JetBrainsMono-Medium.ttf", "JetBrainsMono-Regular.ttf" },
        },
        .on_wake = if (foto == null) aoAcordar else null,
    };

    // Evita que esconder/fechar a janela na bandeja gere SDL_EVENT_QUIT automático na SDL3.
    if (foto == null) _ = c.SDL_SetHint(c.SDL_HINT_QUIT_ON_LAST_WINDOW_CLOSE, "0");
    var w = try lk.window.open(opts);
    defer lk.window.close(&w);
    defer if (bandeja) |t| {
        c.SDL_DestroyTray(t);
        bandeja = null;
    };
    // No modo de foto, sem mínimo: a foto testa também a janela menor que ele (o Hyprland
    // pode desenhar o primeiro quadro assim, enquanto encaixa a janela).
    if (foto == null) _ = c.SDL_SetWindowMinimumSize(w.window, 380, 540);
    // O ícone da janela (assets/icon-128.png, embutido).
    const icone_png = @embedFile("icone");
    if (c.SDL_LoadPNG_IO(c.SDL_IOFromConstMem(icone_png, icone_png.len), true)) |icone| {
        _ = c.SDL_SetWindowIcon(w.window, icone);
        c.SDL_DestroySurface(icone);
    }
    janela_global = w.window;
    if (foto == null) {
        _ = criarBandeja(icone_png, prefs.idioma == 1);
        if (bandeja != null) {
            _ = c.SDL_SetEventFilter(filtroBandeja, null);
            app.s.tem_bandeja = true;
            app.s.ocultar = ocultarJanela;
        }
        bandeja_fechar.store(prefs.fechar_bandeja, .release);
        if (bandeja != null and prefs.iniciar_minimizado) _ = c.SDL_HideWindow(w.window);
        // Mandar arquivo: o seletor do sistema, ou arrastar em cima de um peer.
        app.s.escolher_arquivo = escolherArquivo;
        app.s.abrir_pasta = abrirPasta;
        if (!c.SDL_AddEventWatch(vigiaArrasto, null)) std.log.warn("sem arrastar arquivos: {s}", .{c.SDL_GetError()});
    }
    if (pasta) |dir| {
        var fb: [1100]u8 = undefined;
        if (std.fmt.bufPrintSentinel(&fb, "{s}/fa-solid-900.ttf", .{dir}, 0)) |path| {
            var info: c.SDL_PathInfo = undefined;
            if (c.SDL_GetPathInfo(path.ptr, &info)) pc.fa = c.ImFontAtlas_AddFontFromFileTTF(w.io.*.Fonts, path.ptr, 16, null, null);
        } else |_| {}
    }
    if (pc.fa == null) std.log.warn("sem a fonte dos ícones (fa-solid-900.ttf) em {s}", .{pasta orelse "?"});

    if (foto) |png| {
        // LARPER_GUI_DAEMON=1: a foto mostra o estado que o daemon manda.
        if (env.get("LARPER_GUI_DAEMON") != null) {
            const sock = try larper.ipc.caminho(init.arena.allocator(), env);
            if (env.get("LARPER_GUI_ATUALIZAR") != null) app.foto_atualizar = sock;
            const r = try daemon.lerUmaVez(init.io, init.gpa, sock);
            app.real = r;
            app.s.m = &r.modelo;
            app.s.prefs.normalizar(r.modelo.redes.len);
        }
        defer if (app.real) |r| r.liberar(init.gpa);
        return fotografar(&w, opts, app, png, ponto(env.get("LARPER_GUI_MOUSE")));
    }
    // A conversa com o daemon, numa thread: o estado dele substitui o modelo vazio. Sem daemon
    // rodando, a janela sobe um (se a preferência deixar).
    const caminho = try larper.ipc.caminho(init.arena.allocator(), env);
    app.socket = caminho;
    app.s.servico_existe = servico.existe();
    app.s.tem_unidade = servico.temUnidade(env);
    if (app.s.tem_unidade) app.s.com_sistema = servico.comSistema(init.io, init.gpa);
    if (prefs.servico_auto and app.s.servico_existe and !daemon.ativo(init.io, caminho))
        servico.iniciar(init.io, caminho) catch |e| std.log.warn("o serviço não subiu: {s}", .{@errorName(e)});
    var conversa = try init.io.concurrent(daemon.escutar, .{ init.io, init.gpa, caminho, &app.caixa });
    var inst_task: ?std.Io.Future(std.Io.Cancelable!void) = if (inst_srv != null)
        init.io.concurrent(escutarInstancia, .{ init.io, &inst_srv.? }) catch null
    else
        null;
    defer {
        if (inst_task) |*t| t.cancel(init.io) catch {};
        daemon.parar(init.io, &app.caixa);
        conversa.cancel(init.io) catch {};
        if (app.caixa.novo) |n| n.liberar(init.gpa);
        if (app.real) |r| r.liberar(init.gpa);
    }
    lk.window.loop(&w, opts, app, desenhaApp);
    // Fechou no meio de uma mudança (um favorito marcado agora mesmo): grava antes de sair.
    app.extras_proxima_ms = 0;
    gravarMudancas(app, std.math.maxInt(i64));
}

/// As 16 cores do pywal (~/.cache/wal/colors), se existirem.
fn lerWal(env: *const std.process.Environ.Map) ?[16]lk.theme.Rgba {
    var pbuf: [600]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, "{s}/.cache/wal/colors", .{env.get("HOME") orelse return null}, 0) catch return null;
    var size: usize = 0;
    const data = c.SDL_LoadFile(path.ptr, &size) orelse return null;
    defer c.SDL_free(data);
    var pal: [16]lk.theme.Rgba = undefined;
    var it = std.mem.tokenizeAny(u8, @as([*]const u8, @ptrCast(data))[0..size], "\r\n");
    var i: usize = 0;
    while (it.next()) |line| : (i += 1) {
        if (i >= 16) break;
        pal[i] = .hex(std.fmt.parseInt(u32, std.mem.trim(u8, line, " #"), 16) catch return null);
    }
    return if (i >= 16) pal else null;
}

/// As fontes instaladas junto do binário (`zig build gui` põe em share/larper-radmin/fonts).
fn pastaFontes(buf: []u8) ?[]const u8 {
    const base = c.SDL_GetBasePath() orelse return null;
    return std.fmt.bufPrint(buf, "{s}../share/larper-radmin/fonts", .{std.mem.span(base)}) catch null;
}

fn ponto(s: ?[]const u8) ?[2]f32 {
    var it = std.mem.splitScalar(u8, s orelse return null, ',');
    const x = std.fmt.parseFloat(f32, it.next() orelse return null) catch return null;
    const y = std.fmt.parseFloat(f32, it.next() orelse return null) catch return null;
    return .{ x, y };
}

fn medida(s: ?[]const u8) ?[2]c_int {
    var it = std.mem.splitScalar(u8, s orelse return null, 'x');
    const w = std.fmt.parseInt(c_int, it.next() orelse return null, 10) catch return null;
    const h = std.fmt.parseInt(c_int, it.next() orelse return null, 10) catch return null;
    return .{ w, h };
}

/// Alguns quadros sem janela e o último num PNG: para ver a tela sem abrir nada.
fn fotografar(w: *lk.window.Window, opts: lk.window.Options, app: *App, png: []const u8, pos: ?[2]f32) !void {
    var buf: [1024]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&buf, "{s}", .{png}, 0);
    lk.anim.instant = true;
    for (0..4) |i| {
        if (i == 2) if (app.foto_atualizar) |sock| {
            app.caixa.novo = daemon.lerUmaVez(app.io, app.gpa, sock) catch null;
        };
        quadro(w, opts, app, pos, 1000 + @as(i64, @intCast(i)) * 16, if (i == 3) path else null);
    }
}

/// Um quadro como o do laço do kit, com os pixels lidos antes de apresentar.
fn quadro(w: *lk.window.Window, opts: lk.window.Options, app: *App, pos: ?[2]f32, now_ms: i64, capture: ?[:0]const u8) void {
    lk.anim.active = false;
    lk.anim.next_wake_ms = std.math.maxInt(i64);
    lk.anim.clock_wake_ms = std.math.maxInt(i64);
    lk.anim.now_ms = now_ms;
    lk.anim.dt = 1.0 / 60.0;
    lk.qa.beginFrame();
    lk.ui_fx.beginFrame();
    const size: c.ImVec2 = .{ .x = @floatFromInt(opts.width), .y = @floatFromInt(opts.height) };
    w.io.*.DisplaySize = size;
    w.io.*.DeltaTime = 1.0 / 60.0;
    c.ImGuiIO_AddMousePosEvent(w.io, if (pos) |p| p[0] else -1000, if (pos) |p| p[1] else -1000);
    c.cImGui_ImplSDLRenderer3_NewFrame();
    c.ImGui_NewFrame();
    c.ImGui_SetNextWindowPos(.{ .x = 0, .y = 0 }, 0);
    c.ImGui_SetNextWindowSize(size, 0);
    c.ImGui_PushStyleVarImVec2(c.ImGuiStyleVar_WindowPadding, .{ .x = 0, .y = 0 });
    _ = c.ImGui_Begin("##app", null, c.ImGuiWindowFlags_NoDecoration | c.ImGuiWindowFlags_NoBackground | c.ImGuiWindowFlags_NoMove | c.ImGuiWindowFlags_NoBringToFrontOnFocus | c.ImGuiWindowFlags_NoScrollWithMouse);
    var ctx: d.Ctx = .{
        .th = opts.theme,
        .ui = &w.ui,
        .mono = &w.mono,
        .dl = c.ImGui_GetWindowDrawList(),
        .fg = c.ImGui_GetForegroundDrawList(),
        .io = w.io,
        .renderer = w.renderer,
        .mouse = w.io.*.MousePos,
        .now_ms = now_ms,
        .win = .{ .x = 0, .y = 0, .w = size.x, .h = size.y },
    };
    d.opt_theme = ctx.th;
    desenhaApp(app, &ctx);
    c.ImGui_End();
    c.ImGui_PopStyleVar();
    c.ImGui_Render();
    const bg = opts.theme.c(.bg);
    _ = c.SDL_SetRenderDrawBlendMode(w.renderer, c.SDL_BLENDMODE_NONE);
    _ = c.SDL_SetRenderDrawColorFloat(w.renderer, bg.r * bg.a, bg.g * bg.a, bg.b * bg.a, bg.a);
    _ = c.SDL_RenderClear(w.renderer);
    c.cImGui_ImplSDLRenderer3_RenderDrawData(c.ImGui_GetDrawData(), w.renderer);
    if (capture) |p| if (c.SDL_RenderReadPixels(w.renderer, null)) |surf| {
        defer c.SDL_DestroySurface(surf);
        if (!c.SDL_SavePNG(surf, p.ptr)) std.log.err("não gravei {s}: {s}", .{ p, c.SDL_GetError() });
    };
    _ = c.SDL_RenderPresent(w.renderer);
}
