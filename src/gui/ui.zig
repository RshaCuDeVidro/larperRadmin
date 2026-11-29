//! A tela do larperRadmin. São dois layouts, trocados pelo tamanho da janela:
//!  - largo: cabeçalho com as abas e este computador, a lista de redes à esquerda e o peer
//!    escolhido à direita, e a barra de status embaixo;
//!  - compacto (janela estreita ou em pé): uma coluna só, como o Radmin, e o peer abre numa
//!    folha que sobe de baixo.
//! O modo simples mostra o essencial. O avançado acrescenta os números, a aba de atividade,
//! a rota até cada peer, os detalhes técnicos e o gráfico de latência.
const std = @import("std");
const builtin = @import("builtin");
const lk = @import("larperkit");
const larper = @import("larper");
const mo = @import("modelo.zig");
const pr = @import("prefs.zig");
const pc = @import("pecas.zig");
const grafo = @import("grafo.zig");
const c = lk.c;
const d = lk.draw;
const comp = lk.components;
const anim = lk.anim;
const tr = lk.i18n.tr;
const Rect = d.Rect;
const Rgba = d.Rgba;
const ic = pc.ic;
const f = pc.f;
const fm = pc.fm;

pub const Aba = enum { redes, atividade, ajustes };

/// Um tema nas duas versões, para a tela de configurações mostrar e escolher.
pub const Tema = struct {
    id: []const u8,
    nome: []const u8,
    nome_en: []const u8,
    escuro: *const lk.theme.Theme,
    claro: *const lk.theme.Theme,
};

/// Em que o botão direito foi apertado.
pub const Alvo = union(enum) { peer: [2]usize, rede: usize, eu };
pub const Menu = struct { alvo: Alvo, x: f32, y: f32 };

/// O que a janela pede ao serviço (o daemon) pelas configurações e pelo botão de energia.
pub const AcaoServico = enum { iniciar, parar, reiniciar, com_sistema, sem_sistema, instalar_unidade, permissao, permitir_dns };

/// O diálogo de entrar em rede ou de criar uma.
pub const Dialogo = struct {
    tipo: enum { entrar, criar, registrar, convite, apelido, enviar_arquivo } = .entrar,
    aba: enum { manual, lobbies } = .manual,
    /// O texto do convite e o QR já montado (só no tipo `convite`).
    convite: [320]u8 = undefined,
    convite_len: usize = 0,
    convite_rede: [96]u8 = @splat(0),
    convite_rede_len: usize = 0,
    convite_senha: [96]u8 = @splat(0),
    convite_senha_ant: [96]u8 = @splat(0),
    convite_senha_ant_len: usize = 0,
    qr: ?larper.qr.Qr = null,
    /// Alvo do diálogo de apelido local ou envio de arquivo.
    alvo_rid: u64 = 0,
    alvo_nome: [64]u8 = @splat(0),
    alvo_nome_len: usize = 0,
    arquivo: [256]u8 = @splat(0),
    nome: [128]u8 = @splat(0),
    senha: [128]u8 = @splat(0),
    /// O termo digitado na aba de lobbies públicos.
    busca_texto: [128]u8 = @splat(0),
    /// O pedido foi, e a janela espera o aviso do daemon (desde quando).
    esperando: bool = false,
    /// O pedido em andamento é uma busca de redes públicas.
    buscando: bool = false,
    /// Já disparou a busca inicial ao abrir a aba de lobbies públicos.
    busca_iniciada: bool = false,
    /// A versão da busca quando ela saiu; o resultado novo incrementa duas vezes.
    busca_versao: u64 = 0,
    /// Ordenação da lista de lobbies públicos: false = mais livres primeiro, true = populares.
    mais_cheios: bool = false,
    /// Rolagem suave da lista de lobbies públicos.
    rol_busca: Rolagem = .{},
    /// Indicador deslizante das abas do diálogo.
    tab_x: f32 = -1,
    tab_w: f32 = 0,
    /// Clique duplo num lobby da lista para entrar direto.
    ultimo_clique_i: ?usize = null,
    ultimo_clique_ms: i64 = 0,
    desde: i64 = 0,
    erro: [160]u8 = undefined,
    erro_len: usize = 0,
    /// O quadro em que abriu: o campo do nome pega o foco nele.
    aberto_em: i64 = 0,

    pub fn falhar(dg: *Dialogo, msg: []const u8) void {
        const n = @min(msg.len, dg.erro.len);
        @memcpy(dg.erro[0..n], msg[0..n]);
        dg.erro_len = n;
        dg.esperando = false;
        dg.buscando = false;
    }
};

/// Uma ação que pede confirmação (sair, expulsar, excluir): o comando para o daemon, com os
/// textos copiados (o modelo pode mudar enquanto ela está aberta).
pub const Confirmacao = struct {
    cmd: []const u8,
    rid: u64 = 0,
    rede_buf: [128]u8 = undefined,
    rede_len: usize = 0,
    texto_buf: [200]u8 = undefined,
    texto_len: usize = 0,
    botao: []const u8,
    aberta_em: i64 = 0,

    fn rede(cf: *const Confirmacao) []const u8 {
        return cf.rede_buf[0..cf.rede_len];
    }
};

/// Um pedido ao daemon sem diálogo esperando por ele: trocar, criar ou importar a identidade
/// (o daemon sai para reiniciar quando dá certo) e exportar o cofre. A resposta chega como
/// aviso, e só o aviso deste pedido conta (`avisoDoPedido`).
pub const Pedido = struct {
    cmd: Tipo,
    desde: i64,
    /// O aviso de sucesso chegou: o daemon vai sair, e `daemonCaiu` sobe o novo.
    confirmado: bool = false,
    /// O cofre, com o caminho absoluto: o arquivo de extras fica ao lado dele.
    arquivo_buf: [1024]u8 = undefined,
    arquivo_len: usize = 0,

    pub const Tipo = enum { trocar_identidade, nova_identidade, importar_identidade, exportar_identidade };

    pub fn arquivo(p: *const Pedido) []const u8 {
        return p.arquivo_buf[0..p.arquivo_len];
    }

    /// O daemon sai sozinho (para reiniciar com a identidade nova) quando o pedido dá certo.
    pub fn reinicia(p: *const Pedido) bool {
        return p.cmd != .exportar_identidade;
    }
};

/// Nada escolhido (`Estado.rede`/`Estado.peer`).
pub const nenhum = std.math.maxInt(usize);

/// Quanto a janela espera a resposta de um pedido antes de desistir.
const prazo_pedido_ms = 25_000;
/// A busca de redes é mais curta: um servidor que não responde não pode prender o diálogo.
const prazo_busca_ms = 10_000;
/// Uma identidade nova passa pelo registro no servidor (até 40 s no daemon).
const prazo_identidade_ms = 60_000;
/// Quantos lobbies o daemon guarda de uma busca (`busca_itens` no larperd): a lista para aí.
const max_lobbies = 256;

const Rolagem = struct {
    pos: f32 = 0,
    alvo: f32 = 0,
    /// A altura do conteúdo no quadro anterior.
    altura: f32 = 0,

    fn atualizar(r: *Rolagem, ctx: *d.Ctx, area: Rect) void {
        r.atualizarCom(ctx, area, null);
    }

    /// `bloqueio`: uma área que trata a roda do mouse por conta própria (o grafo).
    fn atualizarCom(r: *Rolagem, ctx: *d.Ctx, area: Rect, bloqueio: ?Rect) void {
        const na_area = ctx.hovering(area) and (bloqueio == null or !bloqueio.?.contains(ctx.mouse.x, ctx.mouse.y));
        if (na_area and ctx.io.*.MouseWheel != 0 and c.ImGui_IsWindowHovered(0)) r.alvo -= ctx.io.*.MouseWheel * 72;
        r.alvo = std.math.clamp(r.alvo, 0, @max(0, r.altura - area.h));
        r.pos = anim.step(r.pos, r.alvo, 20);
    }

    fn sobra(r: *const Rolagem, area: Rect) bool {
        return r.altura - r.pos > area.h + 1;
    }
};

pub const Estado = struct {
    m: *mo.Modelo,
    prefs: pr.Prefs,
    extras: pr.Extras = .{},
    temas: []const Tema,
    aba: Aba = .redes,
    ligado: bool = true,
    /// O peer escolhido: `m.redes[rede].peers[peer]` (`nenhum`: nada escolhido). O main acha
    /// de novo pelo RID a cada modelo, e zera se ele saiu.
    rede: usize = nenhum,
    peer: usize = nenhum,
    /// No compacto, a folha do peer escolhido está aberta.
    folha: bool = false,
    /// As redes recolhidas, pelo índice no modelo (o main remapeia por nome a cada modelo).
    fechada: [pr.max_redes]bool = @splat(false),
    busca: [64]u8 = @splat(0),
    rol_redes: Rolagem = .{},
    rol_atividade: Rolagem = .{},
    rol_ajustes: Rolagem = .{},
    /// A entrada da página (de 0 a 1) depois de trocar de aba.
    entra: f32 = 1,
    /// O layout do quadro anterior e a entrada do atual, depois de trocar (de 0 a 1).
    compacto_antes: ?bool = null,
    troca_layout: f32 = 1,
    /// O indicador das abas (-1: ainda não desenhado).
    ind_x: f32 = -1,
    ind_w: f32 = 0,
    aviso: [256]u8 = undefined,
    aviso_len: usize = 0,
    aviso_ate: i64 = 0,
    /// O serviço: se o binário está ao lado da janela, se a unidade do systemd está instalada
    /// e habilitada (o main preenche).
    servico_existe: bool = false,
    tem_unidade: bool = false,
    com_sistema: bool = false,
    /// O grafo de forças da aba Atividade (posição, zoom e arrasto sobrevivem aos quadros).
    grafo: grafo.Estado = .{},
    /// O menu do botão direito, se aberto, e quando abriu (o clique que abre não fecha).
    menu: ?Menu = null,
    menu_desde: i64 = 0,
    /// Arrastando o cabeçalho de uma rede para mudar a ordem: qual, de onde, e se já
    /// passou de um clique.
    arrasto: ?usize = null,
    arrasto_y0: f32 = 0,
    arrastando: bool = false,
    /// O meio do cabeçalho de cada rede no quadro anterior, para saber quando trocar.
    grupo_y: [pr.max_redes]f32 = @splat(0),
    dialogo: ?Dialogo = null,
    confirmacao: ?Confirmacao = null,
    /// O pedido de identidade ou de cofre em andamento (ver `Pedido`).
    pedido: ?Pedido = null,
    /// O número do último aviso do daemon já visto (null: ainda nenhum modelo real, ou um
    /// daemon novo, que conta do zero).
    aviso_visto: ?u64 = null,
    /// Para gravar o arquivo de extras ao lado do cofre (o main liga).
    io: ?std.Io = null,
    /// Manda um comando ao daemon (o main liga); falso se ele não estiver rodando.
    comando: ?*const fn (ctx: ?*anyopaque, cmd: larper.ipc.Comando) bool = null,
    comando_ctx: ?*anyopaque = null,
    /// Inicia, para ou reinicia o serviço (com `comando_ctx`). Devolve o que deu errado (o
    /// texto para o balão), ou null.
    acao_servico: ?*const fn (ctx: ?*anyopaque, a: AcaoServico) ?[]const u8 = null,
    /// Bandeja do sistema ativa e ação para mandar a janela para segundo plano.
    tem_bandeja: bool = false,
    ocultar: ?*const fn () void = null,
    /// Abre o seletor de arquivos do sistema para mandar um arquivo a `rid` (o main liga).
    /// Falso se não deu para abrir: a janela pede o caminho.
    escolher_arquivo: ?*const fn (rid: u64) bool = null,
    /// Abre a pasta dos arquivos recebidos no gerenciador de arquivos (o main liga).
    abrir_pasta: ?*const fn (caminho: []const u8) bool = null,
    /// As linhas de peer desenhadas no último quadro: onde um arquivo solto cai.
    alvos: [96]AlvoArq = undefined,
    n_alvos: usize = 0,
    /// Um arquivo sendo arrastado por cima da janela, e onde (o main conta).
    arrasto_arq: bool = false,
    arrasto_x: f32 = 0,
    arrasto_y: f32 = 0,
    /// Os cartões das transferências escondidos (o chip da barra de baixo os traz de volta).
    dock_oculto: bool = false,
    /// Modo de foto para a documentação: sem o selo "Dados de exemplo" na barra de baixo.
    sem_selo_exemplo: bool = false,
    /// Mini-HUD compacto de jogo (sempre no topo) e callback de redimensionamento, que diz se
    /// o sistema deixou a janela ficar no topo.
    hud: bool = false,
    definir_hud: ?*const fn (ativo: bool) bool = null,
    rol_hud: Rolagem = .{},
    /// Foco na caixa de busca disparado por Ctrl+F.
    focar_busca: bool = false,
    /// Lê as últimas linhas de `larperd.log` para o visualizador de diagnóstico.
    ler_log: ?*const fn (ctx: ?*anyopaque, out: []u8) []const u8 = null,
    /// Ping contínuo (`ping -t`) para o peer selecionado.
    ping_cont_rid: u64 = 0,
    ping_cont_ultimo_ms: i64 = 0,
    ping_cont_enviados: u32 = 0,
    ping_cont_min: f32 = 0,
    ping_cont_max: f32 = 0,
    ping_cont_soma: f32 = 0,
    ping_cont_amostras: u32 = 0,
    /// Campos de configuração: escudo, nova identidade, backup cifrado e visualizador de log.
    escudo_portas: [128]u8 = @splat(0),
    /// As portas do escudo como o daemon contou por último: quando mudam (aplicadas, ou um
    /// daemon novo), o campo acompanha.
    escudo_visto: [128]u8 = undefined,
    escudo_visto_len: ?usize = null,
    nova_id_nome: [64]u8 = @splat(0),
    backup_arq: [256]u8 = @splat(0),
    backup_senha: [128]u8 = @splat(0),
    ver_log: bool = false,
    log_buf: [6144]u8 = undefined,
    log_len: usize = 0,
    log_ms: i64 = 0,
};

pub fn desenha(s: *Estado, ctx: *d.Ctx) void {
    const dl = ctx.dl;
    // O terminal escreve tudo em mono, inclusive os componentes do kit.
    if (pc.temaMono(ctx.th)) ctx.ui = ctx.mono;
    // O fundo é a limpeza da janela, com o alfa do tema: o vidro deixa ver o que está atrás.
    if (ctx.th.layout) |root| for (root.children) |*n| for (n.children) |*ch| {
        if (lk.backdrop.isBackdrop(ch.name)) lk.backdrop.draw(ctx, ch, ctx.win);
    };
    if (!s.prefs.avancado and s.aba == .atividade) s.aba = .redes;
    // Os avisos do daemon já passaram por `processarDaemon` (o main chama a cada estado).
    atalhos(s, ctx);
    s.n_alvos = 0;
    if (s.hud) {
        const dk = anim.to(anim.id("dialogo", 0), if (s.dialogo != null or s.confirmacao != null) 1 else 0, 16);
        c.ImGui_BeginDisabled(s.menu != null or s.dialogo != null or s.confirmacao != null);
        layoutHud(s, ctx);
        c.ImGui_EndDisabled();
        if (s.menu != null or dk > 0.01) camada(s, ctx, 0, dk);
        desenhaAviso(s, ctx);
        if (pc.temaMono(ctx.th)) varredura(ctx);
        return;
    }
    const compacto = ctx.win.w < 860 or ctx.win.w < ctx.win.h * 0.9;
    if (!compacto or s.aba != .redes) s.folha = false;
    const folha = anim.to(anim.id("folha", 0), if (s.folha) 1 else 0, 15);
    // Trocou de layout (a janela passou do ponto): o novo aparece num esmaecer rápido.
    if (s.compacto_antes) |antes| if (antes != compacto) {
        s.troca_layout = 0;
        s.menu = null;
    };
    s.compacto_antes = compacto;
    s.troca_layout = anim.step(s.troca_layout, 1, 10);
    const start = dl.*.VtxBuffer.Size;
    const dk = anim.to(anim.id("dialogo", 0), if (s.dialogo != null or s.confirmacao != null) 1 else 0, 16);
    // Com a folha, um menu ou o diálogo aberto, o resto da tela não responde ao mouse.
    c.ImGui_BeginDisabled(folha > 0.01 or s.menu != null or s.dialogo != null or s.confirmacao != null);
    if (compacto) layoutCompacto(s, ctx) else layoutLargo(s, ctx);
    c.ImGui_EndDisabled();
    if (s.troca_layout < 1) d.transformVerts(dl, start, d.v(ctx.win.w / 2, ctx.win.h / 2), 0.985 + 0.015 * s.troca_layout, 0, s.troca_layout);
    dockTransferencias(s, ctx, compacto);
    if (s.arrasto_arq) faixaArrasto(s, ctx);
    if (folha > 0.01 or s.menu != null or dk > 0.01) camada(s, ctx, folha, dk);
    desenhaAviso(s, ctx);
    if (pc.temaMono(ctx.th)) varredura(ctx);
}

/// O que fica por cima de tudo (a folha do peer, o menu e o diálogo) vai numa janela do ImGui
/// própria, acima da principal, e o mouse só acha os botões dela. Na mesma janela, um botão
/// atrás, mesmo desativado, pegaria o mouse antes do de cima.
fn camada(s: *Estado, ctx: *d.Ctx, folha: f32, dk: f32) void {
    c.ImGui_SetNextWindowPos(.{ .x = 0, .y = 0 }, 0);
    c.ImGui_SetNextWindowSize(ctx.io.*.DisplaySize, 0);
    c.ImGui_PushStyleVarImVec2(c.ImGuiStyleVar_WindowPadding, .{ .x = 0, .y = 0 });
    c.ImGui_PushStyleVar(c.ImGuiStyleVar_WindowBorderSize, 0);
    _ = c.ImGui_Begin("##camada", null, c.ImGuiWindowFlags_NoDecoration | c.ImGuiWindowFlags_NoBackground | c.ImGuiWindowFlags_NoMove | c.ImGuiWindowFlags_NoSavedSettings | c.ImGuiWindowFlags_NoScrollWithMouse);
    c.ImGui_PopStyleVarEx(2);
    const antes_dl = ctx.dl;
    const antes_fg = ctx.fg;
    ctx.dl = c.ImGui_GetWindowDrawList();
    ctx.fg = ctx.dl;
    defer {
        ctx.dl = antes_dl;
        ctx.fg = antes_fg;
        c.ImGui_End();
    }
    if (folha > 0.01) folhaPeer(s, ctx, folha);
    if (s.menu) |m| menuContexto(s, ctx, m);
    if (dk > 0.01) {
        if (s.confirmacao != null) {
            dialogoConfirmar(s, ctx, dk);
        } else if (s.dialogo) |*dg| {
            if (dg.tipo == .convite)
                dialogoConvite(s, ctx, dg, dk)
            else if (dg.tipo == .apelido)
                dialogoApelido(s, ctx, dg, dk)
            else if (dg.tipo == .enviar_arquivo)
                dialogoArquivo(s, ctx, dg, dk)
            else
                dialogoEntrar(s, ctx, dk);
        }
    }
}

// --- Atalhos e Mini-HUD de jogo -----------------------------------------------------------

fn alternarHud(s: *Estado, ctx: *d.Ctx) void {
    s.hud = !s.hud;
    s.folha = false;
    s.menu = null;
    const fn_hud = s.definir_hud orelse return;
    // Sem "sempre no topo" (o Wayland não tem como pedir), a janela encolhe, mas a tela conta.
    if (!fn_hud(s.hud) and s.hud)
        avisar(s, ctx, tr("Mini-HUD sem \"sempre no topo\": este sistema não deixa (no Wayland, use uma regra do compositor)", "Mini-HUD without \"always on top\": not allowed here (on Wayland, use a compositor rule)"));
}

/// O peer escolhido, se ainda está no modelo.
fn selecionado(s: *const Estado) ?struct { rede: *const mo.Rede, peer: *const mo.Peer } {
    if (s.rede >= s.m.redes.len or s.peer >= s.m.redes[s.rede].peers.len) return null;
    return .{ .rede = &s.m.redes[s.rede], .peer = &s.m.redes[s.rede].peers[s.peer] };
}

fn mudarAba(s: *Estado, ctx: *d.Ctx, alvo: Aba) void {
    if (s.hud) alternarHud(s, ctx);
    if (s.aba != alvo) {
        s.aba = alvo;
        s.entra = 0;
    }
}

fn atalhos(s: *Estado, ctx: *d.Ctx) void {
    // Com um diálogo, um menu ou a folha por cima, ou com o foco num campo de texto, as teclas
    // são deles.
    if (s.dialogo != null or s.confirmacao != null or s.menu != null or s.folha) return;
    if (!ctx.io.*.KeyCtrl or ctx.io.*.WantTextInput) return;
    // Sem repetição: segurar Ctrl+P não manda um ping por quadro.
    const tecla = struct {
        fn f(k: c.ImGuiKey) bool {
            return c.ImGui_IsKeyPressedEx(k, false);
        }
    }.f;
    if (tecla(c.ImGuiKey_M)) {
        alternarHud(s, ctx);
    } else if (tecla(c.ImGuiKey_H)) {
        if (s.tem_bandeja and s.ocultar != null) s.ocultar.?();
    } else if (tecla(c.ImGuiKey_1)) {
        mudarAba(s, ctx, .redes);
    } else if (tecla(c.ImGuiKey_2)) {
        mudarAba(s, ctx, if (s.prefs.avancado) .atividade else .ajustes);
    } else if (tecla(c.ImGuiKey_3)) {
        mudarAba(s, ctx, .ajustes);
    } else if (tecla(c.ImGuiKey_F)) {
        mudarAba(s, ctx, .redes);
        s.focar_busca = true;
    } else if (tecla(c.ImGuiKey_J)) {
        s.dialogo = .{ .tipo = .entrar, .aba = .manual, .aberto_em = ctx.now_ms };
    } else if (tecla(c.ImGuiKey_N)) {
        s.dialogo = .{ .tipo = .criar, .aberto_em = ctx.now_ms };
    } else if (tecla(c.ImGuiKey_C)) {
        if (selecionado(s)) |e| copiar(s, ctx, e.peer.ip);
    } else if (tecla(c.ImGuiKey_P)) {
        if (selecionado(s)) |e| pingar(s, ctx, e.rede.nome, e.peer.rid);
    }
}

/// Modo compacto flutuante de jogo: mostra apenas amigos favoritados, peers conectados e
/// servidores LAN detectados, com ping ao vivo e cópia de IP/porta em 1 clique.
fn layoutHud(s: *Estado, ctx: *d.Ctx) void {
    const dl = ctx.dl;
    const w = ctx.win.w;
    const h = ctx.win.h;
    const cab: Rect = .{ .x = 0, .y = 0, .w = w, .h = 42 };
    d.rect(dl, cab, ctx.col(.sidebar).alpha(0.92), 0);
    d.line(dl, 0, cab.bottom() - 0.5, w, cab.bottom() - 0.5, ctx.col(.border), 1);

    _, const st_cor = estadoConexao(s, ctx);
    pc.logo(ctx, dl, 10, 10, 22);
    d.circle(dl, 38, 21, 3.5, st_cor);
    const ip = if (s.m.eu.ip.len > 0) s.m.eu.ip else "HUD";
    const ip_r: Rect = .{ .x = 46, .y = 8, .w = @max(60, w - 130), .h = 26 };
    const hip = d.hit(ctx, lk.id("hud-ip", 0), ip_r);
    _ = d.textClipped(dl, fm(ctx, .medium), 12.5, ip_r.x, d.centerY(ip_r, 12.5), if (hip.hovered) ctx.col(.accent) else ctx.col(.text), ip, ip_r.w);
    if (hip.clicked and s.m.eu.ip.len > 0) copiar(s, ctx, s.m.eu.ip);
    if (s.m.eu.ip.len > 0) d.tip(ctx, ip_r, tr("Clique para copiar seu IP", "Click to copy your IP"), hip.hovered);

    var bx = w - 36;
    if (pc.botaoIcone(ctx, dl, lk.id("hud-expandir", 0), .{ .x = bx, .y = 7, .w = 28, .h = 28 }, ic.expandir, tr("Sair do Mini-HUD (Ctrl+M)", "Exit Mini-HUD (Ctrl+M)"))) {
        alternarHud(s, ctx);
    }
    if (s.tem_bandeja and s.ocultar != null) {
        bx -= 34;
        if (pc.botaoIcone(ctx, dl, lk.id("hud-bandeja", 0), .{ .x = bx, .y = 7, .w = 28, .h = 28 }, ic.minimizar, tr("Segundo plano (Ctrl+H)", "Hide to background (Ctrl+H)"))) {
            s.ocultar.?();
        }
    }

    const rod: Rect = .{ .x = 0, .y = h - 24, .w = w, .h = 24 };
    d.rect(dl, rod, ctx.col(.sidebar).alpha(0.92), 0);
    d.line(dl, 0, rod.y + 0.5, w, rod.y + 0.5, ctx.col(.border), 1);
    const cnt = s.m.contar();
    var rb: [80]u8 = undefined;
    const rtxt = if (transferenciaAtiva(s.m)) |t|
        lk.i18n.fmt(&rb, "{s} {s} ({d}%)", "{s} {s} ({d}%)", .{ if (t.recebendo) "↓" else "↑", t.nome, @as(u32, @intFromFloat(t.fracao() * 100)) })
    else
        lk.i18n.fmt(&rb, "{d} diretos · {d} relay · Ctrl+M", "{d} direct · {d} relay · Ctrl+M", .{ cnt.diretas, cnt.relay });
    _ = d.textClipped(dl, f(ctx, .regular), 11, 10, d.centerY(rod, 11), ctx.col(.muted), rtxt, w - 20);

    // Coleta favoritos + conectados + servidores LAN (deduplicado por RID).
    const ItemHud = struct { ri: usize, pi: usize, fav: bool };
    var itens: [64]ItemHud = undefined;
    var ni: usize = 0;
    var rids: [64]u64 = undefined;
    for (0..2) |passada| {
        for (s.m.redes, 0..) |r, ri| {
            for (r.peers, 0..) |p, pi| {
                if (ni >= itens.len) break;
                const fav = s.extras.favorito(p.rid);
                const conectado = p.rota == .direta or p.rota == .relay;
                const tem_lan = p.lan_porta > 0;
                if (!fav and !conectado and !tem_lan) continue;
                if ((passada == 0) != fav) continue;
                if (p.rid != 0 and std.mem.findScalar(u64, rids[0..ni], p.rid) != null) continue;
                rids[ni] = p.rid;
                itens[ni] = .{ .ri = ri, .pi = pi, .fav = fav };
                ni += 1;
            }
        }
    }

    const corpo: Rect = .{ .x = 6, .y = cab.bottom() + 4, .w = w - 12, .h = rod.y - cab.bottom() - 8 };
    s.rol_hud.atualizar(ctx, corpo);
    c.ImGui_PushClipRect(d.v(corpo.x, corpo.y), d.v(corpo.right(), corpo.bottom()), true);
    defer c.ImGui_PopClipRect();

    if (ni == 0) {
        const msg = tr("Nenhum favorito ou túnel ativo", "No favorites or active tunnels");
        const tw = d.width(f(ctx, .medium), 12.5, msg);
        d.text(dl, f(ctx, .medium), 12.5, corpo.x + (corpo.w - tw) / 2, corpo.y + corpo.h / 2 - 8, ctx.col(.faint), msg);
        s.rol_hud.altura = 0;
        return;
    }

    var y = corpo.y - s.rol_hud.pos;
    for (itens[0..ni], 0..) |it, idx| {
        const p = &s.m.redes[it.ri].peers[it.pi];
        const tem_lan = p.lan_porta > 0;
        const lh: f32 = if (tem_lan) 56 else 40;
        const row: Rect = .{ .x = corpo.x, .y = y, .w = corpo.w, .h = lh };
        if (row.bottom() >= corpo.y - 4 and row.y <= corpo.bottom() + 4) {
            const hrow = d.hit(ctx, lk.id("hud-row", idx), row);
            if (hrow.hovered) d.rect(dl, row, ctx.col(.hover).alpha(1.4), pc.raio(ctx, 8));
            if (hrow.clicked) {
                if (tem_lan) {
                    var ab: [64]u8 = undefined;
                    copiar(s, ctx, std.fmt.bufPrint(&ab, "{s}:{d}", .{ p.ip, p.lan_porta }) catch p.ip);
                } else {
                    copiar(s, ctx, p.ip);
                }
            }
            if (hrow.right) abrirMenu(s, ctx, .{ .peer = .{ it.ri, it.pi } });
            const nome = s.extras.apelido(p.rid) orelse p.nome;
            d.circle(dl, row.x + 12, row.y + 18, 4, pc.corRota(ctx, p.rota));
            var nx = row.x + 22;
            if (it.fav) {
                pc.icone(dl, ic.estrela, 9.5, nx + 4, row.y + 18, ctx.col(.idle));
                nx += 14;
            }
            var pb: [16]u8 = undefined;
            const ping_t: []const u8 = if (p.rota == .direta or p.rota == .relay)
                std.fmt.bufPrint(&pb, "{d:.0} ms", .{p.ping}) catch ""
            else if (p.rota == .online)
                "—"
            else
                "off";
            const pw = d.width(fm(ctx, .medium), 11.5, ping_t);
            d.text(dl, fm(ctx, .medium), 11.5, row.right() - 8 - pw, row.y + 11, pc.corPing(ctx, p), ping_t);
            _ = d.textClipped(dl, f(ctx, .medium), 13, nx, row.y + 10, if (p.rota == .offline) ctx.col(.muted) else ctx.col(.text), nome, @max(40, row.right() - nx - pw - 14));
            if (tem_lan) {
                var lb: [64]u8 = undefined;
                const lt = std.fmt.bufPrint(&lb, "{s} · {s}:{d}", .{ p.lan_jogo, p.ip, p.lan_porta }) catch p.ip;
                pc.icone(dl, ic.jogo, 9.5, row.x + 26, row.y + 40, ctx.col(.accent));
                _ = d.textClipped(dl, fm(ctx, .medium), 11, row.x + 36, row.y + 33, ctx.col(.accent), lt, row.w - 44);
            }
        }
        y += lh + 4;
    }
    s.rol_hud.altura = y + s.rol_hud.pos - corpo.y;
}

// --- Layouts ----------------------------------------------------------------------------

fn layoutLargo(s: *Estado, ctx: *d.Ctx) void {
    const dl = ctx.dl;
    const w = ctx.win.w;
    const h = ctx.win.h;
    const cab: Rect = .{ .x = 0, .y = 0, .w = w, .h = 64 };
    d.line(dl, 0, cab.bottom() - 0.5, w, cab.bottom() - 0.5, ctx.col(.border), 1);
    pc.logo(ctx, dl, 22, 17, 30);
    const marca = "larperRadmin";
    d.text(dl, f(ctx, .bold), 15.5, 62, d.centerY(cab, 15.5), ctx.col(.text), marca);
    abas(s, ctx, .{ .x = 62 + d.width(f(ctx, .bold), 15.5, marca) + 36, .y = 14, .w = 0, .h = 36 }, false);
    euCabecalho(s, ctx, cab);

    const rod: Rect = .{ .x = 0, .y = h - 30, .w = w, .h = 30 };
    rodape(s, ctx, rod, false);
    pagina(s, ctx, .{ .x = 24, .y = cab.bottom() + 18, .w = w - 48, .h = rod.y - cab.bottom() - 36 }, false);
}

fn layoutCompacto(s: *Estado, ctx: *d.Ctx) void {
    const w = ctx.win.w;
    const h = ctx.win.h;
    const cab: Rect = .{ .x = 0, .y = 0, .w = w, .h = 78 };
    euCompacto(s, ctx, cab);
    const ab: Rect = .{ .x = 14, .y = cab.bottom(), .w = w - 28, .h = 40 };
    abas(s, ctx, ab, true);
    const rod: Rect = .{ .x = 0, .y = h - 28, .w = w, .h = 28 };
    rodape(s, ctx, rod, true);
    pagina(s, ctx, .{ .x = 10, .y = ab.bottom() + 12, .w = w - 20, .h = rod.y - ab.bottom() - 18 }, true);
}

/// A página da aba atual. Depois de trocar de aba, ela entra subindo e aparecendo.
fn pagina(s: *Estado, ctx: *d.Ctx, area: Rect, compacto: bool) void {
    const dl = ctx.dl;
    s.entra = anim.step(s.entra, 1, 11);
    const start = dl.*.VtxBuffer.Size;
    switch (s.aba) {
        .redes => paginaRedes(s, ctx, area, compacto),
        .atividade => paginaAtividade(s, ctx, area, compacto),
        .ajustes => paginaAjustes(s, ctx, area, compacto),
    }
    if (s.entra < 1) d.transformVerts(dl, start, d.v(area.x + area.w / 2, area.y), 1, (1 - s.entra) * 16, s.entra);
}

// --- Abas, cabeçalho e rodapé -------------------------------------------------------------

const ItemAba = struct { aba: Aba, icone: []const u8, nome: []const u8 };

/// As abas numa trilha, com o realce deslizando até a ativa. `encher`: ocupam a largura
/// toda (no compacto); sem espaço, só os ícones.
fn abas(s: *Estado, ctx: *d.Ctx, r: Rect, encher: bool) void {
    const dl = ctx.dl;
    var itens: [3]ItemAba = undefined;
    var n: usize = 0;
    itens[n] = .{ .aba = .redes, .icone = ic.rede, .nome = tr("Redes", "Networks") };
    n += 1;
    if (s.prefs.avancado) {
        itens[n] = .{ .aba = .atividade, .icone = ic.historico, .nome = tr("Atividade", "Activity") };
        n += 1;
    }
    itens[n] = .{ .aba = .ajustes, .icone = ic.engrenagem, .nome = tr("Configurações", "Settings") };
    n += 1;
    const nf: f32 = @floatFromInt(n);
    const so_icone = encher and (r.w - 8) / nf < 118;

    var ws: [3]f32 = undefined;
    var total: f32 = 0;
    for (itens[0..n], ws[0..n]) |it, *wi| {
        wi.* = if (encher) (r.w - 8) / nf else d.width(f(ctx, .semibold), 13.5, it.nome) + 52;
        total += wi.*;
    }
    const trilha: Rect = .{ .x = r.x, .y = r.y, .w = if (encher) r.w else total + 8, .h = r.h };
    d.rect(dl, trilha, ctx.col(.elevated).alpha(0.75), pc.raio(ctx, r.h / 2));
    d.border(dl, trilha, ctx.col(.border), pc.raio(ctx, r.h / 2), 1);

    var x = trilha.x + 4;
    var ax = x;
    var aw = ws[0];
    for (itens[0..n], ws[0..n]) |it, wi| {
        if (it.aba == s.aba) {
            ax = x;
            aw = wi;
        }
        x += wi;
    }
    if (s.ind_x < 0) {
        s.ind_x = ax;
        s.ind_w = aw;
    }
    s.ind_x = anim.step(s.ind_x, ax, 17);
    s.ind_w = anim.step(s.ind_w, aw, 17);
    const ind: Rect = .{ .x = s.ind_x, .y = trilha.y + 4, .w = s.ind_w, .h = trilha.h - 8 };
    d.shadow(dl, ind, pc.raio(ctx, ind.h / 2), 8, ctx.col(.shadow).alpha(0.3));
    d.rect(dl, ind, ctx.col(.surface), pc.raio(ctx, ind.h / 2));
    d.border(dl, ind, ctx.col(.border).mix(ctx.col(.accent), 0.25), pc.raio(ctx, ind.h / 2), 1);

    x = trilha.x + 4;
    for (itens[0..n], ws[0..n]) |it, wi| {
        const cel: Rect = .{ .x = x, .y = trilha.y + 4, .w = wi, .h = trilha.h - 8 };
        const key = @backingInt(it.aba);
        const h = d.hit(ctx, lk.id("aba", key), cel);
        if (h.clicked and s.aba != it.aba) {
            s.aba = it.aba;
            s.entra = 0;
        }
        const on = anim.to(anim.id("aba-on", key), if (s.aba == it.aba) 1 else 0, 16);
        const hk = anim.to(anim.id("aba-h", key), if (h.hovered) 1 else 0, 18);
        const cor = ctx.col(.muted).mix(ctx.col(.text), @max(on, hk * 0.7));
        const icor = ctx.col(.faint).mix(ctx.col(.text), hk * 0.6).mix(ctx.col(.accent), on);
        if (so_icone) {
            pc.icone(dl, it.icone, 14, cel.x + cel.w / 2, cel.y + cel.h / 2, icor);
            d.tip(ctx, cel, it.nome, h.hovered);
        } else {
            const tw = d.width(f(ctx, .semibold), 13.5, it.nome);
            const gx = cel.x + (cel.w - tw - 22) / 2;
            pc.icone(dl, it.icone, 12.5, gx + 7, cel.y + cel.h / 2, icor);
            d.text(dl, f(ctx, .semibold), 13.5, gx + 22, d.centerY(cel, 13.5), cor, it.nome);
        }
        x += wi;
    }
}

/// Este computador, à direita do cabeçalho largo: nome, IP (copiável) e o botão de ligar.
fn euCabecalho(s: *Estado, ctx: *d.Ctx, cab: Rect) void {
    const dl = ctx.dl;
    const eu = &s.m.eu;
    const nome = if (eu.nome.len > 0) eu.nome else tr("Este computador", "This computer");
    const ip = if (eu.ip.len > 0) eu.ip else "—";
    const cx = cab.right() - 24 - 18;
    botaoEnergia(s, ctx, dl, cx, cab.y + cab.h / 2, 18);
    var dir_x = cx - 18 - 16;
    if (s.tem_bandeja and s.ocultar != null) {
        const mb: Rect = .{ .x = cx - 18 - 10 - 34, .y = cab.y + (cab.h - 34) / 2, .w = 34, .h = 34 };
        if (pc.botaoIcone(ctx, dl, lk.id("segundo-plano", 0), mb, ic.minimizar, tr("Segundo plano (Ctrl+H)", "Hide to background (Ctrl+H)"))) {
            s.ocultar.?();
        }
        dir_x = mb.x - 8;
    }
    {
        const hb: Rect = .{ .x = dir_x - 34, .y = cab.y + (cab.h - 34) / 2, .w = 34, .h = 34 };
        if (pc.botaoIcone(ctx, dl, lk.id("mini-hud", 0), hb, ic.comprimir, tr("Mini-HUD de jogo (Ctrl+M)", "Game Mini-HUD (Ctrl+M)"))) {
            alternarHud(s, ctx);
        }
        dir_x = hb.x - 14;
    }
    const nw = d.width(f(ctx, .semibold), 13.5, nome);
    const iw = d.width(fm(ctx, .regular), 12, ip) + 20;
    const tw = @max(nw, iw);
    const tx = dir_x - tw;
    const ax = tx - 12 - 15;
    _, const st_cor = estadoConexao(s, ctx);
    pc.avatar(ctx, dl, ax, cab.y + cab.h / 2, 15, nome, eu.ip.len == 0);
    pc.pontoStatus(dl, ax + 11, cab.y + cab.h / 2 + 11, 3.8, st_cor, ctx.col(.bg));
    d.text(dl, f(ctx, .semibold), 13.5, tx, cab.y + 15, ctx.col(.text), nome);
    d.text(dl, fm(ctx, .regular), 12, tx, cab.y + 34, ctx.col(.muted), ip);
    if (eu.ip.len > 0) copiavel(s, ctx, dl, .{ .x = tx + iw - 20, .y = cab.y + 31, .w = 20, .h = 20 }, eu.ip, lk.id("copiar-eu", 0));
    if (d.hit(ctx, lk.id("eu", 0), .{ .x = ax - 16, .y = cab.y + 8, .w = tx + tw - ax + 16, .h = cab.h - 16 }).right) abrirMenu(s, ctx, .eu);
}

/// Este computador no alto do compacto, com mais espaço: o lugar da janela do Radmin.
fn euCompacto(s: *Estado, ctx: *d.Ctx, r: Rect) void {
    const dl = ctx.dl;
    const eu = &s.m.eu;
    const nome = if (eu.nome.len > 0) eu.nome else tr("Este computador", "This computer");
    const ip = if (eu.ip.len > 0) eu.ip else "—";
    const cy = r.y + r.h / 2;
    _, const st_cor = estadoConexao(s, ctx);
    pc.avatar(ctx, dl, 18 + 21, cy, 21, nome, eu.ip.len == 0);
    pc.pontoStatus(dl, 18 + 21 + 15, cy + 15, 4.5, st_cor, ctx.col(.bg));
    const tx: f32 = 72;
    const tem_min = s.tem_bandeja and s.ocultar != null;
    const dir_pad: f32 = if (tem_min) 154 else 112;
    _ = d.textClipped(dl, f(ctx, .semibold), 15, tx, cy - 20, ctx.col(.text), nome, r.w - tx - dir_pad);
    d.text(dl, fm(ctx, .regular), 12.5, tx, cy + 2, ctx.col(.muted), ip);
    const iw = d.width(fm(ctx, .regular), 12.5, ip);
    if (eu.ip.len > 0) copiavel(s, ctx, dl, .{ .x = tx + iw + 4, .y = cy, .w = 20, .h = 20 }, eu.ip, lk.id("copiar-eu", 0));
    const ex = r.right() - 18 - 19;
    var bx_c = ex - 19 - 10 - 34;
    if (tem_min) {
        const mb: Rect = .{ .x = bx_c, .y = cy - 17, .w = 34, .h = 34 };
        if (pc.botaoIcone(ctx, dl, lk.id("segundo-plano", 0), mb, ic.minimizar, tr("Segundo plano (Ctrl+H)", "Hide to background (Ctrl+H)"))) {
            s.ocultar.?();
        }
        bx_c -= 40;
    }
    {
        const hb: Rect = .{ .x = bx_c, .y = cy - 17, .w = 34, .h = 34 };
        if (pc.botaoIcone(ctx, dl, lk.id("mini-hud", 0), hb, ic.comprimir, tr("Mini-HUD de jogo (Ctrl+M)", "Game Mini-HUD (Ctrl+M)"))) {
            alternarHud(s, ctx);
        }
    }
    botaoEnergia(s, ctx, dl, ex, cy, 19);
    if (d.hit(ctx, lk.id("eu", 0), .{ .x = 14, .y = r.y + 10, .w = r.w - dir_pad - 14, .h = r.h - 20 }).right) abrirMenu(s, ctx, .eu);
}

fn botaoEnergia(s: *Estado, ctx: *d.Ctx, dl: *c.ImDrawList, cx: f32, cy: f32, r: f32) void {
    const rr: Rect = .{ .x = cx - r, .y = cy - r, .w = 2 * r, .h = 2 * r };
    const h = d.hit(ctx, lk.id("energia", 0), rr);
    // Ligado: a sessão com o servidor está de pé ou tentando ficar.
    s.ligado = switch (s.m.conexao) {
        .exemplo => s.ligado,
        .online, .conectando, .espera => true,
        .sem_daemon, .sem_identidade, .parado, .desligado => false,
    };
    if (h.clicked) switch (s.m.conexao) {
        .exemplo => s.ligado = !s.ligado,
        .sem_daemon => pedirServico(s, ctx, .iniciar),
        .sem_identidade => s.dialogo = .{ .tipo = .registrar, .aberto_em = ctx.now_ms },
        .desligado, .parado => mandar(s, ctx, "ligar"),
        .online, .conectando, .espera => mandar(s, ctx, "desligar"),
    };
    const k = anim.to(anim.id("energia", 0), if (s.ligado) 1 else 0, 12);
    const hk = anim.to(anim.id("energia-h", 0), if (h.hovered) 1 else 0, 18);
    const cor = ctx.col(.faint).mix(ctx.col(.online), k);
    d.circle(dl, cx, cy, r, cor.alpha(0.12 + 0.1 * hk));
    c.ImDrawList_AddCircleEx(dl, d.v(cx, cy), r - 0.5, cor.alpha(0.35 + 0.35 * hk).u(), 0, 1.5, 0);
    pc.icone(dl, ic.energia, r * 0.78, cx, cy, cor);
    d.tip(ctx, rr, if (s.ligado) tr("Desconectar", "Disconnect") else tr("Conectar", "Connect"), h.hovered);
}

/// Um ícone de copiar que leva `texto` para a área de transferência.
fn copiavel(s: *Estado, ctx: *d.Ctx, dl: *c.ImDrawList, r: Rect, texto: []const u8, id: usize) void {
    const h = d.hit(ctx, id, r);
    const k = anim.to(anim.id("copiar", id), if (h.hovered) 1 else 0, 18);
    if (k > 0.01) d.rect(dl, r, ctx.col(.hover).alpha(k * 2), pc.raio(ctx, 6));
    pc.icone(dl, ic.copiar, 10.5, r.x + r.w / 2, r.y + r.h / 2, ctx.col(.faint).mix(ctx.col(.text), k));
    d.tip(ctx, r, tr("Copiar", "Copy"), h.hovered);
    if (h.clicked) copiar(s, ctx, texto);
}

fn rodape(s: *Estado, ctx: *d.Ctx, r: Rect, compacto: bool) void {
    const dl = ctx.dl;
    d.rect(dl, r, ctx.col(.sidebar).alpha(0.9), 0);
    d.line(dl, 0, r.y + 0.5, r.w, r.y + 0.5, ctx.col(.border), 1);
    const cy = r.y + r.h / 2;
    var x = r.x + 16;
    const st, const st_cor = estadoConexao(s, ctx);
    d.circle(dl, x + 3.5, cy, 3.5, st_cor);
    x += 14;
    d.text(dl, f(ctx, .medium), 12, x, d.centerY(r, 12), ctx.col(.text), st);
    x += d.width(f(ctx, .medium), 12, st) + 10;
    var b: [48]u8 = undefined;
    if (s.ligado and !compacto and s.m.eu.servidor_ms > 0) {
        const t = lk.i18n.fmt(&b, "{d:.0} ms até o servidor", "{d:.0} ms to the server", .{s.m.eu.servidor_ms});
        d.text(dl, f(ctx, .regular), 12, x, d.centerY(r, 12), ctx.col(.faint), t);
        x += d.width(f(ctx, .regular), 12, t) + 14;
    }
    if (std.mem.eql(u8, s.m.rede_virtual, "sem_permissao") or std.mem.eql(u8, s.m.rede_virtual, "indisponivel")) {
        const sem_perm = s.m.rede_virtual[0] == 's';
        const t = tr("Rede virtual desligada", "Virtual network off");
        const cw = d.width(f(ctx, .semibold), 11, t) + 30;
        const chip: Rect = .{ .x = x, .y = cy - 9, .w = cw, .h = 18 };
        d.rect(dl, chip, ctx.col(.idle).alpha(0.13), pc.raio(ctx, 9));
        pc.icone(dl, ic.alerta, 9, chip.x + 11, cy, ctx.col(.idle));
        d.text(dl, f(ctx, .semibold), 11, chip.x + 21, d.centerY(chip, 11), ctx.col(.idle), t);
        const dica = if (!sem_perm)
            tr("A interface virtual não abriu: veja o log do larperd", "The virtual interface didn't open: check the larperd log")
        else if (builtin.os.tag == .windows)
            tr("Clique para iniciar o serviço como administrador", "Click to start the service as administrator")
        else
            tr("Clique para dar a permissão (pede a senha)", "Click to grant the permission (asks for your password)");
        const hc = d.hit(ctx, lk.id("chip-rede-virtual", 0), chip);
        d.tip(ctx, chip, dica, hc.hovered);
        if (hc.clicked and sem_perm) pedirServico(s, ctx, .permissao);
        x += cw + 10;
    }
    if (s.m.transferencias.len > 0) {
        var ofertas: usize = 0;
        var andando: usize = 0;
        var feitos: u64 = 0;
        var total: u64 = 0;
        for (s.m.transferencias) |*t| {
            if (t.estado == .oferta) {
                ofertas += 1;
            } else if (!t.terminada()) {
                andando += 1;
                feitos += t.feitos;
                total += t.total;
            }
        }
        var ab: [96]u8 = undefined;
        const pct: u32 = if (total > 0) @intCast(feitos * 100 / total) else 0;
        const at = if (ofertas == 1)
            tr("1 arquivo esperando você", "1 file waiting for you")
        else if (ofertas > 1)
            lk.i18n.fmt(&ab, "{d} arquivos esperando você", "{d} files waiting for you", .{ofertas})
        else if (andando > 0)
            lk.i18n.fmt(&ab, "Transferências · {d}%", "Transfers · {d}%", .{pct})
        else
            tr("Transferências", "Transfers");
        const cw = @min(@as(f32, 240), d.width(f(ctx, .semibold), 11, at) + 34);
        const chip: Rect = .{ .x = x, .y = cy - 9, .w = cw, .h = 18 };
        const destaque = ofertas > 0;
        d.rect(dl, chip, (if (destaque) ctx.col(.accent) else ctx.col(.elevated)).alpha(if (destaque) 0.22 else 1), pc.raio(ctx, 9));
        if (andando > 0 and total > 0) d.rect(dl, .{ .x = chip.x, .y = chip.y, .w = cw * @as(f32, @floatFromInt(pct)) / 100, .h = chip.h }, ctx.col(.accent).alpha(0.28), pc.raio(ctx, 9));
        pc.icone(dl, ic.arquivo, 9, chip.x + 12, cy, if (destaque) ctx.col(.accent) else ctx.col(.muted));
        _ = d.textClipped(dl, f(ctx, .semibold), 11, chip.x + 23, d.centerY(chip, 11), ctx.col(.text), at, cw - 30);
        const hc = d.hit(ctx, lk.id("chip-transferencias", 0), chip);
        d.tip(ctx, chip, if (s.dock_oculto) tr("Mostrar as transferências", "Show transfers") else tr("Esconder as transferências", "Hide transfers"), hc.hovered);
        if (hc.clicked) s.dock_oculto = !s.dock_oculto;
        x += cw + 10;
    }
    if (s.m.exemplo and !s.sem_selo_exemplo) {
        const t = tr("Dados de exemplo", "Sample data");
        const cw = d.width(f(ctx, .semibold), 11, t) + 30;
        const chip: Rect = .{ .x = x, .y = cy - 9, .w = cw, .h = 18 };
        d.rect(dl, chip, ctx.col(.idle).alpha(0.13), pc.raio(ctx, 9));
        pc.icone(dl, ic.alerta, 9, chip.x + 11, cy, ctx.col(.idle));
        d.text(dl, f(ctx, .semibold), 11, chip.x + 21, d.centerY(chip, 11), ctx.col(.idle), t);
        d.tip(ctx, chip, tr("O daemon (larperd servico) não está rodando: tudo aqui é inventado.", "The daemon (larperd servico) isn't running: everything here is made up."), d.hit(ctx, lk.id("chip-exemplo", 0), chip).hovered);
    }

    var rx = r.right() - 16;
    const n = s.m.contar();
    var b2: [48]u8 = undefined;
    const on = lk.i18n.fmt(&b2, "{d} de {d} online", "{d} of {d} online", .{ n.online, n.total });
    rx -= d.width(f(ctx, .regular), 12, on);
    d.text(dl, f(ctx, .regular), 12, rx, d.centerY(r, 12), ctx.col(.muted), on);
    if (s.prefs.avancado and !compacto) {
        const t = s.m.trafego();
        var b3: [24]u8 = undefined;
        var b4: [24]u8 = undefined;
        const up = pc.taxa(&b3, t[1]);
        const down = pc.taxa(&b4, t[0]);
        rx -= 22 + d.width(fm(ctx, .regular), 11.5, up);
        d.text(dl, fm(ctx, .regular), 11.5, rx, d.centerY(r, 11.5), ctx.col(.muted), up);
        pc.icone(dl, ic.cima, 9, rx - 9, cy, ctx.col(.accent));
        rx -= 26 + d.width(fm(ctx, .regular), 11.5, down);
        d.text(dl, fm(ctx, .regular), 11.5, rx, d.centerY(r, 11.5), ctx.col(.muted), down);
        pc.icone(dl, ic.baixo, 9, rx - 9, cy, ctx.col(.online));
    }
}

// --- Redes --------------------------------------------------------------------------------

fn paginaRedes(s: *Estado, ctx: *d.Ctx, area: Rect, compacto: bool) void {
    var a = area;
    if (s.prefs.avancado) {
        const nh: f32 = if (compacto) 58 else 70;
        numeros(s, ctx, .{ .x = a.x, .y = a.y, .w = a.w, .h = nh }, compacto);
        a.y += nh + 12;
        a.h -= nh + 12;
    }
    if (compacto) return lista(s, ctx, a, true);
    // A largura da lista: a escolhida na divisória, ou a automática.
    const min_l: f32 = 340;
    const max_l = @max(min_l, a.w - 380);
    var lw = if (s.prefs.lista > 0) std.math.clamp(@as(f32, @floatFromInt(s.prefs.lista)), min_l, max_l) else std.math.clamp(a.w * 0.46, 380, 560);
    const div: Rect = .{ .x = a.x + lw + 3, .y = a.y, .w = 10, .h = a.h };
    const hd = d.hit(ctx, lk.id("divisoria", 0), div);
    if (hd.held) {
        lw = std.math.clamp(ctx.mouse.x - a.x - 8, min_l, max_l);
        s.prefs.lista = @intFromFloat(lw);
    }
    if (hd.hovered and c.ImGui_IsMouseDoubleClicked(0)) s.prefs.lista = 0;
    if (hd.hovered or hd.held) c.ImGui_SetMouseCursor(c.ImGuiMouseCursor_ResizeEW);
    lista(s, ctx, .{ .x = a.x, .y = a.y, .w = lw, .h = a.h }, false);
    const dk = anim.to(anim.id("divisoria", 0), if (hd.hovered or hd.held) 1 else 0, 18);
    if (dk > 0.01) d.rect(ctx.dl, .{ .x = a.x + lw + 7, .y = a.y + a.h * (0.5 - 0.4 * dk), .w = 2, .h = a.h * 0.8 * dk }, ctx.col(.accent).alpha(0.8 * dk), 1);
    const dr: Rect = .{ .x = a.x + lw + 16, .y = a.y, .w = a.w - lw - 16, .h = a.h };
    pc.painel(ctx, ctx.dl, dr, 12);
    if (selecionado(s) != null) {
        detalhe(s, ctx, ctx.dl, dr, false);
    } else {
        const t = tr("Escolha um peer na lista para ver os detalhes", "Pick a peer from the list to see the details");
        const tw = d.width(f(ctx, .medium), 13.5, t);
        pc.icone(ctx.dl, ic.ajustes, 22, dr.x + dr.w / 2, dr.y + dr.h / 2 - 16, ctx.col(.faint).alpha(0.5));
        d.text(ctx.dl, f(ctx, .medium), 13.5, dr.x + (dr.w - tw) / 2, dr.y + dr.h / 2 + 8, ctx.col(.faint), t);
    }
}

/// Os números do momento (só no avançado): peers online, latência, tráfego e diretas.
fn numeros(s: *Estado, ctx: *d.Ctx, r: Rect, compacto: bool) void {
    const m = s.m;
    const n = m.contar();
    var lat: [60]f32 = undefined;
    const media = m.mediaLatencia(&lat);
    const ativos = n.diretas + n.relay;
    const dir = if (ativos == 0) 0 else @as(f32, @floatFromInt(n.diretas)) / @as(f32, @floatFromInt(ativos));
    const cnt: f32 = if (compacto) 3 else 4;
    const gap: f32 = if (compacto) 8 else 12;
    const tw = (r.w - gap * (cnt - 1)) / cnt;
    var v: [4][24]u8 = undefined;
    var i: f32 = 0;
    tile(ctx, celula(r, tw, gap, i), tr("Online", "Online"), std.fmt.bufPrint(&v[0], "{d}/{d}", .{ n.online, n.total }) catch "", if (compacto) null else &m.hist_online, ctx.col(.accent), null);
    i += 1;
    tile(ctx, celula(r, tw, gap, i), tr("Latência média", "Avg. latency"), std.fmt.bufPrint(&v[1], "{d:.0} ms", .{media}) catch "", if (compacto) null else &lat, ctx.col(.accent), null);
    i += 1;
    if (!compacto) {
        tile(ctx, celula(r, tw, gap, i), tr("Tráfego", "Traffic"), pc.taxa(&v[2], m.trafego()[0]), &m.hist_rx, ctx.col(.online), null);
        i += 1;
    }
    tile(ctx, celula(r, tw, gap, i), tr("Diretas", "Direct"), std.fmt.bufPrint(&v[3], "{d:.0}%", .{dir * 100}) catch "", null, ctx.col(.online), dir);
}

fn celula(base: Rect, w: f32, gap: f32, i: f32) Rect {
    return .{ .x = base.x + i * (w + gap), .y = base.y, .w = w, .h = base.h };
}

fn tile(ctx: *d.Ctx, r: Rect, rotulo: []const u8, valor: []const u8, serie: ?[]const f32, cor: Rgba, barra: ?f32) void {
    const dl = ctx.dl;
    pc.painel(ctx, dl, r, 12);
    var ub: [48]u8 = undefined;
    const pequeno = r.h < 64;
    d.text(dl, f(ctx, .semibold), 10.5, r.x + 14, r.y + (if (pequeno) @as(f32, 10) else 14), ctx.col(.faint), d.upper(&ub, rotulo));
    d.text(dl, f(ctx, .bold), if (pequeno) 17 else 19, r.x + 14, r.y + (if (pequeno) @as(f32, 27) else 33), ctx.col(.text), valor);
    if (serie) |sv| {
        const lim = pc.faixa(sv);
        pc.grafico(dl, .{ .x = r.x + r.w * 0.5, .y = r.y + 18, .w = r.w * 0.5 - 14, .h = r.h - 34 }, sv, lim[0], lim[1], cor, 1.6);
    }
    if (barra) |k| {
        const bw = if (pequeno) r.w - 28 else r.w * 0.5 - 14;
        const bx = if (pequeno) r.x + 14 else r.x + r.w * 0.5;
        const by = if (pequeno) r.bottom() - 9 else r.y + r.h / 2 - 3;
        d.rect(dl, .{ .x = bx, .y = by, .w = bw, .h = 5 }, ctx.col(.elevated).mix(ctx.col(.text), 0.06), pc.raio(ctx, 3));
        d.rect(dl, .{ .x = bx, .y = by, .w = bw * k, .h = 5 }, cor, pc.raio(ctx, 3));
    }
}

/// A lista de redes com os peers. No largo é um painel; no compacto ocupa a coluna.
fn lista(s: *Estado, ctx: *d.Ctx, r: Rect, compacto: bool) void {
    const dl = ctx.dl;
    if (!compacto) pc.painel(ctx, dl, r, 12);
    const pad: f32 = if (compacto) 4 else 12;
    const bh: f32 = 36;
    const by = r.y + pad;
    const bgap: f32 = 6;
    const b3: Rect = .{ .x = r.right() - pad - bh, .y = by, .w = bh, .h = bh };
    const b2: Rect = .{ .x = b3.x - bgap - bh, .y = by, .w = bh, .h = bh };
    const b1: Rect = .{ .x = b2.x - bgap - bh, .y = by, .w = bh, .h = bh };
    if (pc.botaoIcone(ctx, dl, lk.id("criar", 0), b1, ic.mais, tr("Criar rede", "Create network")))
        s.dialogo = .{ .tipo = .criar, .aberto_em = ctx.now_ms };
    if (pc.botaoIcone(ctx, dl, lk.id("entrar", 0), b2, ic.entrar, tr("Entrar em rede", "Join network")))
        s.dialogo = .{ .tipo = .entrar, .aba = .manual, .aberto_em = ctx.now_ms };
    if (pc.botaoIcone(ctx, dl, lk.id("lobbies", 0), b3, ic.globo, tr("Explorar lobbies públicos", "Browse public lobbies")))
        s.dialogo = .{ .tipo = .entrar, .aba = .lobbies, .aberto_em = ctx.now_ms };
    pc.caixaBusca(ctx, .{ .x = r.x + pad, .y = by, .w = b1.x - 8 - r.x - pad, .h = bh }, &s.busca, tr("Buscar peer ou IP (Ctrl+F)", "Search peer or IP (Ctrl+F)"), s.focar_busca);
    s.focar_busca = false;

    // Filtros rápidos da lista: Todos / Conectados / Ocultar offline.
    const fy = by + bh + 8;
    const fh: f32 = 24;
    var fx = r.x + pad;
    const filtros = [_]struct { id: u8, nome: []const u8 }{
        .{ .id = 0, .nome = tr("Todos", "All") },
        .{ .id = 1, .nome = tr("Conectados", "Connected") },
        .{ .id = 2, .nome = tr("Ocultar offline", "Hide offline") },
    };
    for (filtros) |fl| {
        const fw = d.width(f(ctx, .medium), 11.5, fl.nome) + 20;
        const fr: Rect = .{ .x = fx, .y = fy, .w = fw, .h = fh };
        const hf = d.hit(ctx, lk.id("filtro-lista", fl.id), fr);
        const ativo = s.prefs.filtro_lista == fl.id;
        if (hf.clicked) s.prefs.filtro_lista = fl.id;
        const bg_c = if (ativo) ctx.col(.accent).alpha(0.18) else if (hf.hovered) ctx.col(.hover).alpha(1.4) else ctx.col(.elevated).alpha(0.65);
        const bd_c = if (ativo) ctx.col(.accent).alpha(0.55) else ctx.col(.border);
        const tx_c = if (ativo) ctx.col(.accent).mix(ctx.col(.text), 0.25) else ctx.col(.muted);
        d.rect(dl, fr, bg_c, pc.raio(ctx, 12));
        d.border(dl, fr, bd_c, pc.raio(ctx, 12), 1);
        d.text(dl, f(ctx, .medium), 11.5, fr.x + 10, d.centerY(fr, 11.5), tx_c, fl.nome);
        fx += fw + 6;
    }

    const corpo: Rect = .{ .x = r.x + pad - 4, .y = fy + fh + 8, .w = r.w - 2 * pad + 8, .h = r.bottom() - fy - fh - 8 - (if (compacto) @as(f32, 0) else 6) };
    s.rol_redes.atualizar(ctx, corpo);
    c.ImGui_PushClipRect(d.v(corpo.x, corpo.y), d.v(corpo.right(), corpo.bottom()), true);
    defer c.ImGui_PopClipRect();

    const q = std.mem.sliceTo(&s.busca, 0);
    var y = corpo.y - s.rol_redes.pos;
    var achou = false;
    // Na ordem escolhida; as redes que passam do que a ordem guarda vêm depois, na do daemon.
    const n_ordem = @min(s.m.redes.len, s.prefs.ordem.len);
    for (0..s.m.redes.len) |i| {
        const ri: usize = if (i < n_ordem) s.prefs.ordem[i] else i;
        if (ri >= s.m.redes.len) continue;
        const rede = &s.m.redes[ri];
        const tem_fav = blk: {
            for (rede.peers) |p| if (s.extras.favorito(p.rid)) break :blk true;
            break :blk false;
        };
        if (q.len == 0 and s.prefs.filtro_lista == 0 and !tem_fav) {
            achou = true;
            y = grupo(s, ctx, corpo, rede, ri, null, y, compacto, false) + 6;
        } else {
            var vis: [1024]usize = undefined;
            var nv: usize = 0;
            // Passada 0: favoritos fixados no topo; passada 1: demais peers na ordem do daemon.
            for (0..2) |passada| {
                for (rede.peers, 0..) |*p, pi| {
                    if (nv >= vis.len) break;
                    const fav = s.extras.favorito(p.rid);
                    if ((passada == 0) != fav) continue;
                    if (s.prefs.filtro_lista == 1 and p.rota != .direta and p.rota != .relay) continue;
                    if (s.prefs.filtro_lista == 2 and p.rota == .offline) continue;
                    if (q.len > 0 and !casaPeer(s, p, q)) continue;
                    vis[nv] = pi;
                    nv += 1;
                }
            }
            if (nv == 0 and q.len > 0) continue;
            achou = true;
            y = grupo(s, ctx, corpo, rede, ri, vis[0..nv], y, compacto, q.len > 0) + 6;
        }
    }
    s.rol_redes.altura = y + s.rol_redes.pos - corpo.y;
    arrastar(s, ctx);
    if (s.rol_redes.sobra(corpo)) {
        const fundo = if (compacto) ctx.col(.bg) else ctx.col(.surface);
        c.ImDrawList_AddRectFilledMultiColor(dl, d.v(corpo.x, corpo.bottom() - 30), d.v(corpo.right(), corpo.bottom()), fundo.alpha(0).u(), fundo.alpha(0).u(), fundo.u(), fundo.u());
    }
    if (!achou) {
        var b: [96]u8 = undefined;
        const t = if (q.len == 0 and s.m.conexao == .sem_daemon) tr("O serviço não está rodando", "The service isn't running") else if (q.len == 0) tr("Você ainda não está em nenhuma rede", "You're not in any network yet") else lk.i18n.fmt(&b, "Ninguém com \"{s}\"", "No one matches \"{s}\"", .{q});
        const tw = d.width(f(ctx, .medium), 13.5, t);
        pc.icone(dl, if (q.len == 0) ic.rede else ic.busca, 22, corpo.x + corpo.w / 2, corpo.y + 50, ctx.col(.faint).alpha(0.6));
        d.text(dl, f(ctx, .medium), 13.5, corpo.x + (corpo.w - tw) / 2, corpo.y + 76, ctx.col(.muted), t);
        if (q.len == 0 and s.m.conexao == .sem_daemon) {
            const dica = if (s.servico_existe) tr("Ele mantém a conexão com o servidor e com os peers.", "It keeps the connection to the server and the peers.") else tr("O larperd não está ao lado da janela: rode larperd servico.", "larperd isn't next to the window: run larperd servico.");
            const dw = d.width(f(ctx, .regular), 12.5, dica);
            d.text(dl, f(ctx, .regular), 12.5, corpo.x + (corpo.w - dw) / 2, corpo.y + 98, ctx.col(.faint), dica);
            if (s.servico_existe) {
                const bt = tr("Iniciar serviço", "Start service");
                const bw = comp.buttonWidth(ctx, bt, .primary);
                if (comp.button(ctx, dl, lk.id("iniciar-servico", 0), .{ .x = corpo.x + (corpo.w - bw) / 2, .y = corpo.y + 126, .w = bw, .h = 36 }, bt, .{}))
                    pedirServico(s, ctx, .iniciar);
            }
        } else if (q.len == 0) {
            const dica = if (s.m.conexao == .sem_identidade) tr("Registre este computador para entrar em redes.", "Register this computer to join networks.") else tr("Entre ou crie uma rede pelos botões acima.", "Join or create a network with the buttons above.");
            const dw = d.width(f(ctx, .regular), 12.5, dica);
            d.text(dl, f(ctx, .regular), 12.5, corpo.x + (corpo.w - dw) / 2, corpo.y + 98, ctx.col(.faint), dica);
            if (s.m.conexao == .sem_identidade) {
                const bt = tr("Registrar", "Register");
                const bw = comp.buttonWidth(ctx, bt, .primary);
                if (comp.button(ctx, dl, lk.id("registrar", 0), .{ .x = corpo.x + (corpo.w - bw) / 2, .y = corpo.y + 126, .w = bw, .h = 36 }, bt, .{}))
                    s.dialogo = .{ .tipo = .registrar, .aberto_em = ctx.now_ms };
            }
        }
    }
}

/// Recolhida? Uma rede além do que `fechada` guarda fica sempre aberta.
fn estaFechada(s: *const Estado, ri: usize) bool {
    return ri < s.fechada.len and s.fechada[ri];
}

fn alternarFechada(s: *Estado, ri: usize) void {
    if (ri < s.fechada.len) s.fechada[ri] = !s.fechada[ri];
}

/// Uma rede: o cabeçalho (abre e fecha) e os peers, que deslizam quando ela fecha.
/// Só desenha as linhas que aparecem na janela (`area`), mantendo a rolagem lisa mesmo em
/// redes públicas com centenas de peers.
fn grupo(s: *Estado, ctx: *d.Ctx, area: Rect, rede: *const mo.Rede, ri: usize, vis: ?[]const usize, y0: f32, compacto: bool, buscando: bool) f32 {
    const dl = ctx.dl;
    const head: Rect = .{ .x = area.x, .y = y0, .w = area.w, .h = 38 };
    const total_vis: usize = if (vis) |v| v.len else rede.peers.len;
    const aberta = anim.to(anim.id("rede", ri), if (estaFechada(s, ri) and !buscando) 0 else 1, 16);
    const lh: f32 = if (compacto) 54 else 42;
    const corpo_h = @as(f32, @floatFromInt(total_vis)) * lh * aberta;
    if (ri < s.grupo_y.len) s.grupo_y[ri] = head.y + head.h / 2;

    if (head.bottom() >= area.y - 4 and head.y <= area.bottom() + 4) {
        var on: usize = 0;
        var con: usize = 0;
        for (rede.peers) |p| if (p.rota != .offline) {
            on += 1;
            if (p.rota == .direta or p.rota == .relay) con += 1;
        };
        var b: [16]u8 = undefined;
        const cnt = std.fmt.bufPrint(&b, "{d}/{d}", .{ on, rede.peers.len }) catch "";
        const cw = d.width(fm(ctx, .medium), 12, cnt);
        const cx = head.right() - 16 - cw;
        const pausa_r: Rect = .{ .x = cx - 40, .y = head.y + 7, .w = 24, .h = 24 };
        const hp = d.hit(ctx, lk.id("rede-pausa", ri), pausa_r);
        if (hp.clicked) _ = enviar(s, ctx, .{ .cmd = "pausar", .rede = rede.nome, .valor = !rede.pausada });
        const h = d.hit(ctx, lk.id("rede", ri), head);
        // Clique abre e fecha; segurar e arrastar muda a rede de lugar.
        if (h.clicked and !hp.clicked and !s.arrastando) alternarFechada(s, ri);
        if (h.held and !hp.hovered and s.arrasto == null) {
            s.arrasto = ri;
            s.arrasto_y0 = ctx.mouse.y;
        }
        if (h.right or hp.right) abrirMenu(s, ctx, .{ .rede = ri });
        const movendo = s.arrastando and s.arrasto == ri;
        if (movendo) {
            d.shadow(dl, head, pc.raio(ctx, 8), 14, ctx.col(.shadow));
            d.rect(dl, head, ctx.col(.overlay), pc.raio(ctx, 8));
            d.border(dl, head, ctx.col(.accent).alpha(0.6), pc.raio(ctx, 8), 1);
        }
        const hk = anim.to(anim.id("rede-h", ri), if (h.hovered or hp.hovered) 1 else 0, 18);
        const caixa: Rect = .{ .x = head.x + 4, .y = head.y + 2, .w = head.w - 8, .h = head.h - 4 };
        if (hk > 0.01) d.rect(dl, caixa, ctx.col(.hover).alpha(hk * 1.4), pc.raio(ctx, 8));
        lk.icons.chevron(dl, head.x + 18, head.y + head.h / 2, ctx.col(.faint).mix(ctx.col(.text), hk * 0.5).u(), aberta);
        var x = head.x + 32;
        const max_nome_w = @max(40, pausa_r.x - x - (if (rede.pausada) @as(f32, 76) else 24));
        const nome_w = @min(d.width(f(ctx, .semibold), 13.5, rede.nome), max_nome_w);
        const nome_cor = if (rede.pausada) ctx.col(.muted) else ctx.col(.text);
        _ = d.textClipped(dl, f(ctx, .semibold), 13.5, x, d.centerY(head, 13.5), nome_cor, rede.nome, nome_w + 1);
        x += nome_w + 9;
        if (rede.privada) {
            pc.icone(dl, ic.cadeado, 9.5, x + 4, head.y + head.h / 2, ctx.col(.faint));
            x += 16;
        }
        if (rede.pausada) {
            _ = pc.pill(ctx, dl, x, head.y + 8, ctx.col(.idle), tr("Pausada", "Paused"), false);
        }

        if (hp.hovered or rede.pausada) {
            d.rect(dl, pausa_r, if (rede.pausada) ctx.col(.idle).alpha(0.18) else ctx.col(.hover).alpha(1.8), pc.raio(ctx, 6));
        }
        pc.icone(dl, if (rede.pausada) ic.play else ic.pausar, 9.5, pausa_r.x + 12, pausa_r.y + 12, if (rede.pausada) ctx.col(.idle) else ctx.col(.faint).mix(ctx.col(.text), if (hp.hovered) @as(f32, 1) else hk * 0.4));
        d.tip(ctx, pausa_r, if (rede.pausada) tr("Retomar rede", "Resume network") else tr("Pausar rede (sem sair)", "Pause network (without leaving)"), hp.hovered);

        d.text(dl, fm(ctx, .medium), 12, cx, d.centerY(head, 12), ctx.col(.muted), cnt);
        const dot_cor = if (rede.pausada) ctx.col(.idle) else if (con > 0) ctx.col(.online) else if (on > 0) pc.corRota(ctx, .online) else ctx.col(.faint);
        d.circle(dl, cx - 9, head.y + head.h / 2, 3, dot_cor);
    }

    if (corpo_h > 0.5 and total_vis > 0) {
        const clip_top = @max(area.y, head.bottom());
        const clip_bot = @min(area.bottom(), head.bottom() + corpo_h);
        if (clip_bot > clip_top) {
            c.ImGui_PushClipRect(d.v(area.x, head.bottom()), d.v(area.right(), head.bottom() + corpo_h), true);
            // Fechando, as linhas sobem e somem junto em vez de só serem cortadas.
            const y_base = head.bottom() - (1 - aberta) * 12;
            const ini: usize = if (clip_top > y_base) @min(total_vis, @as(usize, @intFromFloat(@floor((clip_top - y_base) / lh)))) else 0;
            const fim: usize = if (clip_bot > y_base) @min(total_vis, @as(usize, @intFromFloat(@ceil((clip_bot - y_base) / lh))) + 1) else 0;
            var i = ini;
            while (i < fim) : (i += 1) {
                const pi = if (vis) |v| v[i] else i;
                const ry = y_base + @as(f32, @floatFromInt(i)) * lh;
                linhaPeer(s, ctx, .{ .x = area.x, .y = ry, .w = area.w, .h = lh }, ri, pi, compacto, aberta);
            }
            c.ImGui_PopClipRect();
        }
    }
    return head.bottom() + corpo_h;
}

fn linhaPeer(s: *Estado, ctx: *d.Ctx, r: Rect, ri: usize, pi: usize, compacto: bool, alfa: f32) void {
    const dl = ctx.dl;
    const p = &s.m.redes[ri].peers[pi];
    const key = ri * 65536 + pi;
    const h = d.hit(ctx, lk.id("peer", key), r);
    if (h.right) abrirMenu(s, ctx, .{ .peer = .{ ri, pi } });
    if (h.clicked) {
        s.rede = ri;
        s.peer = pi;
        if (compacto) s.folha = true;
    }
    const start = dl.*.VtxBuffer.Size;
    const sel = !compacto and s.rede == ri and s.peer == pi;
    const k = anim.to(anim.id("peer-sel", key), if (sel) 1 else 0, 20);
    const hk = anim.to(anim.id("peer-h", key), if (h.hovered) 1 else 0, 20);
    const caixa: Rect = .{ .x = r.x + 4, .y = r.y + 1, .w = r.w - 8, .h = r.h - 2 };
    if (hk > 0.01) d.rect(dl, caixa, ctx.col(.hover).alpha(hk * 1.4), pc.raio(ctx, 8));
    if (k > 0.01) {
        d.rect(dl, caixa, ctx.col(.selected).alpha(k), pc.raio(ctx, 8));
        d.rect(dl, .{ .x = caixa.x, .y = caixa.y + caixa.h * (0.5 - 0.22 * k), .w = 3, .h = caixa.h * 0.44 * k }, ctx.col(.accent), pc.raio(ctx, 2));
    }
    if (p.rid != 0 and s.n_alvos < s.alvos.len) {
        s.alvos[s.n_alvos] = .{ .rid = p.rid, .r = r };
        s.n_alvos += 1;
    }
    // Só acende quem pode receber: tem RID e túnel.
    if (s.arrasto_arq and p.rid != 0 and (p.rota == .direta or p.rota == .relay) and r.contains(s.arrasto_x, s.arrasto_y)) {
        d.rect(dl, caixa, ctx.col(.accent).alpha(0.16), pc.raio(ctx, 8));
        d.border(dl, caixa, ctx.col(.accent), pc.raio(ctx, 8), 1.5);
    }
    const off = p.rota == .offline;
    const fav = s.extras.favorito(p.rid);
    const nome_exib = s.extras.apelido(p.rid) orelse p.nome;
    const av: f32 = if (compacto) 15 else 13;
    const ax = r.x + 32 + av;
    const cy = r.y + r.h / 2;
    const fundo = if (compacto) ctx.col(.bg) else ctx.col(.surface);
    pc.avatar(ctx, dl, ax, cy, av, nome_exib, off);
    pc.pontoStatus(dl, ax + av * 0.72, cy + av * 0.72, 3.6, pc.corRota(ctx, p.rota), fundo);
    const tx = ax + av + 12;

    var b: [16]u8 = undefined;
    const ping: []const u8 = if (off or p.rota == .online) "—" else std.fmt.bufPrint(&b, "{d:.0} ms", .{p.ping}) catch "";
    const ping_cor = if (s.prefs.avancado) pc.corPing(ctx, p) else if (off) ctx.col(.faint) else ctx.col(.muted);
    const pw = d.width(fm(ctx, .medium), 12.5, ping);
    const nome_cor = if (off) ctx.col(.muted) else if (p.rota == .online) ctx.col(.text).mix(ctx.col(.muted), 0.32) else ctx.col(.text);
    const nx = if (fav) tx + 15 else tx;
    if (compacto) {
        if (fav) pc.icone(dl, ic.estrela, 9.5, tx + 5, cy - 10, ctx.col(.idle));
        _ = d.textClipped(dl, f(ctx, .medium), 14, nx, cy - 17, nome_cor, nome_exib, @max(40, r.right() - nx - pw - 28));
        d.text(dl, fm(ctx, .regular), 12, tx, cy + 3, ctx.col(.muted), p.ip);
        if (p.lan_porta > 0) {
            const ipw = d.width(fm(ctx, .regular), 12, p.ip);
            var lb: [24]u8 = undefined;
            const ltxt = std.fmt.bufPrint(&lb, ":{d}", .{p.lan_porta}) catch "";
            pc.icone(dl, ic.jogo, 9.5, tx + ipw + 12, cy + 10, ctx.col(.accent));
            d.text(dl, fm(ctx, .medium), 11, tx + ipw + 20, cy + 3, ctx.col(.accent), ltxt);
        }
        d.text(dl, fm(ctx, .medium), 12.5, r.right() - 16 - pw, cy - 16, ping_cor, ping);
        if (s.prefs.avancado) {
            const rt = pc.rotaTexto(p.rota);
            const rw = d.width(f(ctx, .medium), 11.5, rt);
            d.text(dl, f(ctx, .medium), 11.5, r.right() - 16 - rw, cy + 3, pc.corRota(ctx, p.rota), rt);
        }
    } else {
        const ip_x = tx + @max(130, (r.w - 120) * 0.42);
        if (fav) pc.icone(dl, ic.estrela, 9.5, tx + 5, cy, ctx.col(.idle));
        _ = d.textClipped(dl, f(ctx, .medium), 13.5, nx, d.centerY(r, 13.5), nome_cor, nome_exib, @max(40, ip_x - nx - 10));
        d.text(dl, fm(ctx, .regular), 12, ip_x, d.centerY(r, 12), ctx.col(.muted), p.ip);
        if (p.lan_porta > 0) {
            const ipw = d.width(fm(ctx, .regular), 12, p.ip);
            pc.icone(dl, ic.jogo, 10, ip_x + ipw + 12, cy, ctx.col(.accent));
        }
        d.text(dl, fm(ctx, .medium), 12.5, r.right() - 16 - pw, d.centerY(r, 12.5), ping_cor, ping);
        if (s.prefs.avancado and r.w > 470) {
            const rt = pc.rotaTexto(p.rota);
            _ = pc.pill(ctx, dl, r.right() - 72 - pc.pillWidth(ctx, rt, false), cy - 11, pc.corRota(ctx, p.rota), rt, false);
        }
    }
    if (alfa < 1) d.transformVerts(dl, start, d.v(r.x, r.y), 1, 0, alfa);
}

// --- O peer escolhido ---------------------------------------------------------------------

/// O peer escolhido, no painel da direita ou na folha. O simples mostra o endereço, o
/// estado e a latência; o avançado, a rota, os detalhes técnicos e o gráfico.
fn detalhe(s: *Estado, ctx: *d.Ctx, dl: *c.ImDrawList, r: Rect, na_folha: bool) void {
    const esc = selecionado(s) orelse return;
    const rede = esc.rede;
    const p = esc.peer;
    const off = p.rota == .offline;
    const fav = s.extras.favorito(p.rid);
    const ap = s.extras.apelido(p.rid);
    const nome_exib = ap orelse p.nome;
    const pad: f32 = if (r.w > 520) 28 else 22;
    const x = r.x + pad;
    const w = r.w - 2 * pad;
    var y = r.y + pad;

    // Ping contínuo (`ping -t`) para este peer: um ping por segundo, e cada um conta uma
    // amostra, a latência que o estado traz quando sai o seguinte (repetida ou não).
    var ping_ativo = s.ping_cont_rid != 0 and s.ping_cont_rid == p.rid;
    if (ping_ativo and ctx.now_ms - s.ping_cont_ultimo_ms >= 1000) {
        if (s.ping_cont_enviados > 0 and (p.rota == .direta or p.rota == .relay) and p.ping > 0) amostraPing(s, p.ping);
        if (off) {
            // Offline não responde: o -t para em vez de mandar ping para o nada.
            s.ping_cont_rid = 0;
            ping_ativo = false;
            avisar(s, ctx, tr("Ping -t parado: o peer ficou offline", "Ping -t stopped: the peer went offline"));
        } else if (enviar(s, ctx, .{ .cmd = "ping", .rede = rede.nome, .rid = p.rid })) {
            s.ping_cont_ultimo_ms = ctx.now_ms;
            s.ping_cont_enviados += 1;
        } else {
            s.ping_cont_rid = 0;
            ping_ativo = false;
        }
    }
    if (ping_ativo) anim.at(s.ping_cont_ultimo_ms + 1000);

    pc.avatar(ctx, dl, x + 24, y + 24, 24, nome_exib, off);
    pc.pontoStatus(dl, x + 24 + 17, y + 24 + 17, 5.5, pc.corRota(ctx, p.rota), ctx.col(.surface));
    // Botões rápidos no canto superior direito: favorito, apelido e (na folha) fechar.
    var dir_x = x + w;
    if (na_folha) {
        dir_x -= 34;
        if (pc.botaoIcone(ctx, dl, lk.id("folha-fechar", 0), .{ .x = dir_x, .y = y, .w = 34, .h = 34 }, ic.fechar, "")) s.folha = false;
        dir_x -= 6;
    }
    if (p.rid != 0) {
        if (p.rota == .direta or p.rota == .relay) {
            dir_x -= 32;
            if (pc.botaoIcone(ctx, dl, lk.id("peer-arq", p.rid), .{ .x = dir_x, .y = y + 1, .w = 32, .h = 32 }, ic.enviar, tr("Enviar arquivo / modpack", "Send file / modpack"))) {
                abrirArquivo(s, ctx, p.rid, nome_exib);
            }
            dir_x -= 6;
        }
        dir_x -= 32;
        if (pc.botaoIcone(ctx, dl, lk.id("peer-apelido", p.rid), .{ .x = dir_x, .y = y + 1, .w = 32, .h = 32 }, ic.lapis, tr("Definir apelido local", "Set local nickname"))) {
            abrirApelido(s, ctx, p.rid, ap orelse "");
        }
        dir_x -= 38;
        const fav_r: Rect = .{ .x = dir_x, .y = y + 1, .w = 32, .h = 32 };
        const hfav = d.hit(ctx, lk.id("peer-fav", p.rid), fav_r);
        if (hfav.clicked) {
            const agora_fav = s.extras.alternarFavorito(p.rid);
            avisar(s, ctx, if (agora_fav) tr("Peer favoritado", "Peer favorited") else tr("Removido dos favoritos", "Removed from favorites"));
        }
        d.rect(dl, fav_r, if (fav) ctx.col(.idle).alpha(0.16) else ctx.col(.elevated), pc.raio(ctx, 9));
        d.border(dl, fav_r, if (fav) ctx.col(.idle).alpha(0.45) else ctx.col(.border), pc.raio(ctx, 9), 1);
        pc.icone(dl, ic.estrela, 13, fav_r.x + 16, fav_r.y + 16, if (fav) ctx.col(.idle) else ctx.col(.muted));
        d.tip(ctx, fav_r, if (fav) tr("Remover dos favoritos", "Remove favorite") else tr("Favoritar amigo", "Favorite friend"), hfav.hovered);
        dir_x -= 6;
    }
    _ = d.textClipped(dl, f(ctx, .bold), 19, x + 62, y + 2, ctx.col(.text), nome_exib, @max(60, dir_x - x - 62));
    const rt = pc.rotaTexto(p.rota);
    const pw = pc.pill(ctx, dl, x + 62, y + 29, pc.corRota(ctx, p.rota), rt, true);
    var b: [140]u8 = undefined;
    const sub = if (ap != null)
        lk.i18n.fmt(&b, "{s} · em {s}", "{s} · in {s}", .{ p.nome, rede.nome })
    else
        lk.i18n.fmt(&b, "em {s}", "in {s}", .{rede.nome});
    _ = d.textClipped(dl, f(ctx, .regular), 12.5, x + 62 + pw + 8, y + 33, ctx.col(.muted), sub, @max(40, w - 70 - pw));
    y += 66;

    // Selo clicável com o domínio mágico `.larper` quando o DNS mágico está ativo.
    if (s.m.dns_ativo) {
        var sl_buf: [63]u8 = undefined;
        const sl = larper.dns.slug(nome_exib, &sl_buf);
        if (sl.len > 0) {
            var dbuf: [80]u8 = undefined;
            const dom = std.fmt.bufPrint(&dbuf, "{s}.larper", .{sl}) catch "";
            if (dom.len > 0) {
                const dns_r: Rect = .{ .x = x, .y = y, .w = w, .h = 30 };
                const hd = d.hit(ctx, lk.id("dns-dom", p.rid), dns_r);
                d.rect(dl, dns_r, ctx.col(.online).alpha(if (hd.hovered) 0.16 else 0.09), pc.raio(ctx, 9));
                d.border(dl, dns_r, ctx.col(.online).alpha(0.32), pc.raio(ctx, 9), 1);
                pc.icone(dl, ic.globo, 11.5, dns_r.x + 15, dns_r.y + 15, ctx.col(.online));
                _ = d.textClipped(dl, fm(ctx, .medium), 12, dns_r.x + 30, d.centerY(dns_r, 12), ctx.col(.text), dom, dns_r.w - 40);
                d.tip(ctx, dns_r, tr("DNS mágico · clique para copiar", "Magic DNS · click to copy"), hd.hovered);
                if (hd.clicked) copiar(s, ctx, dom);
                y += 38;
            }
        }
    }

    // Selo clicável quando um servidor de jogo LAN foi detectado neste peer.
    if (p.lan_porta > 0) {
        const lan_r: Rect = .{ .x = x, .y = y, .w = w, .h = 34 };
        const hl = d.hit(ctx, lk.id("lan-srv", p.rid), lan_r);
        d.rect(dl, lan_r, ctx.col(.accent).alpha(if (hl.hovered) 0.2 else 0.12), pc.raio(ctx, 10));
        d.border(dl, lan_r, ctx.col(.accent).alpha(0.42), pc.raio(ctx, 10), 1);
        pc.icone(dl, ic.jogo, 13, lan_r.x + 16, lan_r.y + 17, ctx.col(.accent));
        var lb: [128]u8 = undefined;
        const ltxt = lk.i18n.fmt(&lb, "Servidor LAN ({s}) · {s}:{d} · Clique para copiar", "LAN server ({s}) · {s}:{d} · Click to copy", .{ p.lan_jogo, p.ip, p.lan_porta });
        _ = d.textClipped(dl, f(ctx, .semibold), 12, lan_r.x + 32, d.centerY(lan_r, 12), ctx.col(.text), ltxt, lan_r.w - 42);
        if (hl.clicked) {
            var cp_buf: [64]u8 = undefined;
            const addr = std.fmt.bufPrint(&cp_buf, "{s}:{d}", .{ p.ip, p.lan_porta }) catch p.ip;
            copiar(s, ctx, addr);
        }
        y += 42;
    }

    const bh: f32 = 38;
    var by = r.bottom() - pad - bh;
    if (s.prefs.avancado) {
        caminho(ctx, dl, .{ .x = x, .y = y, .w = w, .h = 62 }, &s.m.eu, p);
        y += 74;
        d.line(dl, x, y, x + w, y, ctx.col(.border), 1);
        y += 14;
        var bl: [48]u8 = undefined;
        var bp: [32]u8 = undefined;
        var br: [24]u8 = undefined;
        var be: [24]u8 = undefined;
        const lat: []const u8 = if (off or p.rota == .online)
            "—"
        else if (p.jitter > 0)
            std.fmt.bufPrint(&bl, "{d:.0} ms · ±{d:.0} ms", .{ p.ping, p.jitter }) catch ""
        else
            std.fmt.bufPrint(&bl, "{d:.0} ms", .{p.ping}) catch "";
        const perda_txt: []const u8 = if (off or p.rota == .online)
            "—"
        else
            std.fmt.bufPrint(&bp, "{d:.1}%", .{p.perda * 100.0}) catch "0%";
        const recebido = if (off) "—" else pc.taxa(&br, p.rx);
        const enviado = if (off) "—" else pc.taxa(&be, p.tx);
        const rota: []const u8 = switch (p.rota) {
            .direta => tr("Direta · UDP/TCP", "Direct · UDP/TCP"),
            .relay => "Relay · TCP 17302",
            .online => tr("Ainda sem canal", "No channel yet"),
            .offline => tr("Sem rota", "No route"),
        };
        const celulas = [_]struct { k: []const u8, v: []const u8, mono: bool }{
            .{ .k = tr("IP virtual", "Virtual IP"), .v = p.ip, .mono = true },
            .{ .k = tr("Perda de pacote", "Packet loss"), .v = perda_txt, .mono = true },
            .{ .k = tr("Latência · jitter", "Latency · jitter"), .v = lat, .mono = false },
            .{ .k = tr("Rota", "Route"), .v = rota, .mono = false },
            .{ .k = tr("Recebido", "Received"), .v = recebido, .mono = true },
            .{ .k = tr("Enviado", "Sent"), .v = enviado, .mono = true },
        };
        const col_w = (w - 16) / 2;
        const max_linhas: usize = if (by - y > 3 * 46 + 120) 3 else 2;
        const linhas: usize = @min(celulas.len / 2, max_linhas);
        for (celulas[0 .. linhas * 2], 0..) |cel, i| {
            const cx = x + @as(f32, @floatFromInt(i % 2)) * (col_w + 16);
            const cy = y + @as(f32, @floatFromInt(i / 2)) * 46;
            d.text(dl, f(ctx, .regular), 11.5, cx, cy, ctx.col(.faint), cel.k);
            _ = d.textClipped(dl, if (cel.mono) fm(ctx, .medium) else f(ctx, .medium), if (cel.mono) 13 else 13.5, cx, cy + 17, ctx.col(.text), cel.v, col_w);
        }
        y += @as(f32, @floatFromInt(linhas)) * 46 + 6;
        if (ping_ativo) {
            const pb: Rect = .{ .x = x, .y = y, .w = w, .h = 28 };
            d.rect(dl, pb, ctx.col(.accent).alpha(0.11), pc.raio(ctx, 8));
            d.border(dl, pb, ctx.col(.accent).alpha(0.32), pc.raio(ctx, 8), 1);
            var pmb: [128]u8 = undefined;
            const media = if (s.ping_cont_amostras > 0) s.ping_cont_soma / @as(f32, @floatFromInt(s.ping_cont_amostras)) else 0;
            const resumo = if (s.ping_cont_amostras > 0)
                lk.i18n.fmt(&pmb, "Ping -t · #{d} · mín {d:.0} / méd {d:.0} / máx {d:.0} ms · perda {d:.0}%", "Ping -t · #{d} · min {d:.0} / avg {d:.0} / max {d:.0} ms · loss {d:.0}%", .{ s.ping_cont_enviados, s.ping_cont_min, media, s.ping_cont_max, p.perda * 100.0 })
            else
                lk.i18n.fmt(&pmb, "Ping -t · enviando #{d}…", "Ping -t · probing #{d}…", .{s.ping_cont_enviados});
            _ = d.textClipped(dl, fm(ctx, .medium), 11.5, pb.x + 10, d.centerY(pb, 11.5), ctx.col(.text), resumo, pb.w - 20);
            y += 34;
        }
        const chart: Rect = .{ .x = x, .y = y, .w = w, .h = by - 18 - y };
        if (chart.h > 92) graficoLatencia(ctx, dl, chart, p);
    } else {
        var bs: [64]u8 = undefined;
        var bl: [64]u8 = undefined;
        var bd: [32]u8 = undefined;
        const estado: []const u8 = if (p.pendente)
            tr("Aguardando aprovação", "Waiting for approval")
        else switch (p.rota) {
            .direta => tr("Conectado, direto", "Connected, direct"),
            .relay => tr("Conectado pelo relay", "Connected through the relay"),
            .online => tr("Online, ainda sem canal", "Online, no channel yet"),
            // O daemon não sabe desde quando o peer está offline: sem inventar um tempo.
            .offline => if (s.m.exemplo) lk.i18n.fmt(&bs, "Offline há {s}", "Offline for {s}", .{pc.duracao(&bd, p.minutos)}) else "Offline",
        };
        const qualidade = if (p.ping < 40) tr("ótima", "great") else if (p.ping < 90) tr("boa", "good") else tr("alta", "high");
        const lat: []const u8 = if (off or p.rota == .online)
            "—"
        else
            lk.i18n.fmt(&bl, "{d:.0} ms · ±{d:.0} ms · {s}", "{d:.0} ms · ±{d:.0} ms · {s}", .{ p.ping, p.jitter, qualidade });
        y = linhaInfo(s, ctx, dl, x, y, w, tr("Endereço IP", "IP address"), p.ip, true, ctx.col(.text), p.ip);
        y = linhaInfo(s, ctx, dl, x, y, w, tr("Estado", "Status"), estado, false, pc.corRota(ctx, p.rota), null);
        y = linhaInfo(s, ctx, dl, x, y, w, tr("Latência", "Latency"), lat, false, pc.corPing(ctx, p), null);
        // No simples, as ações logo abaixo das informações, e não no pé do painel.
        by = @min(by, y + 24);
    }

    var bx = x;
    const ping = "Ping";
    const w1 = comp.buttonWidth(ctx, ping, .primary) + 6;
    if (comp.button(ctx, dl, lk.id("ping", 0), .{ .x = bx, .y = by, .w = w1, .h = bh }, ping, .{})) pingar(s, ctx, rede.nome, p.rid);
    bx += w1 + 8;
    const pt_txt = if (ping_ativo) tr("Parar -t", "Stop -t") else "Ping -t";
    const wt = comp.buttonWidth(ctx, pt_txt, .soft);
    if (bx + wt <= x + w and comp.button(ctx, dl, lk.id("ping-cont", 0), .{ .x = bx, .y = by, .w = wt, .h = bh }, pt_txt, .{ .kind = .soft, .danger = ping_ativo })) {
        if (ping_ativo) {
            s.ping_cont_rid = 0;
        } else if (off) {
            avisar(s, ctx, tr("O peer está offline", "The peer is offline"));
        } else {
            s.ping_cont_rid = p.rid;
            s.ping_cont_ultimo_ms = 0;
            s.ping_cont_enviados = 0;
            s.ping_cont_amostras = 0;
            s.ping_cont_soma = 0;
            s.ping_cont_min = 0;
            s.ping_cont_max = 0;
        }
    }
    bx += wt + 8;
    const cop = tr("Copiar IP", "Copy IP");
    const w2 = comp.buttonWidth(ctx, cop, .soft);
    if (bx + w2 <= x + w and comp.button(ctx, dl, lk.id("copiar-peer", 0), .{ .x = bx, .y = by, .w = w2, .h = bh }, cop, .{ .kind = .soft })) copiar(s, ctx, p.ip);
    bx += w2 + 8;
    if (p.rota == .relay) {
        const rec = tr("Direto", "Direct");
        const wr = comp.buttonWidth(ctx, rec, .soft);
        if (bx + wr <= x + w and comp.button(ctx, dl, lk.id("reconectar-peer", 0), .{ .x = bx, .y = by, .w = wr, .h = bh }, rec, .{ .kind = .soft }))
            _ = enviar(s, ctx, .{ .cmd = "reconectar", .rede = rede.nome, .rid = p.rid });
    }
}

/// Uma resposta do ping contínuo.
fn amostraPing(s: *Estado, v: f32) void {
    if (s.ping_cont_amostras == 0) {
        s.ping_cont_min = v;
        s.ping_cont_max = v;
    } else {
        s.ping_cont_min = @min(s.ping_cont_min, v);
        s.ping_cont_max = @max(s.ping_cont_max, v);
    }
    s.ping_cont_soma += v;
    s.ping_cont_amostras += 1;
}

/// Mede a latência do canal com o peer agora (o resultado aparece na lista e no detalhe).
fn pingar(s: *Estado, ctx: *d.Ctx, rede: []const u8, rid: u64) void {
    if (enviar(s, ctx, .{ .cmd = "ping", .rede = rede, .rid = rid })) avisar(s, ctx, tr("Medindo a latência…", "Measuring latency…"));
}

/// Uma linha "rótulo  valor" do detalhe simples, com o divisor embaixo. `copia`: o valor
/// ganha o botão de copiar.
fn linhaInfo(s: *Estado, ctx: *d.Ctx, dl: *c.ImDrawList, x: f32, y: f32, w: f32, rotulo: []const u8, valor: []const u8, mono: bool, cor: Rgba, copia: ?[]const u8) f32 {
    const h: f32 = 46;
    const r: Rect = .{ .x = x, .y = y, .w = w, .h = h };
    d.text(dl, f(ctx, .regular), 13, x, d.centerY(r, 13), ctx.col(.muted), rotulo);
    const font = if (mono) fm(ctx, .medium) else f(ctx, .medium);
    const vw = d.width(font, 13.5, valor);
    var vx = x + w - vw;
    if (copia) |t| {
        vx -= 26;
        copiavel(s, ctx, dl, .{ .x = x + w - 22, .y = y + (h - 22) / 2, .w = 22, .h = 22 }, t, lk.id("copiar-info", 0));
    }
    d.text(dl, font, 13.5, vx, d.centerY(r, 13.5), if (mono) ctx.col(.text) else cor.mix(ctx.col(.text), 0.15), valor);
    d.line(dl, x, y + h - 0.5, x + w, y + h - 0.5, ctx.col(.border), 1);
    return y + h;
}

/// Você → rota → peer: linha cheia na conexão direta, tracejada no relay.
fn caminho(ctx: *d.Ctx, dl: *c.ImDrawList, r: Rect, eu: *const mo.Eu, p: *const mo.Peer) void {
    const cy = r.y + 14;
    const lx = r.x + 8;
    const rx = r.right() - 8;
    const cor = pc.corRota(ctx, p.rota);
    const lbl: []const u8 = switch (p.rota) {
        .direta => tr("P2P · UDP direto", "P2P · direct UDP"),
        .relay => tr("pelo relay", "via relay"),
        .online => tr("ainda sem canal", "no channel yet"),
        .offline => tr("sem rota", "no route"),
    };
    const ico = switch (p.rota) {
        .direta => ic.raio,
        .relay => ic.servidor,
        .online => ic.sinal,
        .offline => ic.fechar,
    };
    const tw = d.width(f(ctx, .semibold), 11.5, lbl);
    const chip: Rect = .{ .x = r.x + (r.w - tw - 18) / 2 - 12, .y = cy - 12, .w = tw + 18 + 24, .h = 24 };
    for ([2][2]f32{ .{ lx, chip.x - 6 }, .{ chip.right() + 6, rx } }) |seg| {
        if (p.rota == .direta) d.line(dl, seg[0], cy, seg[1], cy, cor.alpha(0.55), 2) else pc.tracejado(dl, seg[0], seg[1], cy, cor.alpha(0.5));
    }
    pc.no(dl, lx, cy, ctx.col(.accent));
    pc.no(dl, rx, cy, cor);
    d.rect(dl, chip, cor.alpha(0.12), pc.raio(ctx, 12));
    d.border(dl, chip, cor.alpha(0.35), pc.raio(ctx, 12), 1);
    pc.icone(dl, ico, 10, chip.x + 17, cy, cor);
    d.text(dl, f(ctx, .semibold), 11.5, chip.x + 30, d.centerY(chip, 11.5), cor, lbl);

    d.text(dl, f(ctx, .medium), 12.5, lx - 4, cy + 18, ctx.col(.text), tr("Você", "You"));
    d.text(dl, fm(ctx, .regular), 11.5, lx - 4, cy + 35, ctx.col(.faint), eu.ip);
    const nw = @min(d.width(f(ctx, .medium), 12.5, p.nome), r.w / 2 - 20);
    _ = d.textClipped(dl, f(ctx, .medium), 12.5, rx + 4 - nw, cy + 18, ctx.col(.text), p.nome, nw + 1);
    const iw = d.width(fm(ctx, .regular), 11.5, p.ip);
    d.text(dl, fm(ctx, .regular), 11.5, rx + 4 - iw, cy + 35, ctx.col(.faint), p.ip);
}

fn graficoLatencia(ctx: *d.Ctx, dl: *c.ImDrawList, r: Rect, p: *const mo.Peer) void {
    var ub: [48]u8 = undefined;
    d.text(dl, f(ctx, .semibold), 10.5, r.x, r.y, ctx.col(.faint), d.upper(&ub, tr("Latência · último minuto", "Latency · last minute")));
    const plot: Rect = .{ .x = r.x + 30, .y = r.y + 28, .w = r.w - 30, .h = r.h - 28 - 20 };
    if (p.rota == .offline or p.rota == .online) {
        d.rect(dl, plot, ctx.col(.elevated).alpha(0.6), pc.raio(ctx, 10));
        const t = if (p.rota == .offline)
            tr("Sem medições enquanto offline", "No measurements while offline")
        else
            tr("Sem canal aberto — clique em Ping para conectar", "No tunnel open — click Ping to connect");
        const tw = d.width(f(ctx, .medium), 13, t);
        d.text(dl, f(ctx, .medium), 13, plot.x + (plot.w - tw) / 2, d.centerY(plot, 13), ctx.col(.faint), t);
        return;
    }
    var pico: f32 = 0;
    var soma: f32 = 0;
    for (p.hist) |v| {
        pico = @max(pico, v);
        soma += v;
    }
    var b: [64]u8 = undefined;
    const resumo = lk.i18n.fmt(&b, "média {d:.0} ms · pico {d:.0} ms", "avg {d:.0} ms · peak {d:.0} ms", .{ soma / p.hist.len, pico });
    const sw = d.width(f(ctx, .regular), 11.5, resumo);
    d.text(dl, f(ctx, .regular), 11.5, r.right() - sw, r.y - 1, ctx.col(.muted), resumo);
    const passo: f32 = if (pico * 1.25 > 50) 20 else if (pico * 1.25 > 20) 10 else 5;
    const topo = @max(passo * 2, @ceil(pico * 1.25 / passo) * passo);
    for (0..3) |i| {
        const k = @as(f32, @floatFromInt(i)) / 2;
        const gy = plot.bottom() - plot.h * k;
        d.line(dl, plot.x, gy, plot.right(), gy, ctx.col(.border), 1);
        var lb: [8]u8 = undefined;
        const lt = std.fmt.bufPrint(&lb, "{d:.0}", .{topo * k}) catch "";
        d.text(dl, fm(ctx, .regular), 10.5, plot.x - 8 - d.width(fm(ctx, .regular), 10.5, lt), gy - 7, ctx.col(.faint), lt);
    }
    pc.grafico(dl, plot, &p.hist, 0, topo, ctx.col(.accent), 2);
    const uy = plot.bottom() - plot.h * std.math.clamp(p.hist[59] / topo, 0, 1);
    d.circle(dl, plot.right(), uy, 6, ctx.col(.accent).alpha(0.25));
    d.circle(dl, plot.right(), uy, 3.5, ctx.col(.accent));
    d.text(dl, f(ctx, .regular), 11, plot.x, plot.bottom() + 6, ctx.col(.faint), "-60 s");
    const agora = tr("agora", "now");
    d.text(dl, f(ctx, .regular), 11, plot.right() - d.width(f(ctx, .regular), 11, agora), plot.bottom() + 6, ctx.col(.faint), agora);
}

/// No compacto, o peer escolhido numa folha que sobe de baixo sobre a lista escurecida.
fn folhaPeer(s: *Estado, ctx: *d.Ctx, k: f32) void {
    const dl = ctx.fg;
    const w = ctx.win.w;
    const h = ctx.win.h;
    d.rect(dl, ctx.win, pc.veu(ctx, k), 0);
    const altura = @min(h - 56, if (s.prefs.avancado) @as(f32, 640) else 332);
    const top = h - altura * k;
    const r: Rect = .{ .x = 0, .y = top, .w = w, .h = altura + 24 };
    d.shadow(dl, r, pc.raio(ctx, 20), 28, ctx.col(.shadow));
    d.rectFlags(dl, r, ctx.col(.overlay), pc.raio(ctx, 20), c.ImDrawFlags_RoundCornersTop);
    d.rect(dl, .{ .x = w / 2 - 18, .y = top + 8, .w = 36, .h = 4 }, ctx.col(.faint).alpha(0.45), pc.raio(ctx, 2));
    detalhe(s, ctx, dl, .{ .x = 0, .y = top + 8, .w = w, .h = altura - 8 }, true);
    if (d.hit(ctx, lk.id("folha-fora", 0), .{ .x = 0, .y = 0, .w = w, .h = @max(top, 1) }).clicked or c.ImGui_IsKeyPressed(c.ImGuiKey_Escape))
        s.folha = false;
}

// --- Atividade ----------------------------------------------------------------------------

fn paginaAtividade(s: *Estado, ctx: *d.Ctx, area: Rect, compacto: bool) void {
    const dl = ctx.dl;
    const w = if (compacto) area.w else @min(area.w, 780);
    const r: Rect = .{ .x = area.x + (area.w - w) / 2, .y = area.y, .w = w, .h = area.h };
    if (!compacto) pc.painel(ctx, dl, r, 12);
    const corpo: Rect = .{ .x = r.x, .y = r.y + 6, .w = r.w, .h = r.h - 12 };
    const mapa: Rect = .{ .x = corpo.x + 8, .y = corpo.y + 6 - s.rol_atividade.pos, .w = corpo.w - 16, .h = if (compacto) 260 else 330 };
    s.rol_atividade.atualizarCom(ctx, corpo, mapa);
    c.ImGui_PushClipRect(d.v(corpo.x, corpo.y), d.v(corpo.right(), corpo.bottom()), true);
    defer c.ImGui_PopClipRect();
    const interativo = s.menu == null and s.dialogo == null and s.confirmacao == null;
    const gr = grafo.desenha(&s.grafo, ctx, mapa, s.m, interativo);
    // Um peer clicado no mapa abre na aba Redes, escolhido (no compacto, na folha).
    if (gr.abrir) |ix| {
        s.rede = ix[0];
        s.peer = ix[1];
        mudarAba(s, ctx, .redes);
        if (compacto) s.folha = true;
    }
    var y = gr.fim + 10;
    const lh: f32 = if (compacto) 64 else 58;
    for (s.m.eventos, 0..) |e, i| {
        if (y + lh < corpo.y or y > corpo.bottom()) {
            y += lh;
            continue;
        }
        const linha: Rect = .{ .x = corpo.x + 8, .y = y, .w = corpo.w - 16, .h = lh };
        if (i > 0) d.line(dl, linha.x + 52, y, linha.right() - 12, y, ctx.col(.border), 1);
        const cor = switch (e.tipo) {
            .entrou, .direta => ctx.col(.online),
            .relay => ctx.col(.idle),
            .saiu, .caiu => ctx.col(.faint),
            .voce => ctx.col(.accent),
        };
        const ico = switch (e.tipo) {
            .entrou, .voce => ic.entrar,
            .direta => ic.raio,
            .relay => ic.servidor,
            .saiu, .caiu => ic.fechar,
        };
        d.circle(dl, linha.x + 26, linha.y + lh / 2, 17, cor.alpha(0.13));
        pc.icone(dl, ico, 12, linha.x + 26, linha.y + lh / 2, cor);
        var bt: [128]u8 = undefined;
        const texto = switch (e.tipo) {
            .entrou => lk.i18n.fmt(&bt, "{s} entrou em {s}", "{s} joined {s}", .{ e.quem, e.rede }),
            .saiu => lk.i18n.fmt(&bt, "{s} saiu de {s}", "{s} left {s}", .{ e.quem, e.rede }),
            .direta => lk.i18n.fmt(&bt, "{s}: conexão direta", "{s}: direct connection", .{e.quem}),
            .relay => lk.i18n.fmt(&bt, "{s}: conectado pelo relay", "{s}: connected through the relay", .{e.quem}),
            .caiu => lk.i18n.fmt(&bt, "O canal com {s} caiu", "The channel with {s} dropped", .{e.quem}),
            .voce => lk.i18n.fmt(&bt, "Você entrou em {s}", "You joined {s}", .{e.rede}),
        };
        var b: [24]u8 = undefined;
        var b2: [32]u8 = undefined;
        const quando = lk.i18n.fmt(&b2, "há {s}", "{s} ago", .{pc.duracao(&b, e.minutos)});
        if (compacto) {
            _ = d.textClipped(dl, f(ctx, .medium), 13.5, linha.x + 54, linha.y + 13, ctx.col(.text), texto, linha.w - 64);
            d.text(dl, f(ctx, .regular), 12, linha.x + 54, linha.y + 34, ctx.col(.faint), quando);
        } else {
            const qw = d.width(f(ctx, .regular), 12.5, quando);
            _ = d.textClipped(dl, f(ctx, .medium), 13.5, linha.x + 54, d.centerY(linha, 13.5), ctx.col(.text), texto, linha.w - 80 - qw);
            d.text(dl, f(ctx, .regular), 12.5, linha.right() - 12 - qw, d.centerY(linha, 12.5), ctx.col(.faint), quando);
        }
        y += lh;
    }
    s.rol_atividade.altura = y + s.rol_atividade.pos - corpo.y + 6;
}

// --- Configurações ------------------------------------------------------------------------

fn paginaAjustes(s: *Estado, ctx: *d.Ctx, area: Rect, compacto: bool) void {
    const dl = ctx.dl;
    const w = @min(area.w, 720);
    const x = area.x + (area.w - w) / 2;
    s.rol_ajustes.atualizar(ctx, area);
    c.ImGui_PushClipRect(d.v(area.x - 8, area.y), d.v(area.right() + 8, area.bottom()), true);
    defer c.ImGui_PopClipRect();

    const pad: f32 = if (compacto) 8 else 4;
    var p: comp.Page = .{ .ctx = ctx, .dl = dl, .x = x + pad, .y = area.y + 4 - s.rol_ajustes.pos, .w = w - 2 * pad, .scope = lk.id("ajustes", 0) };
    p.heading(tr("Aparência", "Appearance"));
    p.line(.medium, 13, ctx.col(.muted), tr("Tema", "Theme"), 24);
    p.y = cartoesTema(s, ctx, p.x, p.y, p.w) + 18;
    p.line(.medium, 13, ctx.col(.muted), tr("Modo", "Mode"), 24);
    const modos = [_][]const u8{ tr("Escuro", "Dark"), tr("Claro", "Light"), tr("Sistema", "System") };
    p.segmented(&modos, &s.prefs.modo);

    p.heading(tr("Idioma", "Language"));
    const antes = s.prefs.idioma;
    const idiomas = [_][]const u8{ "Português", "English" };
    p.segmented(&idiomas, &s.prefs.idioma);
    if (s.prefs.idioma != antes) lk.i18n.set(if (s.prefs.idioma == 1) "en" else "pt");

    p.heading(tr("Interface", "Interface"));
    p.toggle(tr("Modo avançado", "Advanced mode"), tr("Mostra os números, a atividade, a rota até cada peer, os detalhes técnicos e o gráfico de latência.", "Shows the stats, the activity tab, the route to each peer, technical details and the latency chart."), &s.prefs.avancado);
    p.toggle(tr("Fechar para a bandeja", "Close to tray"), tr("O botão de fechar esconde a janela; o ícone da bandeja a traz de volta.", "The close button hides the window; the tray icon brings it back."), &s.prefs.fechar_bandeja);
    p.toggle(tr("Abrir minimizado", "Start minimized"), tr("A janela começa escondida na bandeja.", "The window starts hidden in the tray."), &s.prefs.iniciar_minimizado);
    p.toggle(tr("Notificações do sistema", "System notifications"), tr("Avisa quando alguém entra ou sai de uma rede privada pequena. Lobbies públicos e trocas de canal ficam só na aba Atividade.", "Notifies when someone joins or leaves a small private network. Public lobbies and channel changes stay in the Activity tab."), &s.prefs.notificacoes);
    p.toggle(tr("Notificar amigos favoritados", "Notify favorited friends"), tr("Avisa quando um peer marcado com estrela ficar online, mesmo em lobbies grandes ou com as outras notificações desligadas.", "Notifies when a starred peer comes online, even in large lobbies or with general notifications off."), &s.prefs.notificar_favoritos);

    ajustesRedeExtra(s, ctx, &p);
    ajustesEscudo(s, ctx, &p);
    ajustesSenhas(s, ctx, &p);
    ajustesIdentidades(s, ctx, &p);
    ajustesServico(s, ctx, &p);
    ajustesDiagnostico(s, ctx, &p);

    p.heading(tr("Sobre", "About"));
    p.note(tr("larperRadmin 0.1 · motor em Zig, interface com o LarperKit.", "larperRadmin 0.1 · engine in Zig, interface built with LarperKit."));
    const ver_txt = tr("Verificar atualizações", "Check for updates");
    const ver_w = comp.buttonWidth(ctx, ver_txt, .soft);
    if (comp.button(ctx, dl, lk.id("verificar", 0), .{ .x = p.x, .y = p.y + 6, .w = ver_w, .h = 34 }, ver_txt, .{ .kind = .soft })) mandar(s, ctx, "verificar");
    p.y += 48;
    s.rol_ajustes.altura = p.y + s.rol_ajustes.pos - area.y + 12;
}

/// Os temas em cartões, cada um com a tela em miniatura na versão (clara ou escura) em uso.
/// Devolve onde a grade termina.
fn cartoesTema(s: *Estado, ctx: *d.Ctx, x: f32, y: f32, w: f32) f32 {
    const dl = ctx.dl;
    const n = s.temas.len;
    const cols: usize = if (w >= 620) 4 else if (w >= 330) 3 else 2;
    const gap: f32 = 12;
    const cw = (w - gap * @as(f32, @floatFromInt(cols - 1))) / @as(f32, @floatFromInt(cols));
    const ch = @round(cw * 0.66) + 36;
    for (s.temas, 0..) |t, i| {
        const r: Rect = .{ .x = x + @as(f32, @floatFromInt(i % cols)) * (cw + gap), .y = y + @as(f32, @floatFromInt(i / cols)) * (ch + gap), .w = cw, .h = ch };
        const th = if (ctx.th.mode == .light) t.claro else t.escuro;
        const h = d.hit(ctx, lk.id("tema", i), r);
        if (h.clicked) s.prefs.tema = @intCast(i);
        const k = anim.to(anim.id("tema-sel", i), if (s.prefs.tema == i) 1 else 0, 16);
        const hk = anim.to(anim.id("tema-h", i), if (h.hovered) 1 else 0, 18);
        const rr: Rect = .{ .x = r.x, .y = r.y - hk * 2, .w = r.w, .h = r.h };
        d.shadow(dl, rr, pc.raio(ctx, 12), 8 + hk * 6, ctx.col(.shadow).alpha(0.25 + hk * 0.2));
        d.rect(dl, rr, ctx.col(.elevated), pc.raio(ctx, 12));
        miniatura(dl, .{ .x = rr.x + 7, .y = rr.y + 7, .w = rr.w - 14, .h = rr.h - 43 }, th);
        _ = d.textClipped(dl, f(ctx, .semibold), 13, rr.x + 12, rr.bottom() - 27, ctx.col(.text), if (lk.i18n.is("pt")) t.nome else t.nome_en, rr.w - 40);
        d.border(dl, rr, ctx.col(.border).mix(ctx.col(.accent), k), pc.raio(ctx, 12), 1 + k);
        if (k > 0.01) {
            d.circle(dl, rr.right() - 18, rr.bottom() - 20, 9 * k, ctx.col(.accent));
            pc.icone(dl, "\u{f00c}", 9 * k, rr.right() - 18, rr.bottom() - 20, ctx.col(.accent_text));
        }
    }
    const rows = (n + cols - 1) / cols;
    return y + @as(f32, @floatFromInt(rows)) * (ch + gap) - gap;
}

/// A tela em miniatura com as cores de `th`: cabeçalho com as abas, a lista e o detalhe.
fn miniatura(dl: *c.ImDrawList, r: Rect, th: *const lk.theme.Theme) void {
    d.rect(dl, r, th.c(.bg), 8);
    // Um tema de vidro (superfície translúcida) mostra a luz que fica atrás dos cartões.
    if (th.c(.surface).a < 0.6) c.ImDrawList_AddRectFilledMultiColor(dl, d.v(r.x, r.y), d.v(r.right(), r.bottom()), th.c(.accent).alpha(0.55).u(), th.c(.link).alpha(0.15).u(), th.c(.accent).alpha(0.1).u(), th.role(3).alpha(0.45).u());
    const u = r.h * 0.17;
    d.rectFlags(dl, .{ .x = r.x, .y = r.y, .w = r.w, .h = u }, th.c(.sidebar), 8, c.ImDrawFlags_RoundCornersTop);
    d.rect(dl, .{ .x = r.x + u * 0.3, .y = r.y + u * 0.25, .w = u * 0.5, .h = u * 0.5 }, th.c(.accent), u * 0.15);
    d.rect(dl, .{ .x = r.x + u * 1.2, .y = r.y + u * 0.3, .w = r.w * 0.28, .h = u * 0.4 }, th.c(.elevated), u * 0.2);
    d.rect(dl, .{ .x = r.x + u * 1.25, .y = r.y + u * 0.35, .w = r.w * 0.11, .h = u * 0.3 }, th.c(.surface), u * 0.15);
    const lp: Rect = .{ .x = r.x + r.w * 0.05, .y = r.y + r.h * 0.26, .w = r.w * 0.47, .h = r.h * 0.66 };
    d.rect(dl, lp, th.c(.surface), 5);
    const lh = lp.h / 5;
    for (0..4) |i| {
        const ly = lp.y + lh * 0.6 + @as(f32, @floatFromInt(i)) * lh;
        if (i == 0) d.rect(dl, .{ .x = lp.x + 3, .y = ly - lh * 0.4, .w = lp.w - 6, .h = lh * 0.8 }, th.c(.selected), 3);
        d.circle(dl, lp.x + lh * 0.55, ly, @max(1.5, lh * 0.16), if (i == 2) th.c(.idle) else th.c(.online));
        d.rect(dl, .{ .x = lp.x + lh, .y = ly - 1.5, .w = lp.w * (0.45 - 0.05 * @as(f32, @floatFromInt(i % 2))), .h = 3 }, th.c(.text).alpha(0.55), 1.5);
    }
    const dp: Rect = .{ .x = lp.right() + r.w * 0.04, .y = lp.y, .w = r.right() - lp.right() - r.w * 0.09, .h = lp.h };
    d.rect(dl, dp, th.c(.surface), 5);
    d.circle(dl, dp.x + dp.h * 0.18, dp.y + dp.h * 0.2, dp.h * 0.1, th.c(.accent).alpha(0.35));
    d.rect(dl, .{ .x = dp.x + dp.h * 0.34, .y = dp.y + dp.h * 0.15, .w = dp.w * 0.45, .h = 3 }, th.c(.text).alpha(0.6), 1.5);
    d.rect(dl, .{ .x = dp.x + dp.h * 0.34, .y = dp.y + dp.h * 0.24, .w = dp.w * 0.3, .h = 2.5 }, th.c(.muted).alpha(0.6), 1.25);
    d.rect(dl, .{ .x = dp.x + dp.w * 0.1, .y = dp.bottom() - dp.h * 0.25, .w = dp.w * 0.32, .h = dp.h * 0.13 }, th.c(.accent), 3);
}

/// As linhas de varredura do terminal, bem leves, por cima de tudo.
fn varredura(ctx: *d.Ctx) void {
    var y: f32 = 0;
    const cor = ctx.col(.text).alpha(if (ctx.th.mode == .dark) 0.025 else 0.035);
    while (y < ctx.win.h) : (y += 3) d.line(ctx.fg, 0, y, ctx.win.w, y, cor, 1);
}

// --- Botão direito e ordem das redes ---------------------------------------------------------

fn abrirMenu(s: *Estado, ctx: *d.Ctx, alvo: Alvo) void {
    s.menu = .{ .alvo = alvo, .x = ctx.mouse.x, .y = ctx.mouse.y };
    s.menu_desde = ctx.now_ms;
    _ = anim.to(anim.id("menu-abre", 0), 0, 1);
}

const Acao = enum { copiar_ip, copiar_ipv6, copiar_nome, copiar_lan, ping, reconectar, enviar_arquivo, favoritar, apelidar, abrir, recolher, pausar, subir, descer, sair, aprovar, dar_admin, tirar_admin, expulsar, excluir, permitir, convidado, proibir, liberar, convite };
const ItemMenu = struct { acao: Acao, icone: []const u8, nome: []const u8, perigo: bool = false, linha: bool = false };

/// O menu do botão direito: copiar o IP de cara, como no Radmin, e o resto do que dá para
/// fazer com o peer, a rede ou este computador.
fn menuContexto(s: *Estado, ctx: *d.Ctx, m: Menu) void {
    var itens: [16]ItemMenu = undefined;
    var n: usize = 0;
    const add = struct {
        fn f_(lista_: *[16]ItemMenu, n_: *usize, it: ItemMenu) void {
            if (n_.* >= lista_.len) return;
            lista_[n_.*] = it;
            n_.* += 1;
        }
    }.f_;
    switch (m.alvo) {
        .peer => |rp| {
            const p = &s.m.redes[rp[0]].peers[rp[1]];
            add(&itens, &n, .{ .acao = .copiar_ip, .icone = ic.copiar, .nome = tr("Copiar IP", "Copy IP") });
            if (p.lan_porta > 0) add(&itens, &n, .{ .acao = .copiar_lan, .icone = ic.jogo, .nome = tr("Copiar IP:porta LAN", "Copy LAN IP:port") });
            add(&itens, &n, .{ .acao = .copiar_nome, .icone = ic.copiar, .nome = tr("Copiar nome", "Copy name") });
            add(&itens, &n, .{ .acao = .ping, .icone = ic.sinal, .nome = "Ping", .linha = true });
            add(&itens, &n, .{ .acao = .reconectar, .icone = ic.atualizar, .nome = tr("Reconectar rota", "Reconnect route") });
            if (p.rid != 0 and (p.rota == .direta or p.rota == .relay)) {
                add(&itens, &n, .{ .acao = .enviar_arquivo, .icone = ic.enviar, .nome = tr("Enviar arquivo", "Send file") });
            }
            if (p.rid != 0) {
                add(&itens, &n, .{ .acao = .favoritar, .icone = ic.estrela, .nome = if (s.extras.favorito(p.rid)) tr("Desfavoritar", "Unfavorite") else tr("Favoritar", "Favorite") });
                add(&itens, &n, .{ .acao = .apelidar, .icone = ic.lapis, .nome = tr("Definir apelido", "Set nickname") });
            }
            add(&itens, &n, .{ .acao = .abrir, .icone = ic.ajustes, .nome = tr("Ver detalhes", "Show details") });
            // Quem administra a rede gerencia os membros dela.
            if (s.m.redes[rp[0]].admin) {
                if (p.pendente) {
                    add(&itens, &n, .{ .acao = .aprovar, .icone = ic.entrar, .nome = tr("Aprovar entrada", "Approve join"), .linha = true });
                    add(&itens, &n, .{ .acao = .expulsar, .icone = ic.fechar, .nome = tr("Recusar e expulsar", "Reject and kick"), .perigo = true });
                } else {
                    if (p.admin)
                        add(&itens, &n, .{ .acao = .tirar_admin, .icone = ic.cadeado, .nome = tr("Tirar administrador", "Remove admin"), .linha = true })
                    else
                        add(&itens, &n, .{ .acao = .dar_admin, .icone = ic.cadeado, .nome = tr("Tornar administrador", "Make admin"), .linha = true });
                    add(&itens, &n, .{ .acao = .expulsar, .icone = ic.fechar, .nome = tr("Expulsar da rede", "Kick from network"), .perigo = true });
                }
                add(&itens, &n, .{ .acao = .permitir, .icone = ic.escudo, .nome = tr("Permitir sempre", "Allow always"), .linha = true });
                add(&itens, &n, .{ .acao = .convidado, .icone = ic.relogio, .nome = tr("Convidado por 2 h", "Guest for 2 h") });
                add(&itens, &n, .{ .acao = .proibir, .icone = ic.fechar, .nome = tr("Remover da lista", "Remove from allowlist") });
            }
        },
        .rede => |ri| {
            add(&itens, &n, .{ .acao = .copiar_nome, .icone = ic.copiar, .nome = tr("Copiar nome da rede", "Copy network name") });
            add(&itens, &n, .{ .acao = .pausar, .icone = if (s.m.redes[ri].pausada) ic.play else ic.pausar, .nome = if (s.m.redes[ri].pausada) tr("Retomar rede", "Resume network") else tr("Pausar rede", "Pause network") });
            add(&itens, &n, .{ .acao = .recolher, .icone = ic.camadas, .nome = if (estaFechada(s, ri)) tr("Expandir", "Expand") else tr("Recolher", "Collapse") });
            add(&itens, &n, .{ .acao = .subir, .icone = ic.cima, .nome = tr("Mover para cima", "Move up"), .linha = true });
            add(&itens, &n, .{ .acao = .descer, .icone = ic.baixo, .nome = tr("Mover para baixo", "Move down") });
            add(&itens, &n, .{ .acao = .convite, .icone = ic.globo, .nome = tr("Convite / QR", "Invite / QR"), .linha = true });
            if (s.m.redes[ri].admin) add(&itens, &n, .{ .acao = .liberar, .icone = ic.escudo, .nome = tr("Abrir para todos", "Allow everyone") });
            add(&itens, &n, .{ .acao = .sair, .icone = ic.fechar, .nome = tr("Sair da rede", "Leave network"), .perigo = true, .linha = true });
            if (s.m.redes[ri].admin) add(&itens, &n, .{ .acao = .excluir, .icone = ic.fechar, .nome = tr("Excluir rede", "Delete network"), .perigo = true });
        },
        .eu => {
            add(&itens, &n, .{ .acao = .copiar_ip, .icone = ic.copiar, .nome = tr("Copiar IP", "Copy IP") });
            add(&itens, &n, .{ .acao = .copiar_ipv6, .icone = ic.copiar, .nome = tr("Copiar IPv6", "Copy IPv6") });
            add(&itens, &n, .{ .acao = .copiar_nome, .icone = ic.copiar, .nome = tr("Copiar nome", "Copy name") });
        },
    }

    const dl = ctx.fg;
    const ih: f32 = 32;
    var w: f32 = 200;
    var hgt: f32 = 12;
    for (itens[0..n]) |it| {
        w = @max(w, d.width(f(ctx, .medium), 13, it.nome) + 64);
        hgt += ih + (if (it.linha) @as(f32, 9) else 0);
    }
    // Numa janela mais estreita que o menu, a borda esquerda ganha (o `clamp` exigiria
    // limites em ordem).
    const x = @max(6, @min(m.x, ctx.win.w - w - 6));
    const y = if (m.y + hgt > ctx.win.h - 6) @max(6, m.y - hgt) else m.y;
    const k = anim.to(anim.id("menu-abre", 0), 1, 22);
    const caixa: Rect = .{ .x = x, .y = y, .w = w, .h = hgt };
    const start = dl.*.VtxBuffer.Size;
    d.shadow(dl, caixa, pc.raio(ctx, 10), 18, ctx.col(.shadow));
    d.rect(dl, caixa, ctx.col(.overlay), pc.raio(ctx, 10));
    d.border(dl, caixa, ctx.col(.border), pc.raio(ctx, 10), 1);
    var iy = y + 6;
    var escolhido: ?Acao = null;
    for (itens[0..n], 0..) |it, i| {
        if (it.linha) {
            d.line(dl, x + 10, iy + 4, x + w - 10, iy + 4, ctx.col(.border), 1);
            iy += 9;
        }
        const r: Rect = .{ .x = x + 5, .y = iy, .w = w - 10, .h = ih };
        const h = d.hit(ctx, lk.id("menu-item", i), r);
        const hk = anim.to(anim.id("menu-h", i), if (h.hovered) 1 else 0, 24);
        const cor = if (it.perigo) ctx.col(.danger) else ctx.col(.text);
        if (hk > 0.01) d.rect(dl, r, (if (it.perigo) ctx.col(.danger).alpha(0.12) else ctx.col(.hover).mix(ctx.col(.accent), 0.25).alpha(1.6)).alpha(hk), pc.raio(ctx, 7));
        pc.icone(dl, it.icone, 11, r.x + 16, r.y + r.h / 2, if (it.perigo) cor else ctx.col(.muted).mix(ctx.col(.text), hk));
        d.text(dl, f(ctx, .medium), 13, r.x + 34, d.centerY(r, 13), cor, it.nome);
        if (h.clicked) escolhido = it.acao;
        iy += ih;
    }
    d.transformVerts(dl, start, d.v(m.x, m.y), 0.96 + 0.04 * k, (1 - k) * -4, k);

    const fora = !caixa.contains(ctx.mouse.x, ctx.mouse.y);
    const novo = ctx.now_ms == s.menu_desde;
    if (escolhido) |a| {
        s.menu = null;
        executar(s, ctx, m.alvo, a);
    } else if (c.ImGui_IsKeyPressed(c.ImGuiKey_Escape) or (!novo and fora and (c.ImGui_IsMouseClicked(0) or c.ImGui_IsMouseClicked(1)))) {
        s.menu = null;
    }
}

fn executar(s: *Estado, ctx: *d.Ctx, alvo: Alvo, a: Acao) void {
    switch (alvo) {
        .peer => |rp| {
            const p = &s.m.redes[rp[0]].peers[rp[1]];
            switch (a) {
                .copiar_ip => copiar(s, ctx, p.ip),
                .copiar_ipv6 => copiar(s, ctx, p.ipv6),
                .copiar_nome => copiar(s, ctx, p.nome),
                .copiar_lan => {
                    var lb: [64]u8 = undefined;
                    const addr = std.fmt.bufPrint(&lb, "{s}:{d}", .{ p.ip, p.lan_porta }) catch p.ip;
                    copiar(s, ctx, addr);
                },
                .favoritar => {
                    const fav = s.extras.alternarFavorito(p.rid);
                    avisar(s, ctx, if (fav) tr("Peer favoritado", "Peer favorited") else tr("Removido dos favoritos", "Removed from favorites"));
                },
                .apelidar => abrirApelido(s, ctx, p.rid, s.extras.apelido(p.rid) orelse ""),
                .reconectar => {
                    if (enviar(s, ctx, .{ .cmd = "reconectar", .rede = s.m.redes[rp[0]].nome, .rid = p.rid }))
                        avisar(s, ctx, tr("Reconectando, preferindo a rota direta…", "Reconnecting, preferring the direct route…"));
                },
                .enviar_arquivo => abrirArquivo(s, ctx, p.rid, s.extras.apelido(p.rid) orelse p.nome),
                .ping => pingar(s, ctx, s.m.redes[rp[0]].nome, p.rid),
                // Aprovar um pendente é o `revogar_admin` do protocolo: papel 0 → 1.
                .dar_admin, .tirar_admin, .aprovar => _ = enviar(s, ctx, .{ .cmd = "admin", .rede = s.m.redes[rp[0]].nome, .rid = p.rid, .valor = a == .dar_admin }),
                .permitir, .convidado, .proibir => _ = enviar(s, ctx, .{
                    .cmd = if (a == .proibir) "proibir" else "permitir",
                    .rede = s.m.redes[rp[0]].nome,
                    .nome = p.nome,
                    .rid = p.rid,
                    .segundos = if (a == .convidado) 2 * 60 * 60 else 0,
                }),
                .expulsar => {
                    var b: [200]u8 = undefined;
                    confirmar(s, ctx, "expulsar", s.m.redes[rp[0]].nome, p.rid, lk.i18n.fmt(&b, "Expulsar {s} de {s}?", "Kick {s} from {s}?", .{ p.nome, s.m.redes[rp[0]].nome }), tr("Expulsar", "Kick"));
                },
                .abrir => {
                    s.rede = rp[0];
                    s.peer = rp[1];
                    if (s.compacto_antes orelse false) s.folha = true;
                },
                else => {},
            }
        },
        .rede => |ri| switch (a) {
            .copiar_nome => copiar(s, ctx, s.m.redes[ri].nome),
            .pausar => _ = enviar(s, ctx, .{ .cmd = "pausar", .rede = s.m.redes[ri].nome, .valor = !s.m.redes[ri].pausada }),
            .recolher => alternarFechada(s, ri),
            .subir => mover(s, ri, -1),
            .descer => mover(s, ri, 1),
            .convite => abrirConvite(s, ctx, ri),
            .liberar => _ = enviar(s, ctx, .{ .cmd = "liberar", .rede = s.m.redes[ri].nome }),
            .sair => {
                var b: [200]u8 = undefined;
                confirmar(s, ctx, "sair", s.m.redes[ri].nome, 0, lk.i18n.fmt(&b, "Sair de {s}? Para voltar, precisa entrar de novo (e da senha, se for privada).", "Leave {s}? To come back you have to join again (with the password, if it's private).", .{s.m.redes[ri].nome}), tr("Sair", "Leave"));
            },
            .excluir => {
                var b: [200]u8 = undefined;
                confirmar(s, ctx, "excluir", s.m.redes[ri].nome, 0, lk.i18n.fmt(&b, "Excluir {s} para todo mundo? Não dá para desfazer.", "Delete {s} for everyone? This can't be undone.", .{s.m.redes[ri].nome}), tr("Excluir", "Delete"));
            },
            else => {},
        },
        .eu => switch (a) {
            .copiar_ip => copiar(s, ctx, s.m.eu.ip),
            .copiar_ipv6 => copiar(s, ctx, s.m.eu.ipv6),
            .copiar_nome => copiar(s, ctx, s.m.eu.nome),
            else => {},
        },
    }
}

/// Muda a rede `ri` de lugar na lista, `delta` posições para cima (-1) ou para baixo (1). Só
/// entre as que a ordem guarda (`pr.max_redes`): as de depois ficam na ordem do daemon.
fn mover(s: *Estado, ri: usize, delta: i32) void {
    const n = @min(s.m.redes.len, s.prefs.ordem.len);
    if (ri >= n) return;
    const ordem = s.prefs.ordem[0..n];
    const i = std.mem.findScalar(u8, ordem, @intCast(ri)) orelse return;
    const j = @as(i64, @intCast(i)) + delta;
    if (j < 0 or j >= n) return;
    std.mem.swap(u8, &ordem[i], &ordem[@intCast(j)]);
}

/// Segurando o cabeçalho de uma rede: passou de alguns pixels, vira arrasto, e a rede troca
/// de lugar com a vizinha quando o mouse passa do meio dela.
fn arrastar(s: *Estado, ctx: *d.Ctx) void {
    const ri = s.arrasto orelse return;
    if (!c.ImGui_IsMouseDown(0)) {
        s.arrasto = null;
        s.arrastando = false;
        return;
    }
    if (@abs(ctx.mouse.y - s.arrasto_y0) > 6) s.arrastando = true;
    if (!s.arrastando) return;
    c.ImGui_SetMouseCursor(c.ImGuiMouseCursor_ResizeNS);
    const n = @min(s.m.redes.len, s.prefs.ordem.len);
    if (ri >= n) return;
    const ordem = s.prefs.ordem[0..n];
    const i = std.mem.findScalar(u8, ordem, @intCast(ri)) orelse return;
    if (i > 0 and ctx.mouse.y < s.grupo_y[ordem[i - 1]]) mover(s, ri, -1);
    if (i + 1 < n and ctx.mouse.y > s.grupo_y[ordem[i + 1]]) mover(s, ri, 1);
}

/// O texto e a cor do estado da conexão: o que o daemon conta, ou o botão de ligar nos dados
/// de exemplo.
fn estadoConexao(s: *Estado, ctx: *d.Ctx) struct { []const u8, Rgba } {
    if (s.m.exemplo) return if (s.ligado) .{ tr("Conectado", "Connected"), ctx.col(.online) } else .{ tr("Desconectado", "Disconnected"), ctx.col(.faint) };
    return switch (s.m.conexao) {
        .online => .{ tr("Conectado", "Connected"), ctx.col(.online) },
        .sem_daemon => .{ tr("Serviço parado", "Service stopped"), ctx.col(.faint) },
        .desligado => .{ tr("Desconectado", "Disconnected"), ctx.col(.faint) },
        .conectando, .exemplo => .{ tr("Conectando…", "Connecting…"), ctx.col(.idle) },
        .espera => .{ tr("Reconectando…", "Reconnecting…"), ctx.col(.idle) },
        .sem_identidade => .{ tr("Sem identidade: registre este computador", "No identity: register this computer"), ctx.col(.faint) },
        .parado => .{ tr("Desconectado: a identidade entrou em outro lugar", "Disconnected: signed in elsewhere"), ctx.col(.danger) },
    };
}

// --- Avisos e utilidades -----------------------------------------------------------------

fn casaPeer(s: *const Estado, p: *const mo.Peer, q: []const u8) bool {
    if (std.ascii.findIgnoreCase(p.nome, q) != null or std.mem.find(u8, p.ip, q) != null) return true;
    if (s.extras.apelido(p.rid)) |ap| return std.ascii.findIgnoreCase(ap, q) != null;
    return false;
}

// --- Serviço ------------------------------------------------------------------------------

fn pedirServico(s: *Estado, ctx: *d.Ctx, a: AcaoServico) void {
    const f_ = s.acao_servico orelse return;
    // O que deu errado vem contado de lá (o systemd habilitou mas não subiu, por exemplo).
    if (f_(s.comando_ctx, a)) |erro| return avisar(s, ctx, erro);
    avisar(s, ctx, switch (a) {
        .iniciar => tr("Iniciando o serviço…", "Starting the service…"),
        .parar => tr("Serviço parado", "Service stopped"),
        .reiniciar => tr("Reiniciando o serviço…", "Restarting the service…"),
        .com_sistema => tr("O serviço vai subir junto com a sua sessão", "The service will start with your session"),
        .sem_sistema => tr("O serviço não sobe mais sozinho", "The service won't start on its own anymore"),
        .instalar_unidade => tr("Serviço systemd instalado, ativado e rodando", "systemd service installed, enabled and running"),
        .permissao => tr("Permissão dada: reiniciando o serviço…", "Permission granted: restarting the service…"),
        .permitir_dns => tr("Permissão do DNS instalada: aplicando de novo…", "DNS permission installed: applying again…"),
    });
}

fn mandar(s: *Estado, ctx: *d.Ctx, cmd: []const u8) void {
    _ = enviar(s, ctx, .{ .cmd = cmd });
}

/// O nome de um perfil `<nome>-<rid>` (o daemon guarda assim), sem o RID.
fn rotuloPerfil(perfil: []const u8) []const u8 {
    const i = std.mem.findScalarLast(u8, perfil, '-') orelse return perfil;
    if (i == 0 or i + 1 == perfil.len) return perfil;
    for (perfil[i + 1 ..]) |ch| if (!std.ascii.isDigit(ch)) return perfil;
    return perfil[0..i];
}

/// Uma linha de texto da página que quebra em vez de cortar: na janela estreita, o fim da frase
/// desce para a linha de baixo.
fn linhaQuebrada(p: *comp.Page, wt: d.Weight, size: f32, cor: Rgba, t: []const u8, avanco: f32) void {
    const h = comp.wrapText(p.dl, p.font(wt), size, p.x, p.y, p.w, t, 6, cor);
    p.markText(.{ .x = p.x, .y = p.y, .w = @min(d.width(p.font(wt), size, t), p.w), .h = h });
    p.y += @round(@max(avanco, h + avanco - size * 1.4));
}

/// O motivo de o DNS `.larper` não pegar (o código que o daemon conta, `dns.Falha`).
fn textoDnsErro(cod: []const u8) []const u8 {
    const eq = std.mem.eql;
    return if (eq(u8, cod, "sem_permissao"))
        tr("O systemd-resolved só deixa mudar o DNS com permissão. \"Permitir\" pede a senha uma vez e instala uma regra do polkit que vale só para as interfaces larperN.", "systemd-resolved only lets the DNS change with permission. \"Allow\" asks for your password once and installs a polkit rule that only covers the larperN interfaces.")
    else if (eq(u8, cod, "sem_resolvectl"))
        tr("Este sistema não usa o systemd-resolved: não há onde pendurar o .larper.", "This system doesn't use systemd-resolved: there's nowhere to hook .larper into.")
    else if (eq(u8, cod, "recusou"))
        tr("O resolvectl recusou a configuração (o motivo está no log do larperd).", "resolvectl refused the configuration (the reason is in the larperd log).")
    else if (eq(u8, cod, "sem_interface"))
        tr("Esperando a interface virtual subir.", "Waiting for the virtual interface to come up.")
    else if (eq(u8, cod, "porta_53"))
        tr("O Windows só manda consultas DNS para a porta 53, que só abre com o serviço rodando como administrador.", "Windows only sends DNS queries to port 53, which only opens with the service running as administrator.")
    else if (eq(u8, cod, "nrpt"))
        tr("O Windows recusou a regra de DNS (NRPT).", "Windows refused the DNS rule (NRPT).")
    else if (eq(u8, cod, "porta"))
        tr("O servidor DNS local não abriu: as portas 53 e 15353 estão ocupadas.", "The local DNS server didn't open: ports 53 and 15353 are taken.")
    else
        tr("O sistema não aceitou o DNS.", "The system didn't accept the DNS.");
}

fn textoSemServico() []const u8 {
    return tr("O serviço larperd não está rodando", "The larperd service isn't running");
}

/// Manda um comando ao daemon; sem ele, o balão diz que o serviço não está rodando.
fn enviar(s: *Estado, ctx: *d.Ctx, cmd: larper.ipc.Comando) bool {
    if (s.comando) |f_| if (f_(s.comando_ctx, cmd)) return true;
    avisar(s, ctx, textoSemServico());
    return false;
}

fn ajustesRedeExtra(s: *Estado, ctx: *d.Ctx, p: *comp.Page) void {
    const rodando = s.m.conexao != .sem_daemon and !s.m.exemplo;
    p.heading(tr("Rede e Jogo", "Network & Gaming"));
    if (!rodando) {
        p.note(tr("Inicie o serviço para configurar DNS mágico, QoS e painel web.", "Start the service to configure Magic DNS, QoS and the web dashboard."));
        return;
    }

    // 1. DNS mágico (.larper) — Linux & Windows.
    var dns_on = s.m.dns_magico;
    p.toggle(
        tr("DNS mágico (.larper)", "Magic DNS (.larper)"),
        tr("Resolve nomes e apelidos dos peers automaticamente (ex.: joao.larper → 26.x.x.x) no Linux (systemd-resolved) e no Windows (NRPT).", "Resolves peer names and nicknames automatically (e.g. john.larper → 26.x.x.x) on Linux (systemd-resolved) and Windows (NRPT)."),
        &dns_on,
    );
    if (dns_on != s.m.dns_magico) _ = enviar(s, ctx, .{ .cmd = "dns", .valor = dns_on });
    if (s.m.dns_magico) {
        var db: [160]u8 = undefined;
        const msg = if (s.m.dns_ativo)
            lk.i18n.fmt(&db, "DNS ativo em {s} · use <nome>.larper nos jogos", "DNS active at {s} · use <name>.larper in games", .{s.m.dns_endereco})
        else if (s.m.dns_erro.len > 0)
            textoDnsErro(s.m.dns_erro)
        else if (s.m.dns_endereco.len > 0)
            lk.i18n.fmt(&db, "Escutando em {s} (aguardando registro no sistema)", "Listening at {s} (waiting for OS registration)", .{s.m.dns_endereco})
        else
            tr("Ativando servidor DNS local…", "Starting local DNS server…");
        linhaQuebrada(p, .regular, 12, if (s.m.dns_ativo) ctx.col(.online) else if (s.m.dns_erro.len > 0) ctx.col(.danger) else ctx.col(.idle), msg, 24);
        // O systemd-resolved pede permissão: a regra do polkit resolve de uma vez.
        if (builtin.os.tag == .linux and std.mem.eql(u8, s.m.dns_erro, "sem_permissao")) {
            if (p.buttonSoft(tr("Permitir (pede a senha uma vez)", "Allow (asks for your password once)"))) pedirServico(s, ctx, .permitir_dns);
        }
    }

    // 2. Prioridade no roteador (DSCP / QoS).
    var dscp_on = s.m.dscp;
    p.toggle(
        tr("Prioridade no roteador (DSCP / QoS)", "Router priority (DSCP / QoS)"),
        tr("Marca os pacotes do túnel com DSCP EF (tráfego interativo) para diminuir lag spikes quando a internet da casa está carregada.", "Marks tunnel sockets with DSCP EF (interactive traffic) to reduce lag spikes when the home connection is busy."),
        &dscp_on,
    );
    if (dscp_on != s.m.dscp) _ = enviar(s, ctx, .{ .cmd = "dscp", .valor = dscp_on });

    // 3. Painel Web local (ver pelo celular).
    var web_on = s.m.web_ativo;
    p.toggle(
        tr("Painel Web local (ver pelo celular)", "Local Web dashboard (view on phone)"),
        tr("Abre uma página leve na sua rede Wi-Fi para ver quem entrou, ping ao vivo e servidores LAN pelo celular enquanto joga em tela cheia.", "Serves a lightweight page on your local Wi-Fi so you can check peers, live ping and LAN servers from your phone while gaming fullscreen."),
        &web_on,
    );
    if (web_on != s.m.web_ativo) _ = enviar(s, ctx, .{ .cmd = "web", .valor = web_on });
    if (s.m.web_ativo and s.m.web_url.len > 0) {
        const cp_lbl = tr("Copiar URL", "Copy URL");
        const cw = comp.buttonWidth(ctx, cp_lbl, .soft);
        const url_r: Rect = .{ .x = p.x, .y = p.y, .w = @max(120, p.w - cw - 10), .h = 34 };
        d.rect(p.dl, url_r, ctx.col(.elevated), pc.raio(ctx, 9));
        d.border(p.dl, url_r, ctx.col(.border), pc.raio(ctx, 9), 1);
        pc.icone(p.dl, ic.celular, 12, url_r.x + 15, url_r.y + 17, ctx.col(.accent));
        _ = d.textClipped(p.dl, fm(ctx, .medium), 12.5, url_r.x + 30, d.centerY(url_r, 12.5), ctx.col(.text), s.m.web_url, url_r.w - 40);
        if (comp.button(ctx, p.dl, lk.id("web-copiar-url", 0), .{ .x = p.x + p.w - cw, .y = p.y, .w = cw, .h = 34 }, cp_lbl, .{ .kind = .soft })) {
            copiar(s, ctx, s.m.web_url);
        }
        p.y += 44;
    }
}

fn ajustesEscudo(s: *Estado, ctx: *d.Ctx, p: *comp.Page) void {
    const rodando = s.m.conexao != .sem_daemon and !s.m.exemplo;
    p.heading(tr("Segurança", "Security"));
    if (!rodando) {
        p.note(tr("Inicie o serviço para configurar o escudo de redes públicas.", "Start the service to configure the public network shield."));
        return;
    }
    // O campo acompanha as portas do daemon quando elas mudam lá (aplicadas, ou um daemon que
    // subiu de novo com as dele); enquanto não mudam, o que foi digitado fica.
    const portas = s.m.escudo_portas[0..@min(s.m.escudo_portas.len, s.escudo_visto.len)];
    const mudou = if (s.escudo_visto_len) |n| !std.mem.eql(u8, s.escudo_visto[0..n], portas) else true;
    if (mudou) {
        @memset(s.escudo_portas[0..], 0);
        const n = @min(portas.len, s.escudo_portas.len - 1);
        @memcpy(s.escudo_portas[0..n], portas[0..n]);
        @memcpy(s.escudo_visto[0..portas.len], portas);
        s.escudo_visto_len = portas.len;
    }
    var esc = s.m.escudo;
    p.toggle(
        tr("Escudo em redes públicas", "Public network shield"),
        tr("Bloqueia conexões novas vindas de desconhecidos em lobbies públicos (SSH, Samba, serviços locais), liberando só respostas do que você iniciou e as portas de jogo abaixo.", "Blocks unsolicited inbound connections from strangers in public lobbies (SSH, Samba, local services), allowing only replies to outbound traffic and the game ports below."),
        &esc,
    );
    if (esc != s.m.escudo) _ = enviar(s, ctx, .{ .cmd = "escudo", .valor = esc, .nome = std.mem.sliceTo(&s.escudo_portas, 0) });
    var bbl: [96]u8 = undefined;
    if (s.m.escudo) {
        linhaQuebrada(p, .regular, 12, ctx.col(.online), lk.i18n.fmt(&bbl, "Escudo ativo · {d} pacote(s) bloqueado(s)", "Shield active · {d} packet(s) blocked", .{s.m.escudo_bloqueados}), 22);
    }
    linhaQuebrada(p, .medium, 12.5, ctx.col(.muted), tr("Portas de jogo liberadas (separadas por vírgula)", "Allowed game ports (comma-separated)"), 22);
    const save_txt = tr("Aplicar", "Apply");
    const sw = comp.buttonWidth(ctx, save_txt, .soft);
    const enter_p = pc.campo(ctx, p.dl, .{ .x = p.x, .y = p.y, .w = @max(120, p.w - sw - 10), .h = 36 }, "##escudo-portas", &s.escudo_portas, "25565, 7777", ic.escudo, .{});
    const clicou_p = comp.button(ctx, p.dl, lk.id("escudo-salvar", 0), .{ .x = p.x + p.w - sw, .y = p.y, .w = sw, .h = 36 }, save_txt, .{ .kind = .soft });
    if (enter_p or clicou_p) _ = enviar(s, ctx, .{ .cmd = "escudo", .valor = s.m.escudo, .nome = std.mem.sliceTo(&s.escudo_portas, 0) });
    p.y += 46;
}

/// As senhas de rede guardadas neste computador (para o convite e para entrar de novo), cada
/// uma com o "esquecer". Não depende do daemon: é coisa da janela.
fn ajustesSenhas(s: *Estado, ctx: *d.Ctx, p: *comp.Page) void {
    linhaQuebrada(p, .medium, 12.5, ctx.col(.muted), tr("Senhas de rede guardadas neste computador", "Network passwords saved on this computer"), 22);
    if (s.extras.n_senhas == 0) {
        p.note(tr("Nenhuma. A senha de uma rede fica guardada quando você entra nela ou a cria (só se der certo).", "None. A network's password is saved when you join or create it (only if it works)."));
        return;
    }
    var ix = p.x;
    var iy = p.y;
    var esquecer: ?usize = null;
    for (s.extras.senhas[0..s.extras.n_senhas], 0..) |*sr, i| {
        const nome = sr.nome();
        const iw = @min(p.w, d.width(f(ctx, .medium), 12, nome) + 52);
        if (ix + iw > p.x + p.w and ix > p.x) {
            ix = p.x;
            iy += 34;
        }
        const ir: Rect = .{ .x = ix, .y = iy, .w = iw, .h = 28 };
        d.rect(p.dl, ir, ctx.col(.elevated), pc.raio(ctx, 14));
        d.border(p.dl, ir, ctx.col(.border), pc.raio(ctx, 14), 1);
        pc.icone(p.dl, ic.cadeado, 10, ir.x + 13, ir.y + 14, ctx.col(.faint));
        _ = d.textClipped(p.dl, f(ctx, .medium), 12, ir.x + 24, d.centerY(ir, 12), ctx.col(.text), nome, iw - 52);
        const xr: Rect = .{ .x = ir.right() - 26, .y = ir.y + 3, .w = 22, .h = 22 };
        const hx = d.hit(ctx, lk.id("senha-esquecer", i), xr);
        if (hx.hovered) d.rect(p.dl, xr, ctx.col(.danger).alpha(0.14), pc.raio(ctx, 11));
        pc.icone(p.dl, ic.fechar, 9.5, xr.x + 11, xr.y + 11, if (hx.hovered) ctx.col(.danger) else ctx.col(.faint));
        d.tip(ctx, xr, tr("Esquecer esta senha", "Forget this password"), hx.hovered);
        if (hx.clicked) esquecer = i;
        ix += iw + 8;
    }
    p.y = iy + 40;
    if (esquecer) |i| {
        var nb: [96]u8 = undefined;
        const nome = s.extras.senhas[i].nome();
        const n = @min(nome.len, nb.len);
        @memcpy(nb[0..n], nome[0..n]);
        s.extras.esquecerSenhaRede(nb[0..n]);
        avisar(s, ctx, tr("Senha esquecida", "Password forgotten"));
    }
}

fn ajustesIdentidades(s: *Estado, ctx: *d.Ctx, p: *comp.Page) void {
    const rodando = s.m.conexao != .sem_daemon and !s.m.exemplo;
    p.heading(tr("Identidade e Backup", "Identity & Backup"));
    if (!rodando) {
        p.note(tr("Inicie o serviço para gerenciar identidades e backups cifrados.", "Start the service to manage identities and encrypted backups."));
        return;
    }
    var b_at: [128]u8 = undefined;
    const ativa_lbl = if (s.m.eu.nome.len > 0)
        lk.i18n.fmt(&b_at, "Ativa: {s} ({s})", "Active: {s} ({s})", .{ s.m.eu.nome, s.m.eu.ip })
    else
        tr("Nenhuma identidade registrada ainda", "No identity registered yet");
    linhaQuebrada(p, .medium, 13, ctx.col(.text), ativa_lbl, 24);

    // Lista de perfis salvos (troca com 1 clique).
    if (s.m.identidades.len > 0) {
        linhaQuebrada(p, .regular, 12, ctx.col(.muted), tr("Trocar de identidade (reinicia o serviço automaticamente):", "Switch identity (restarts service automatically):"), 22);
        var ix = p.x;
        var iy = p.y;
        for (s.m.identidades, 0..) |id_nome, i| {
            const eh_ativa = std.mem.eql(u8, id_nome, s.m.identidade_ativa);
            const rotulo = rotuloPerfil(id_nome);
            const iw = d.width(f(ctx, .medium), 12, rotulo) + 28;
            if (ix + iw > p.x + p.w and ix > p.x) {
                ix = p.x;
                iy += 34;
            }
            const ir: Rect = .{ .x = ix, .y = iy, .w = iw, .h = 28 };
            const hi = d.hit(ctx, lk.id("id-perfil", i), ir);
            const bg = if (eh_ativa) ctx.col(.accent).alpha(0.2) else if (hi.hovered) ctx.col(.hover).alpha(1.4) else ctx.col(.elevated);
            const bd = if (eh_ativa) ctx.col(.accent).alpha(0.6) else ctx.col(.border);
            d.rect(p.dl, ir, bg, pc.raio(ctx, 14));
            d.border(p.dl, ir, bd, pc.raio(ctx, 14), 1);
            pc.icone(p.dl, if (eh_ativa) ic.check else ic.usuario, 10, ir.x + 12, ir.y + 14, if (eh_ativa) ctx.col(.accent) else ctx.col(.muted));
            d.text(p.dl, f(ctx, .medium), 12, ir.x + 22, d.centerY(ir, 12), ctx.col(.text), rotulo);
            if (rotulo.len != id_nome.len) d.tip(ctx, ir, id_nome, hi.hovered);
            if (hi.clicked and !eh_ativa and enviar(s, ctx, .{ .cmd = "trocar_identidade", .nome = id_nome }))
                comecarPedido(s, ctx.now_ms, .trocar_identidade, "");
            ix += iw + 8;
        }
        p.y = iy + 38;
    }

    // Criar nova identidade (mantendo a atual arquivada).
    linhaQuebrada(p, .medium, 12.5, ctx.col(.muted), tr("Criar nova identidade (mantém a atual salva)", "Create new identity (keeps current one saved)"), 22);
    const criar_txt = tr("Criar e trocar", "Create & switch");
    const cw = comp.buttonWidth(ctx, criar_txt, .soft);
    const enter_id = pc.campo(ctx, p.dl, .{ .x = p.x, .y = p.y, .w = @max(120, p.w - cw - 10), .h = 36 }, "##nova-id", &s.nova_id_nome, tr("Nome da nova identidade", "New identity name"), ic.usuario, .{});
    const clicou_id = comp.button(ctx, p.dl, lk.id("criar-nova-id", 0), .{ .x = p.x + p.w - cw, .y = p.y, .w = cw, .h = 36 }, criar_txt, .{ .kind = .soft });
    if (enter_id or clicou_id) {
        const nm = std.mem.trim(u8, std.mem.sliceTo(&s.nova_id_nome, 0), " ");
        if (nm.len == 0) {
            avisar(s, ctx, tr("Digite o nome da nova identidade", "Type the new identity name"));
        } else if (enviar(s, ctx, .{ .cmd = "nova_identidade", .nome = nm })) {
            comecarPedido(s, ctx.now_ms, .nova_identidade, "");
            avisar(s, ctx, tr("Registrando nova identidade…", "Registering new identity…"));
            @memset(s.nova_id_nome[0..], 0);
        }
    }
    p.y += 46;

    // Backup / restauração cifrado (Argon2id + AES-256-GCM).
    linhaQuebrada(p, .medium, 12.5, ctx.col(.muted), tr("Backup cifrado da identidade (cofre)", "Encrypted identity backup (vault)"), 22);
    _ = pc.campo(ctx, p.dl, .{ .x = p.x, .y = p.y, .w = p.w, .h = 36 }, "##bk-arq", &s.backup_arq, tr("Caminho do arquivo (vazio: Documentos, ao exportar)", "File path (empty: Documents, on export)"), ic.download, .{});
    p.y += 42;
    _ = pc.campo(ctx, p.dl, .{ .x = p.x, .y = p.y, .w = p.w, .h = 36 }, "##bk-senha", &s.backup_senha, tr("Senha do cofre (mínimo 8 caracteres)", "Vault password (min. 8 characters)"), ic.cadeado, .{ .senha = true });
    p.y += 44;
    const exp_txt = tr("Exportar cofre", "Export vault");
    const imp_txt = tr("Importar cofre", "Import vault");
    const ew = comp.buttonWidth(ctx, exp_txt, .soft);
    const iw_b = comp.buttonWidth(ctx, imp_txt, .soft);
    // O caminho vai absoluto: o daemon grava o cofre, a janela grava os extras ao lado dele
    // depois que o daemon confirma, e cada um tem a sua pasta de trabalho.
    if (comp.button(ctx, p.dl, lk.id("bk-exp", 0), .{ .x = p.x, .y = p.y, .w = ew, .h = 34 }, exp_txt, .{ .kind = .soft })) {
        const pw = std.mem.sliceTo(&s.backup_senha, 0);
        var cb: [1024]u8 = undefined;
        if (pw.len < 8) {
            avisar(s, ctx, tr("A senha do cofre precisa de pelo menos 8 caracteres", "Vault password needs at least 8 characters"));
        } else if (caminhoCofre(&cb, std.mem.sliceTo(&s.backup_arq, 0), s.m.eu.nome)) |arq| {
            if (enviar(s, ctx, .{ .cmd = "exportar_identidade", .arquivo = arq, .senha = pw })) comecarPedido(s, ctx.now_ms, .exportar_identidade, arq);
        } else avisar(s, ctx, tr("Não achei a pasta para o backup: informe o caminho", "Couldn't find a folder for the backup: enter the path"));
    }
    if (comp.button(ctx, p.dl, lk.id("bk-imp", 0), .{ .x = p.x + ew + 10, .y = p.y, .w = iw_b, .h = 34 }, imp_txt, .{ .kind = .soft })) {
        const digitado = std.mem.trim(u8, std.mem.sliceTo(&s.backup_arq, 0), " ");
        const pw = std.mem.sliceTo(&s.backup_senha, 0);
        var cb: [1024]u8 = undefined;
        if (digitado.len == 0 or pw.len == 0) {
            avisar(s, ctx, tr("Informe o arquivo e a senha do backup", "Enter the backup file and password"));
        } else if (caminhoCofre(&cb, digitado, "")) |arq| {
            if (enviar(s, ctx, .{ .cmd = "importar_identidade", .arquivo = arq, .senha = pw })) comecarPedido(s, ctx.now_ms, .importar_identidade, arq);
        } else avisar(s, ctx, tr("Caminho do backup inválido", "Invalid backup path"));
    }
    p.y += 44;
}

/// O caminho absoluto do cofre. Vazio: a pasta de documentos (ou a pessoal), com o nome da
/// identidade; "~/" e caminhos relativos partem da pasta pessoal.
fn caminhoCofre(buf: []u8, digitado: []const u8, nome: []const u8) ?[]const u8 {
    const t = std.mem.trim(u8, digitado, " \t\"'");
    if (std.fs.path.isAbsolute(t)) {
        if (t.len > buf.len) return null;
        @memcpy(buf[0..t.len], t);
        return buf[0..t.len];
    }
    // As pastas da SDL já terminam no separador.
    const casa = pastaUsuario(c.SDL_FOLDER_HOME) orelse return null;
    if (t.len == 0) {
        var nb: [64]u8 = undefined;
        const docs = pastaUsuario(c.SDL_FOLDER_DOCUMENTS) orelse casa;
        return std.fmt.bufPrint(buf, "{s}backup-{s}.larperid", .{ docs, nomeArquivo(&nb, nome) }) catch null;
    }
    const resto = if (std.mem.startsWith(u8, t, "~/") or std.mem.startsWith(u8, t, "~\\")) t[2..] else t;
    return std.fmt.bufPrint(buf, "{s}{s}", .{ casa, resto }) catch null;
}

fn pastaUsuario(qual: c.SDL_Folder) ?[]const u8 {
    const pz = c.SDL_GetUserFolder(qual) orelse return null;
    return std.mem.span(pz);
}

/// Um nome que serve de arquivo: letras, números, "-", "_" e "."; o resto vira "_".
fn nomeArquivo(buf: []u8, nome: []const u8) []const u8 {
    const n = @min(nome.len, buf.len);
    if (n == 0) return "identidade";
    for (nome[0..n], buf[0..n]) |ch, *o| o.* = if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.') ch else '_';
    return buf[0..n];
}

fn comecarPedido(s: *Estado, now_ms: i64, tipo: Pedido.Tipo, arquivo: []const u8) void {
    var p: Pedido = .{ .cmd = tipo, .desde = now_ms };
    p.arquivo_len = @min(arquivo.len, p.arquivo_buf.len);
    @memcpy(p.arquivo_buf[0..p.arquivo_len], arquivo[0..p.arquivo_len]);
    s.pedido = p;
}

fn ajustesDiagnostico(s: *Estado, ctx: *d.Ctx, p: *comp.Page) void {
    p.heading(tr("Diagnóstico e Log", "Diagnostics & Log"));
    const ver_lbl = if (s.ver_log) tr("Ocultar log", "Hide log") else tr("Ver log do daemon", "View daemon log");
    const cop_lbl = tr("Copiar diagnóstico", "Copy diagnostics");
    const rel_lbl = tr("Testar self-ping / relay", "Test self-ping / relay");
    const vw = comp.buttonWidth(ctx, ver_lbl, .soft);
    const cw = comp.buttonWidth(ctx, cop_lbl, .soft);
    const rw = comp.buttonWidth(ctx, rel_lbl, .soft);
    if (comp.button(ctx, p.dl, lk.id("diag-ver", 0), .{ .x = p.x, .y = p.y, .w = vw, .h = 34 }, ver_lbl, .{ .kind = .soft })) {
        s.ver_log = !s.ver_log;
        s.log_ms = 0;
    }
    if (comp.button(ctx, p.dl, lk.id("diag-copiar", 0), .{ .x = p.x + vw + 10, .y = p.y, .w = cw, .h = 34 }, cop_lbl, .{ .kind = .soft })) {
        if (s.ler_log) |f_log| {
            const log_txt = f_log(s.comando_ctx, &s.log_buf);
            s.log_len = log_txt.len;
        }
        var diag_buf: [8192]u8 = undefined;
        const cnt = s.m.contar();
        const txt = std.fmt.bufPrintSentinel(
            &diag_buf,
            "larperRadmin diagnóstico\nConexão: {s} | IP: {s} | Rede virtual: {s}\nPeers: {d} diretos, {d} relay, {d}/{d} online | Escudo: {s} ({d} bloq.)\n--- larperd.log ---\n{s}\n",
            .{
                @tagName(s.m.conexao),
                s.m.eu.ip,
                if (s.m.rede_virtual.len > 0) s.m.rede_virtual else "?",
                cnt.diretas,
                cnt.relay,
                cnt.online,
                cnt.total,
                if (s.m.escudo) "on" else "off",
                s.m.escudo_bloqueados,
                s.log_buf[0..s.log_len],
            },
            0,
        ) catch "";
        if (txt.len > 0) {
            _ = c.SDL_SetClipboardText(txt.ptr);
            avisar(s, ctx, tr("Diagnóstico e log copiados", "Diagnostics and log copied"));
        }
    }
    // O terceiro botão cabe na mesma linha, ou desce para a de baixo.
    const na_linha = p.x + vw + 10 + cw + 10 + rw <= p.x + p.w;
    if (!na_linha) p.y += 42;
    const rel_x = if (na_linha) p.x + vw + 10 + cw + 10 else p.x;
    if (comp.button(ctx, p.dl, lk.id("diag-relay", 0), .{ .x = rel_x, .y = p.y, .w = rw, .h = 34 }, rel_lbl, .{ .kind = .soft })) {
        if (enviar(s, ctx, .{ .cmd = "testar_relay" })) avisar(s, ctx, tr("Rodando self-ping via relay (~10 s)…", "Running relay self-ping (~10 s)…"));
    }
    p.y += 44;

    if (s.ver_log) {
        if (s.ler_log) |f_log| {
            if (ctx.now_ms - s.log_ms >= 1500) {
                s.log_ms = ctx.now_ms;
                s.log_len = f_log(s.comando_ctx, &s.log_buf).len;
            }
        }
        const box_h: f32 = 220;
        const box: Rect = .{ .x = p.x, .y = p.y, .w = p.w, .h = box_h };
        d.rect(p.dl, box, ctx.col(.bg).alpha(0.85), pc.raio(ctx, 10));
        d.border(p.dl, box, ctx.col(.border), pc.raio(ctx, 10), 1);
        const log_txt = s.log_buf[0..s.log_len];
        if (log_txt.len == 0) {
            d.text(p.dl, fm(ctx, .regular), 11.5, box.x + 12, box.y + 12, ctx.col(.faint), tr("Nenhum log disponível ainda.", "No log available yet."));
        } else {
            // Mostra as últimas 13 linhas que cabem na caixa.
            var linhas: [13][]const u8 = undefined;
            var nl: usize = 0;
            var it = std.mem.splitBackwardsScalar(u8, std.mem.trimEnd(u8, log_txt, "\r\n"), '\n');
            while (it.next()) |l| {
                if (nl == linhas.len) break;
                linhas[nl] = std.mem.trimEnd(u8, l, "\r");
                nl += 1;
            }
            var ly = box.y + 10;
            var i: usize = nl;
            while (i > 0) {
                i -= 1;
                const cor = if (std.mem.startsWith(u8, linhas[i], "warning") or std.mem.startsWith(u8, linhas[i], "error"))
                    ctx.col(.idle)
                else
                    ctx.col(.muted);
                _ = d.textClipped(p.dl, fm(ctx, .regular), 11, box.x + 10, ly, cor, linhas[i], box.w - 20);
                ly += 15.5;
            }
        }
        p.y += box_h + 12;
    }
}

/// A seção do serviço nas configurações: o estado, iniciar, parar e reiniciar, subir com a
/// janela ou com o sistema, e a descoberta de jogos na LAN.
fn ajustesServico(s: *Estado, ctx: *d.Ctx, p: *comp.Page) void {
    p.heading(tr("Serviço", "Service"));
    const rodando = s.m.conexao != .sem_daemon and !s.m.exemplo;
    const st, const cor = estadoConexao(s, ctx);
    var b: [128]u8 = undefined;
    const linha = if (rodando) lk.i18n.fmt(&b, "larperd rodando · {s}", "larperd running · {s}", .{st}) else tr("larperd parado", "larperd stopped");
    d.circle(p.dl, p.x + 4, p.y + 9, 4, if (rodando) cor else ctx.col(.faint));
    d.text(p.dl, f(ctx, .medium), 13.5, p.x + 16, p.y + 1, ctx.col(.text), linha);
    p.y += 30;
    if (rodando) {
        if (p.buttonSoft(tr("Reiniciar", "Restart"))) pedirServico(s, ctx, .reiniciar);
        p.sameLine();
        if (p.button(tr("Parar", "Stop"), true)) pedirServico(s, ctx, .parar);
    } else if (s.servico_existe) {
        if (p.button(tr("Iniciar", "Start"), false)) pedirServico(s, ctx, .iniciar);
    } else p.note(tr("O larperd não está na pasta da janela.", "larperd isn't in the window's folder."));
    p.toggle(tr("Iniciar com a janela", "Start with the window"), tr("Se o serviço não estiver rodando, a janela o sobe quando abre.", "If the service isn't running, the window starts it when it opens."), &s.prefs.servico_auto);
    if (s.tem_unidade) {
        var com = s.com_sistema;
        p.toggle(tr("Iniciar com o sistema", "Start with the system"), tr("O systemd sobe o serviço quando você entra, mesmo sem a janela.", "systemd starts the service when you log in, even without the window."), &com);
        if (com != s.com_sistema) pedirServico(s, ctx, if (com) .com_sistema else .sem_sistema);
    } else if (builtin.os.tag == .linux and s.servico_existe) {
        const inst_txt = tr("Instalar serviço systemd (--user)", "Install systemd --user service");
        const iw = comp.buttonWidth(ctx, inst_txt, .soft);
        if (comp.button(ctx, p.dl, lk.id("instalar-unidade", 0), .{ .x = p.x, .y = p.y + 4, .w = iw, .h = 34 }, inst_txt, .{ .kind = .soft })) {
            pedirServico(s, ctx, .instalar_unidade);
        }
        p.y += 46;
    }
    if (rodando) {
        var lan = s.m.lan;
        p.toggle(tr("Descoberta de jogos na LAN", "LAN game discovery"), tr("Manda o broadcast e o multicast desta máquina pela rede virtual, para os jogos acharem as partidas dos outros. Vale ao reiniciar o serviço.", "Sends this machine's broadcast and multicast through the virtual network so games find each other's matches. Applies after restarting the service."), &lan);
        if (lan != s.m.lan) _ = enviar(s, ctx, .{ .cmd = "lan", .valor = lan });
    }
}

// --- Entrar em rede ----------------------------------------------------------------------

/// O resultado dos comandos chega como aviso do daemon: vira o balão, e responde o pedido que
/// esperava por ele (fecha ou não o diálogo, confirma ou desfaz o pedido de identidade). O
/// main chama a cada estado, antes do quadro (e com a janela escondida também).
pub fn processarDaemon(s: *Estado, now_ms: i64) void {
    if (s.dialogo) |*dg| if (dg.esperando) {
        // A busca começou (+1) e o resultado chegou (+1): a lista em `s.m.busca` é a desta
        // busca, não uma sobra da anterior.
        if (dg.buscando and s.m.busca_versao >= dg.busca_versao + 2) {
            dg.esperando = false;
            dg.buscando = false;
        } else {
            const prazo: i64 = if (dg.buscando) prazo_busca_ms else prazo_pedido_ms;
            if (now_ms - dg.desde > prazo) {
                if (dg.buscando)
                    dg.falhar(tr("O servidor não respondeu à busca", "The server didn't answer the search"))
                else
                    dg.falhar(tr("O servidor não respondeu a tempo", "The server didn't answer in time"));
            } else anim.at(dg.desde + prazo + 1);
        }
    };
    // Um pedido de identidade sem resposta que se possa ligar a ele (daemon sem a etiqueta,
    // e o daemon não saiu): passou o prazo, deixa de valer.
    if (s.pedido) |p| if (!p.confirmado and now_ms - p.desde > prazo_identidade_ms) {
        s.pedido = null;
    };
    if (s.m.exemplo) return;
    const m = s.m;
    const n = m.aviso_n;
    defer s.aviso_visto = n;
    // O primeiro modelo real (ou o primeiro de um daemon novo) traz o último aviso de antes:
    // já é velho.
    const visto = s.aviso_visto orelse return;
    if (n <= visto or m.aviso.len == 0) return;
    // O ping se vê na latência da lista e do detalhe: o aviso de cada um (o -t manda um por
    // segundo) não vira balão.
    if (std.mem.eql(u8, m.aviso_cmd, "ping")) return;
    if (s.dialogo) |*dg| if (dg.esperando) {
        // Só o aviso deste pedido conta: um aviso de outra coisa (um arquivo que chegou, um
        // ping) não fecha o diálogo como se a entrada tivesse dado certo.
        if (dg.buscando) {
            // A busca não fecha o diálogo: os resultados aparecem na lista dele.
            if (avisoDe(m, "buscar", "")) {
                dg.esperando = false;
                dg.buscando = false;
                if (!m.aviso_ok) dg.falhar(m.aviso);
            }
        } else if (avisoDe(m, cmdDoDialogo(dg), redeDoDialogo(dg))) {
            if (m.aviso_ok) {
                concluirEntrada(s, dg);
                s.dialogo = null;
            } else dg.falhar(m.aviso);
        }
    };
    avisarEm(s, now_ms, m.aviso);
    if (s.pedido) |*p| if (avisoDoPedido(m, p)) {
        if (!m.aviso_ok) {
            s.pedido = null;
        } else if (p.reinicia()) {
            // O daemon vai sair para reiniciar com a identidade nova: `daemonCaiu` sobe o novo.
            p.confirmado = true;
        } else {
            // O cofre está salvo: os extras vão ao lado dele (sem as senhas de rede).
            var ab: [1024]u8 = undefined;
            const arq = ab[0..p.arquivo_len];
            @memcpy(arq, p.arquivo());
            s.pedido = null;
            const io = s.io orelse return;
            if (!pr.exportarExtrasSidecar(io, &s.extras, arq))
                avisarEm(s, now_ms, tr("Cofre salvo, mas os apelidos e favoritos não foram gravados ao lado dele", "Vault saved, but nicknames and favorites weren't written next to it"));
        }
    };
}

/// O daemon saiu (a conexão caiu). Devolve se é o reinício que um pedido de identidade
/// esperava: o aviso de sucesso chegou, ou o daemon saiu enquanto o pedido valia (ele só sai
/// sozinho quando dá certo). Com o cofre importado, restaura os extras que vieram ao lado dele.
pub fn daemonCaiu(s: *Estado, now_ms: i64) bool {
    const p = s.pedido orelse return false;
    s.pedido = null;
    if (!p.reinicia() or (!p.confirmado and now_ms - p.desde > prazo_identidade_ms)) return false;
    if (p.cmd == .importar_identidade) if (s.io) |io| {
        if (pr.importarExtrasSidecar(io, &s.extras, p.arquivo()))
            avisarEm(s, now_ms, tr("Apelidos, favoritos e recentes do backup restaurados", "Nicknames, favorites and recents restored from the backup"));
    };
    return true;
}

/// Se o aviso de agora é a resposta a `cmd` (sobre `rede`, se houver). Com a etiqueta do
/// daemon (`aviso_cmd`/`aviso_rede`), por ela. Sem (um daemon que ainda não manda), pelo nome
/// da rede no texto, que todo resultado de entrar e criar traz; o registro só acontece sem
/// identidade, quando não há outro pedido em curso; a busca se resolve pela `busca_versao`.
fn avisoDe(m: *const mo.Modelo, cmd: []const u8, rede: []const u8) bool {
    if (m.aviso_cmd.len > 0) {
        if (!std.mem.eql(u8, m.aviso_cmd, cmd)) return false;
        return rede.len == 0 or m.aviso_rede.len == 0 or std.ascii.eqlIgnoreCase(m.aviso_rede, rede);
    }
    if (std.mem.eql(u8, cmd, "registrar")) return true;
    if (rede.len > 0) return std.ascii.findIgnoreCase(m.aviso, rede) != null;
    return false;
}

/// O aviso de agora responde o pedido de identidade ou de cofre? Sem a etiqueta, o cofre
/// salvo se reconhece pelo caminho dele no texto; a identidade, pela saída do daemon
/// (`daemonCaiu`).
fn avisoDoPedido(m: *const mo.Modelo, p: *const Pedido) bool {
    if (m.aviso_cmd.len > 0) return std.mem.eql(u8, m.aviso_cmd, @tagName(p.cmd));
    return p.cmd == .exportar_identidade and p.arquivo_len > 0 and std.mem.find(u8, m.aviso, p.arquivo()) != null;
}

fn cmdDoDialogo(dg: *const Dialogo) []const u8 {
    return switch (dg.tipo) {
        .registrar => "registrar",
        .criar => "criar",
        else => "entrar",
    };
}

fn redeDoDialogo(dg: *const Dialogo) []const u8 {
    if (dg.tipo == .registrar) return "";
    return std.mem.trim(u8, std.mem.sliceTo(&dg.nome, 0), " ");
}

/// O daemon confirmou a entrada (ou a criação): só agora a rede vai para os recentes, e a
/// senha (se houve) fica guardada para o convite e para entrar de novo. Uma senha errada
/// nunca chega aqui, e não substitui a certa.
fn concluirEntrada(s: *Estado, dg: *const Dialogo) void {
    if (dg.tipo == .registrar) return;
    const nome = redeDoDialogo(dg);
    const senha = std.mem.sliceTo(&dg.senha, 0);
    s.extras.registrarRecente(nome, senha.len > 0);
    if (senha.len > 0) s.extras.salvarSenhaRede(nome, senha);
}

/// Manda o pedido do diálogo; sem daemon, o erro fica no diálogo.
fn enviarDoDialogo(s: *Estado, dg: *Dialogo, cmd: larper.ipc.Comando) bool {
    if (s.comando) |f_| if (f_(s.comando_ctx, cmd)) return true;
    dg.falhar(textoSemServico());
    return false;
}

fn esperarResposta(dg: *Dialogo, now_ms: i64, buscando: bool) void {
    dg.erro_len = 0;
    dg.esperando = true;
    dg.buscando = buscando;
    dg.desde = now_ms;
}

/// Por que não dá para falar com o servidor agora (null: a sessão está de pé).
fn semSessao(s: *const Estado) ?[]const u8 {
    return switch (s.m.conexao) {
        .online => null,
        .sem_daemon => textoSemServico(),
        else => tr("Sem conexão com o servidor agora", "No connection to the server right now"),
    };
}

/// Pede ao daemon uma busca de redes públicas com o texto do campo de busca.
fn pedirBusca(s: *Estado, ctx: *d.Ctx, dg: *Dialogo, cursor: u64) void {
    // Sem sessão, o daemon recusaria na hora sem mexer na busca: a lista esperaria à toa.
    if (semSessao(s)) |erro| return dg.falhar(erro);
    const texto = std.mem.trim(u8, std.mem.sliceTo(&dg.busca_texto, 0), " ");
    dg.busca_versao = s.m.busca_versao;
    dg.busca_iniciada = true;
    if (cursor == 0) {
        dg.rol_busca.pos = 0;
        dg.rol_busca.alvo = 0;
    }
    if (!enviarDoDialogo(s, dg, .{ .cmd = "buscar", .busca = texto, .cursor = cursor })) return;
    esperarResposta(dg, ctx.now_ms, true);
}

fn pedirEntrada(s: *Estado, ctx: *d.Ctx, dg: *Dialogo) void {
    const nome = std.mem.trim(u8, std.mem.sliceTo(&dg.nome, 0), " ");
    const senha = std.mem.sliceTo(&dg.senha, 0);
    if (dg.tipo == .registrar) {
        if (nome.len == 0) return dg.falhar(tr("Digite o nome deste computador", "Type this computer's name"));
        if (!enviarDoDialogo(s, dg, .{ .cmd = "registrar", .nome = nome })) return;
        return esperarResposta(dg, ctx.now_ms, false);
    }
    if (nome.len == 0) return dg.falhar(tr("Digite o nome da rede", "Type the network name"));
    if (!std.unicode.utf8ValidateSlice(nome))
        return dg.falhar(tr("O nome veio corrompido; busque a rede de novo", "The name came corrupted; search for the network again"));
    if (dg.tipo == .criar and senha.len > 0 and senha.len < 6) return dg.falhar(tr("A senha precisa de pelo menos 6 caracteres", "The password needs at least 6 characters"));
    // Sem sessão, o daemon recusaria com um aviso que não cita a rede (e o diálogo não o
    // reconheceria como a resposta).
    if (semSessao(s)) |erro| return dg.falhar(erro);
    const cmd = if (dg.tipo == .criar) "criar" else "entrar";
    // Os recentes e a senha só são guardados quando o daemon confirmar (`concluirEntrada`).
    if (!enviarDoDialogo(s, dg, .{ .cmd = cmd, .rede = nome, .senha = if (senha.len > 0) senha else null })) return;
    esperarResposta(dg, ctx.now_ms, false);
}

/// Abre a confirmação de uma ação destrutiva; o comando só vai ao daemon no "sim".
fn confirmar(s: *Estado, ctx: *d.Ctx, cmd: []const u8, rede: []const u8, rid: u64, texto: []const u8, botao: []const u8) void {
    if (s.m.exemplo) return avisar(s, ctx, tr("Estes são dados de exemplo", "This is sample data"));
    var cf: Confirmacao = .{ .cmd = cmd, .rid = rid, .botao = botao, .aberta_em = ctx.now_ms };
    cf.rede_len = @min(rede.len, cf.rede_buf.len);
    @memcpy(cf.rede_buf[0..cf.rede_len], rede[0..cf.rede_len]);
    cf.texto_len = @min(texto.len, cf.texto_buf.len);
    @memcpy(cf.texto_buf[0..cf.texto_len], texto[0..cf.texto_len]);
    s.confirmacao = cf;
}

fn abrirApelido(s: *Estado, ctx: *d.Ctx, rid: u64, atual: []const u8) void {
    var dg: Dialogo = .{ .tipo = .apelido, .alvo_rid = rid, .aberto_em = ctx.now_ms };
    const n = @min(atual.len, dg.nome.len - 1);
    @memcpy(dg.nome[0..n], atual[0..n]);
    s.dialogo = dg;
}

/// A casca de um diálogo: o véu sobre a tela, a caixa centrada (que sobe um pouco ao abrir),
/// a sombra e a borda. `start`: onde os vértices da caixa começam, para `entradaCasca`.
const Casca = struct { r: Rect, start: c_int };

fn casca(ctx: *d.Ctx, k: f32, w: f32, h: f32) Casca {
    const dl = ctx.dl;
    d.rect(dl, ctx.win, pc.veu(ctx, k), 0);
    const r: Rect = .{ .x = (ctx.win.w - w) / 2, .y = (ctx.win.h - h) / 2 + (1 - k) * 14, .w = w, .h = h };
    const start = dl.*.VtxBuffer.Size;
    const rad = pc.raio(ctx, 16);
    d.shadow(dl, r, rad, 28, ctx.col(.shadow));
    d.rect(dl, r, ctx.col(.overlay), rad);
    d.border(dl, r, ctx.col(.border), rad, 1);
    return .{ .r = r, .start = start };
}

/// Ao abrir, o diálogo cresce e aparece (depois de desenhado o conteúdo).
fn entradaCasca(ctx: *d.Ctx, cs: Casca, k: f32) void {
    if (k < 0.999) d.transformVerts(ctx.dl, cs.start, d.v(ctx.win.w / 2, ctx.win.h / 2), 0.97 + 0.03 * k, 0, k);
}

/// Um clique fora da caixa (menos no quadro em que ela abriu: o clique que abre não fecha).
fn cliqueFora(ctx: *d.Ctx, r: Rect, aberto_em: i64) bool {
    return !r.contains(ctx.mouse.x, ctx.mouse.y) and c.ImGui_IsMouseClicked(0) and ctx.now_ms != aberto_em;
}

fn dialogoApelido(s: *Estado, ctx: *d.Ctx, dg: *Dialogo, k: f32) void {
    const dl = ctx.dl;
    const w = @min(@as(f32, 400), ctx.win.w - 32);
    const cs = casca(ctx, k, w, 200);
    const r = cs.r;
    const pad: f32 = 22;
    pc.icone(dl, ic.lapis, 14, r.x + pad + 9, r.y + pad + 10, ctx.col(.accent));
    d.text(dl, f(ctx, .semibold), 16.5, r.x + pad + 26, r.y + pad, ctx.col(.text), tr("Apelido local", "Local nickname"));
    d.text(dl, f(ctx, .regular), 12, r.x + pad, r.y + pad + 28, ctx.col(.muted), tr("Só aparece para você. Deixe vazio para voltar ao nome original.", "Only visible to you. Leave empty to restore the original name."));
    const enter = pc.campo(ctx, dl, .{ .x = r.x + pad, .y = r.y + pad + 56, .w = w - 2 * pad, .h = 40 }, "##apelido", &dg.nome, tr("Ex.: João (Host)", "e.g. John (Host)"), ic.lapis, .{ .focar = ctx.now_ms == dg.aberto_em });
    const by = r.bottom() - pad - 38;
    const ok_txt = tr("Salvar", "Save");
    const ok_w = comp.buttonWidth(ctx, ok_txt, .primary);
    const cancel_txt = tr("Cancelar", "Cancel");
    const cancel_w = comp.buttonWidth(ctx, cancel_txt, .soft);
    const ok_r: Rect = .{ .x = r.right() - pad - ok_w, .y = by, .w = ok_w, .h = 38 };
    const cancel = comp.button(ctx, dl, lk.id("ap-cancel", 0), .{ .x = ok_r.x - 10 - cancel_w, .y = by, .w = cancel_w, .h = 38 }, cancel_txt, .{ .kind = .soft });
    const ok = comp.button(ctx, dl, lk.id("ap-ok", 0), ok_r, ok_txt, .{});
    entradaCasca(ctx, cs, k);
    if (ok or enter) {
        const ap = std.mem.sliceTo(&dg.nome, 0);
        s.extras.definirApelido(dg.alvo_rid, ap);
        // Sem daemon agora, o apelido vai quando ele voltar (o main manda todos ao conectar).
        if (s.comando) |f_| _ = f_(s.comando_ctx, .{ .cmd = "apelido", .rid = dg.alvo_rid, .nome = s.extras.apelido(dg.alvo_rid) orelse "" });
        avisar(s, ctx, tr("Apelido atualizado", "Nickname updated"));
        s.dialogo = null;
        return;
    }
    if (cancel or cliqueFora(ctx, r, dg.aberto_em) or c.ImGui_IsKeyPressed(c.ImGuiKey_Escape)) s.dialogo = null;
}

// --- Transferências de arquivo ------------------------------------------------------------

/// Uma linha de peer desenhada no quadro, para achar em quem um arquivo foi solto.
const AlvoArq = struct { rid: u64, r: Rect };

fn peerPorRid(s: *const Estado, rid: u64) ?*const mo.Peer {
    for (s.m.redes) |*r| for (r.peers) |*p| if (p.rid == rid) return p;
    return null;
}

/// O apelido local, o nome que o daemon conta, ou "?".
fn nomePeer(s: *const Estado, rid: u64, do_daemon: []const u8) []const u8 {
    if (s.extras.apelido(rid)) |a| return a;
    if (do_daemon.len > 0) return do_daemon;
    return if (peerPorRid(s, rid)) |p| p.nome else "?";
}

/// Para mandar um arquivo a um peer: o seletor de arquivos do sistema; sem ele (sem portal no
/// Linux, por exemplo), o arq à mão.
fn abrirArquivo(s: *Estado, ctx: *d.Ctx, rid: u64, nome: []const u8) void {
    if (s.escolher_arquivo) |f_| if (f_(rid)) return;
    abrirCaminhoArquivo(s, ctx.now_ms, rid, nome);
}

fn abrirCaminhoArquivo(s: *Estado, now_ms: i64, rid: u64, nome: []const u8) void {
    var dg: Dialogo = .{ .tipo = .enviar_arquivo, .alvo_rid = rid, .aberto_em = now_ms };
    const n = @min(nome.len, dg.alvo_nome.len);
    @memcpy(dg.alvo_nome[0..n], nome[0..n]);
    dg.alvo_nome_len = n;
    s.dialogo = dg;
}

/// O main conta o arquivo que o seletor do sistema devolveu.
pub fn arquivoEscolhido(s: *Estado, now_ms: i64, rid: u64, arq: []const u8) void {
    mandarArquivo(s, now_ms, rid, arq);
}

/// O seletor do sistema não abriu: a janela pede o arq.
pub fn seletorFalhou(s: *Estado, now_ms: i64, rid: u64) void {
    abrirCaminhoArquivo(s, now_ms, rid, nomePeer(s, rid, ""));
}

/// Um arquivo solto em (x, y): vai para o peer da linha embaixo do ponto, ou para o escolhido.
pub fn arquivoSolto(s: *Estado, now_ms: i64, x: f32, y: f32, arq: []const u8) void {
    const rid = for (s.alvos[0..s.n_alvos]) |a| {
        if (a.r.contains(x, y)) break a.rid;
    } else if (selecionado(s)) |e| e.peer.rid else 0;
    if (rid == 0) return avisarEm(s, now_ms, tr("Solte o arquivo em cima de um amigo da lista", "Drop the file on a friend in the list"));
    const p = peerPorRid(s, rid) orelse return;
    var b: [160]u8 = undefined;
    if (p.rota != .direta and p.rota != .relay)
        return avisarEm(s, now_ms, lk.i18n.fmt(&b, "{s} está sem túnel agora", "{s} has no tunnel right now", .{nomePeer(s, rid, p.nome)}));
    mandarArquivo(s, now_ms, rid, arq);
}

/// Pede ao daemon que ofereça `arq` a `rid`; o cartão da transferência mostra o resto.
fn mandarArquivo(s: *Estado, now_ms: i64, rid: u64, arq: []const u8) void {
    var b: [200]u8 = undefined;
    const ok = if (s.comando) |f_| f_(s.comando_ctx, .{ .cmd = "enviar_arquivo", .rid = rid, .arquivo = arq }) else false;
    if (!ok) return avisarEm(s, now_ms, textoSemServico());
    s.dock_oculto = false;
    avisarEm(s, now_ms, lk.i18n.fmt(&b, "{s} oferecido a {s}: esperando aceitar", "{s} offered to {s}: waiting for them to accept", .{ std.fs.path.basename(arq), nomePeer(s, rid, "") }));
}

fn dialogoArquivo(s: *Estado, ctx: *d.Ctx, dg: *Dialogo, k: f32) void {
    const dl = ctx.dl;
    const w = @min(@as(f32, 460), ctx.win.w - 32);
    const cs = casca(ctx, k, w, 244);
    const r = cs.r;
    const pad: f32 = 22;
    pc.icone(dl, ic.enviar, 14, r.x + pad + 9, r.y + pad + 10, ctx.col(.accent));
    var tb: [120]u8 = undefined;
    const tit = lk.i18n.fmt(&tb, "Enviar arquivo para {s}", "Send file to {s}", .{dg.alvo_nome[0..dg.alvo_nome_len]});
    _ = d.textClipped(dl, f(ctx, .semibold), 16, r.x + pad + 26, r.y + pad, ctx.col(.text), tit, w - 2 * pad - 28);
    _ = comp.wrapText(dl, f(ctx, .regular), 12, r.x + pad, r.y + pad + 28, w - 2 * pad, tr("O seletor de arquivos do sistema não abriu: cole o arq. O amigo precisa aceitar, e o arquivo vai para a pasta Downloads/larperRadmin dele.", "The system file picker didn't open: paste the path. Your friend has to accept, and the file goes to their Downloads/larperRadmin folder."), 3, ctx.col(.muted));
    const enter = pc.campo(ctx, dl, .{ .x = r.x + pad, .y = r.y + pad + 92, .w = w - 2 * pad, .h = 40 }, "##arq-enviar", &dg.arquivo, tr("/arq/para/modpack.zip", "/path/to/modpack.zip"), ic.arquivo, .{ .focar = ctx.now_ms == dg.aberto_em });
    const by = r.bottom() - pad - 38;
    const ok_txt = tr("Enviar", "Send");
    const ok_w = comp.buttonWidth(ctx, ok_txt, .primary);
    const cancel_txt = tr("Cancelar", "Cancel");
    const cancel_w = comp.buttonWidth(ctx, cancel_txt, .soft);
    const ok_r: Rect = .{ .x = r.right() - pad - ok_w, .y = by, .w = ok_w, .h = 38 };
    const cancel = comp.button(ctx, dl, lk.id("arq-cancel", 0), .{ .x = ok_r.x - 10 - cancel_w, .y = by, .w = cancel_w, .h = 38 }, cancel_txt, .{ .kind = .soft });
    const ok = comp.button(ctx, dl, lk.id("arq-ok", 0), ok_r, ok_txt, .{});
    entradaCasca(ctx, cs, k);
    if (ok or enter) {
        const arq = std.mem.trim(u8, std.mem.sliceTo(&dg.arquivo, 0), " \t\r\n\"'");
        if (arq.len == 0) return avisar(s, ctx, tr("Informe o arq do arquivo", "Enter the file path"));
        mandarArquivo(s, ctx.now_ms, dg.alvo_rid, arq);
        s.dialogo = null;
        return;
    }
    if (cancel or cliqueFora(ctx, r, dg.aberto_em) or c.ImGui_IsKeyPressed(c.ImGuiKey_Escape)) s.dialogo = null;
}

/// Enquanto um arquivo é arrastado por cima da janela: em cima de quem ele cai.
fn faixaArrasto(s: *Estado, ctx: *d.Ctx) void {
    const dl = ctx.fg;
    const alvo = for (s.alvos[0..s.n_alvos]) |a| {
        if (a.r.contains(s.arrasto_x, s.arrasto_y)) break a.rid;
    } else 0;
    var b: [160]u8 = undefined;
    const t = if (alvo != 0)
        lk.i18n.fmt(&b, "Soltar para oferecer a {s}", "Drop to offer it to {s}", .{nomePeer(s, alvo, "")})
    else
        tr("Solte em cima de um amigo conectado", "Drop it on a connected friend");
    const tw = @min(d.width(f(ctx, .semibold), 13, t), ctx.win.w - 100);
    const r: Rect = .{ .x = (ctx.win.w - tw) / 2 - 34, .y = 14, .w = tw + 56, .h = 38 };
    d.shadow(dl, r, pc.raio(ctx, 19), 16, ctx.col(.shadow));
    d.rect(dl, r, ctx.col(.accent), pc.raio(ctx, 19));
    pc.icone(dl, ic.upload, 12, r.x + 22, d.centerY(r, 0), ctx.col(.accent_text));
    _ = d.textClipped(dl, f(ctx, .semibold), 13, r.x + 38, d.centerY(r, 13), ctx.col(.accent_text), t, tw + 1);
}

fn alturaCartao(t: *const mo.Transferencia) f32 {
    return if (t.estado == .oferta and t.recebendo) 104 else 68;
}

/// As transferências em cartões no canto de baixo, à direita: a oferta com aceitar e recusar, o
/// progresso com cancelar, as terminadas com abrir a pasta e dispensar. Numa janela do ImGui
/// própria, para o mouse achar os botões por cima da lista; com um diálogo, um menu ou a folha
/// abertos, os cartões saem da frente.
fn dockTransferencias(s: *Estado, ctx: *d.Ctx, compacto: bool) void {
    const ts = s.m.transferencias;
    if (ts.len == 0 or s.dock_oculto or s.dialogo != null or s.confirmacao != null or s.menu != null or s.folha) return;
    // Primeiro o que pede decisão, depois o que anda, por fim o que terminou (o mais novo antes).
    var ordem: [32]usize = undefined;
    var n: usize = 0;
    for (0..3) |classe| {
        var i = ts.len;
        while (i > 0) {
            i -= 1;
            const t = &ts[i];
            const ct: usize = if (t.estado == .oferta) 0 else if (!t.terminada()) 1 else 2;
            if (ct == classe and n < ordem.len) {
                ordem[n] = i;
                n += 1;
            }
        }
    }
    const vis = @min(n, @as(usize, if (compacto or ctx.win.h < 620) 2 else 3));
    const w = @min(@as(f32, 352), ctx.win.w - 24);
    var h: f32 = 0;
    for (ordem[0..vis]) |i| h += alturaCartao(&ts[i]) + 8;
    const resto = n - vis;
    if (resto > 0) h += 22;
    const x = ctx.win.w - w - 12;
    var y = ctx.win.h - (if (compacto) @as(f32, 86) else 48) - h;

    // A janela sobra 16 px em volta: a sombra dos cartões não é cortada.
    c.ImGui_SetNextWindowPos(.{ .x = x - 16, .y = y - 16 }, 0);
    c.ImGui_SetNextWindowSize(.{ .x = w + 32, .y = h + 32 }, 0);
    c.ImGui_PushStyleVarImVec2(c.ImGuiStyleVar_WindowPadding, .{ .x = 0, .y = 0 });
    c.ImGui_PushStyleVar(c.ImGuiStyleVar_WindowBorderSize, 0);
    _ = c.ImGui_Begin("##transferencias", null, c.ImGuiWindowFlags_NoDecoration | c.ImGuiWindowFlags_NoBackground | c.ImGuiWindowFlags_NoMove | c.ImGuiWindowFlags_NoSavedSettings | c.ImGuiWindowFlags_NoScrollWithMouse | c.ImGuiWindowFlags_NoFocusOnAppearing | c.ImGuiWindowFlags_NoNav);
    c.ImGui_PopStyleVarEx(2);
    const antes_dl = ctx.dl;
    ctx.dl = c.ImGui_GetWindowDrawList();
    defer {
        ctx.dl = antes_dl;
        c.ImGui_End();
    }
    for (ordem[0..vis]) |i| {
        const ch = alturaCartao(&ts[i]);
        cartaoArq(s, ctx, .{ .x = x, .y = y, .w = w, .h = ch }, &ts[i]);
        y += ch + 8;
    }
    if (resto > 0) {
        var b: [48]u8 = undefined;
        const t = lk.i18n.fmt(&b, "+{d} transferências", "+{d} transfers", .{resto});
        d.text(ctx.dl, f(ctx, .medium), 11.5, x + (w - d.width(f(ctx, .medium), 11.5, t)) / 2, y + 2, ctx.col(.muted), t);
    }
}

fn cartaoArq(s: *Estado, ctx: *d.Ctx, r: Rect, t: *const mo.Transferencia) void {
    const dl = ctx.dl;
    const key: usize = @truncate(t.rid *% 0x9E3779B97F4A7C15 +% @as(u64, t.id) *% 2 +% @intFromBool(t.recebendo));
    const oferta = t.estado == .oferta and t.recebendo;
    const rad = pc.raio(ctx, 12);
    d.shadow(dl, r, rad, 16, ctx.col(.shadow));
    d.rect(dl, r, ctx.col(.overlay), rad);
    d.border(dl, r, if (oferta) ctx.col(.accent).alpha(0.6) else ctx.col(.border), rad, 1);
    const pad: f32 = 12;
    const cor = switch (t.estado) {
        .concluida => ctx.col(.online),
        .falhou => ctx.col(.danger),
        .recusada, .cancelada => ctx.col(.muted),
        .oferta, .aguardando, .transferindo, .verificando => ctx.col(.accent),
    };
    const cx = r.x + pad + 15;
    const cy = r.y + pad + 15;
    d.rect(dl, .{ .x = cx - 15, .y = cy - 15, .w = 30, .h = 30 }, cor.alpha(0.14), 15);
    pc.icone(dl, if (t.recebendo) ic.download else ic.upload, 12, cx, cy, cor);

    // Os botões do canto (a oferta tem os dela embaixo).
    var dir = r.right() - pad + 4;
    if (!oferta) {
        const by = r.y + pad - 3;
        if (t.terminada()) {
            dir -= 28;
            if (pc.botaoIcone(ctx, dl, lk.id("arq-dispensar", key), .{ .x = dir, .y = by, .w = 28, .h = 28 }, ic.fechar, tr("Dispensar", "Dismiss")))
                comandoArq(s, ctx, "dispensar_arquivo", t);
            if (t.estado == .concluida and t.recebendo) {
                dir -= 30;
                if (pc.botaoIcone(ctx, dl, lk.id("arq-pasta", key), .{ .x = dir, .y = by, .w = 28, .h = 28 }, ic.arquivo, tr("Abrir a pasta", "Open the folder")))
                    abrirPastaRecebidos(s, ctx);
            }
        } else {
            dir -= 28;
            if (pc.botaoIcone(ctx, dl, lk.id("arq-cancelar", key), .{ .x = dir, .y = by, .w = 28, .h = 28 }, ic.fechar, tr("Cancelar", "Cancel")))
                comandoArq(s, ctx, "cancelar_arquivo", t);
        }
    }
    const tx = r.x + pad + 40;
    const tw = dir - tx - 6;
    _ = d.textClipped(dl, f(ctx, .semibold), 13, tx, r.y + pad, ctx.col(.text), t.nome, tw);
    var sb: [200]u8 = undefined;
    _ = d.textClipped(dl, f(ctx, .regular), 11.5, tx, r.y + pad + 19, if (t.estado == .falhou) ctx.col(.danger) else ctx.col(.muted), textoArq(&sb, s, t), tw);

    if (oferta) {
        const by = r.bottom() - pad - 32;
        const ok_txt = tr("Aceitar", "Accept");
        const nao_txt = tr("Recusar", "Decline");
        const ok_w = comp.buttonWidth(ctx, ok_txt, .primary);
        const nao_w = comp.buttonWidth(ctx, nao_txt, .soft);
        const ok_r: Rect = .{ .x = r.right() - pad - ok_w, .y = by, .w = ok_w, .h = 32 };
        if (comp.button(ctx, dl, lk.id("arq-aceitar", key), ok_r, ok_txt, .{})) comandoArq(s, ctx, "aceitar_arquivo", t);
        if (comp.button(ctx, dl, lk.id("arq-recusar", key), .{ .x = ok_r.x - 8 - nao_w, .y = by, .w = nao_w, .h = 32 }, nao_txt, .{ .kind = .soft }))
            comandoArq(s, ctx, "cancelar_arquivo", t);
    } else if (!t.terminada() or t.estado == .concluida) {
        const bar: Rect = .{ .x = tx, .y = r.bottom() - pad - 4, .w = r.right() - pad - tx, .h = 4 };
        d.rect(dl, bar, ctx.col(.border), 2);
        const fr = if (t.estado == .aguardando) 0 else t.fracao();
        if (fr > 0.001) d.rect(dl, .{ .x = bar.x, .y = bar.y, .w = bar.w * fr, .h = bar.h }, cor, 2);
    }
}

fn comandoArq(s: *Estado, ctx: *d.Ctx, cmd: []const u8, t: *const mo.Transferencia) void {
    _ = enviar(s, ctx, .{ .cmd = cmd, .rid = t.rid, .id = t.id, .recebendo = t.recebendo });
}

fn abrirPastaRecebidos(s: *Estado, ctx: *d.Ctx) void {
    const ok = if (s.abrir_pasta) |f_| s.m.pasta_recebidos.len > 0 and f_(s.m.pasta_recebidos) else false;
    if (!ok) avisar(s, ctx, tr("Não deu para abrir a pasta", "Couldn't open the folder"));
}

/// 512 B, 820 KB, 12.3 MB, 1.25 GB.
pub fn tamanhoTexto(buf: []u8, n: u64) []const u8 {
    const v: f64 = @floatFromInt(n);
    return (if (n < 1024)
        std.fmt.bufPrint(buf, "{d} B", .{n})
    else if (n < 1024 * 1024)
        std.fmt.bufPrint(buf, "{d:.0} KB", .{v / 1024})
    else if (n < 1024 * 1024 * 1024)
        std.fmt.bufPrint(buf, "{d:.1} MB", .{v / (1024 * 1024)})
    else
        std.fmt.bufPrint(buf, "{d:.2} GB", .{v / (1024 * 1024 * 1024)})) catch "";
}

/// A segunda linha do cartão: como anda, com quem, quanto.
fn textoArq(buf: []u8, s: *const Estado, t: *const mo.Transferencia) []const u8 {
    const quem = nomePeer(s, t.rid, t.peer);
    var tb: [24]u8 = undefined;
    var fb: [24]u8 = undefined;
    var vb: [24]u8 = undefined;
    const total = tamanhoTexto(&tb, t.total);
    const eq = std.mem.eql;
    const mt = t.motivo;
    return switch (t.estado) {
        .oferta => lk.i18n.fmt(buf, "{s} quer te enviar · {s}", "{s} wants to send you this · {s}", .{ quem, total }),
        .aguardando => lk.i18n.fmt(buf, "Esperando {s} aceitar · {s}", "Waiting for {s} to accept · {s}", .{ quem, total }),
        .transferindo => lk.i18n.fmt(buf, "{s} de {s} · {s}/s · {s}", "{s} of {s} · {s}/s · {s}", .{ tamanhoTexto(&fb, t.feitos), total, tamanhoTexto(&vb, t.bps), quem }),
        .verificando => lk.i18n.fmt(buf, "Conferindo com {s}…", "Checking with {s}…", .{quem}),
        .concluida => if (t.recebendo)
            lk.i18n.fmt(buf, "Recebido de {s} · {s}", "Received from {s} · {s}", .{ quem, total })
        else
            lk.i18n.fmt(buf, "Entregue a {s} · {s}", "Delivered to {s} · {s}", .{ quem, total }),
        .recusada => if (t.recebendo) tr("Você recusou", "You declined") else lk.i18n.fmt(buf, "{s} recusou", "{s} declined", .{quem}),
        .cancelada => tr("Cancelada", "Cancelled"),
        .falhou => if (eq(u8, mt, "expirou"))
            (if (t.recebendo) tr("A oferta expirou", "The offer expired") else lk.i18n.fmt(buf, "{s} não respondeu a tempo", "{s} didn't answer in time", .{quem}))
        else if (eq(u8, mt, "ocupado"))
            lk.i18n.fmt(buf, "{s} está recebendo outros arquivos agora", "{s} is receiving other files right now", .{quem})
        else if (eq(u8, mt, "disco"))
            (if (t.recebendo) tr("Não deu para gravar o arquivo", "Couldn't write the file") else lk.i18n.fmt(buf, "{s} não conseguiu gravar o arquivo", "{s} couldn't write the file", .{quem}))
        else if (eq(u8, mt, "corrompido"))
            tr("Chegou corrompido (o CRC não bateu)", "Arrived corrupted (CRC mismatch)")
        else if (eq(u8, mt, "parou"))
            tr("A transferência parou no meio", "The transfer stalled")
        else if (eq(u8, mt, "sem_resposta"))
            lk.i18n.fmt(buf, "{s} não respondeu (usa o larperRadmin?)", "{s} didn't answer (do they use larperRadmin?)", .{quem})
        else if (eq(u8, mt, "sem_recibo"))
            lk.i18n.fmt(buf, "{s} não confirmou o recebimento", "{s} didn't confirm it arrived", .{quem})
        else if (eq(u8, mt, "tunel"))
            lk.i18n.fmt(buf, "O túnel com {s} caiu", "The tunnel to {s} dropped", .{quem})
        else if (eq(u8, mt, "dados"))
            tr("Dados inválidos no arq: tente de novo", "Invalid data on the way: try again")
        else if (eq(u8, mt, "cancelou"))
            tr("Cancelada", "Cancelled")
        else
            tr("Não terminou", "Didn't finish"),
    };
}

/// A transferência que anda (para o chip e o Mini-HUD): a primeira em progresso.
fn transferenciaAtiva(m: *const mo.Modelo) ?*const mo.Transferencia {
    for (m.transferencias) |*t| if (t.estado == .transferindo or t.estado == .verificando) return t;
    return null;
}

fn montarConviteQr(dg: *Dialogo) void {
    const rede = dg.convite_rede[0..dg.convite_rede_len];
    const senha = std.mem.trim(u8, std.mem.sliceTo(&dg.convite_senha, 0), "\r\n");
    const txt = if (senha.len > 0)
        lk.i18n.fmt(&dg.convite, "larperRadmin\nRede: {s}\nSenha: {s}", "larperRadmin\nNetwork: {s}\nPassword: {s}", .{ rede, senha })
    else
        lk.i18n.fmt(&dg.convite, "larperRadmin\nRede: {s}", "larperRadmin\nNetwork: {s}", .{rede});
    dg.convite_len = txt.len;
    dg.qr = larper.qr.encode(txt) catch null;
    @memcpy(dg.convite_senha_ant[0..senha.len], senha);
    dg.convite_senha_ant_len = senha.len;
}

/// Monta o convite da rede e o QR, incluindo automaticamente a senha salva (se houver)
/// e permitindo informar/ajustar a senha direto na tela do QR.
fn abrirConvite(s: *Estado, ctx: *d.Ctx, ri: usize) void {
    if (ri >= s.m.redes.len) return;
    const rede = s.m.redes[ri].nome;
    var dg: Dialogo = .{ .tipo = .convite, .aberto_em = ctx.now_ms };
    const rn = @min(rede.len, dg.convite_rede.len);
    @memcpy(dg.convite_rede[0..rn], rede[0..rn]);
    dg.convite_rede_len = rn;
    if (s.extras.senhaRede(rede)) |pw| {
        const pn = @min(pw.len, dg.convite_senha.len - 1);
        @memcpy(dg.convite_senha[0..pn], pw[0..pn]);
    }
    montarConviteQr(&dg);
    s.dialogo = dg;
}

fn dialogoConvite(s: *Estado, ctx: *d.Ctx, dg: *Dialogo, k: f32) void {
    const dl = ctx.dl;
    const w = @min(@as(f32, 390), ctx.win.w - 32);
    const h = @min(@as(f32, 560), ctx.win.h - 28);
    const cs = casca(ctx, k, w, h);
    const r = cs.r;

    const pad: f32 = 22;
    pc.icone(dl, ic.globo, 15, r.x + pad + 10, r.y + pad + 11, ctx.col(.accent));
    d.text(dl, f(ctx, .semibold), 17, r.x + pad + 30, r.y + pad + 1, ctx.col(.text), tr("Convite da rede", "Network invite"));
    d.text(dl, f(ctx, .regular), 12, r.x + pad, r.y + pad + 32, ctx.col(.muted), tr("Aponte a câmera para o QR ou copie o texto (com senha).", "Point the camera at the QR or copy the text (with password)."));

    // Campo de senha embutida no QR: atualiza o QR ao vivo ao digitar. Guardar a senha neste
    // computador (ou esquecer a guardada) é só pelo botão ao lado, nunca a cada tecla.
    const rede = dg.convite_rede[0..dg.convite_rede_len];
    const campo_y = r.y + pad + 54;
    _ = pc.campo(ctx, dl, .{ .x = r.x + pad, .y = campo_y, .w = w - 2 * pad - 42, .h = 36 }, "##convite-senha", &dg.convite_senha, tr("Senha no QR (opcional)", "Password in QR (optional)"), ic.cadeado, .{});
    const pw_now = std.mem.trim(u8, std.mem.sliceTo(&dg.convite_senha, 0), "\r\n");
    if (pw_now.len != dg.convite_senha_ant_len or !std.mem.eql(u8, pw_now, dg.convite_senha_ant[0..dg.convite_senha_ant_len])) montarConviteQr(dg);
    const salva = s.extras.senhaRede(rede);
    const br: Rect = .{ .x = r.right() - pad - 36, .y = campo_y + 1, .w = 34, .h = 34 };
    if (pw_now.len > 0 and (salva == null or !std.mem.eql(u8, salva.?, pw_now))) {
        if (pc.botaoIcone(ctx, dl, lk.id("convite-guardar", 0), br, ic.check, tr("Guardar esta senha neste computador", "Save this password on this computer"))) {
            s.extras.salvarSenhaRede(rede, pw_now);
            avisar(s, ctx, if (s.extras.senhaRede(rede) != null) tr("Senha guardada", "Password saved") else tr("Não deu para guardar esta senha", "Couldn't save this password"));
        }
    } else if (salva != null) {
        if (pc.botaoIcone(ctx, dl, lk.id("convite-esquecer", 0), br, ic.fechar, tr("Esquecer a senha guardada", "Forget the saved password"))) {
            s.extras.esquecerSenhaRede(rede);
            avisar(s, ctx, tr("Senha esquecida", "Password forgotten"));
        }
    }

    const lado = @min(w - 2 * pad - 24, h - 258);
    const qx = r.x + (w - lado) / 2;
    const qy = r.y + pad + 108;
    // O QR fica preto no branco em qualquer tema: é o que a câmera lê.
    d.rect(dl, .{ .x = qx - 10, .y = qy - 10, .w = lado + 20, .h = lado + 20 }, Rgba.white, pc.raio(ctx, 8));
    if (dg.qr) |q| {
        const n: f32 = @floatFromInt(q.size);
        const cell = lado / n;
        for (0..q.size) |my| for (0..q.size) |mx| {
            if (q.get(mx, my)) d.rect(dl, .{ .x = qx + @as(f32, @floatFromInt(mx)) * cell, .y = qy + @as(f32, @floatFromInt(my)) * cell, .w = cell + 0.5, .h = cell + 0.5 }, Rgba.black, 0);
        };
    } else {
        d.text(dl, f(ctx, .medium), 13, qx + 10, qy + lado / 2, ctx.col(.danger), tr("Texto longo demais para o QR", "Text too long for the QR"));
    }

    const texto = dg.convite[0..dg.convite_len];
    _ = comp.wrapText(dl, f(ctx, .medium), 12.2, r.x + pad, qy + lado + 20, w - 2 * pad, texto, 4, ctx.col(.muted));
    var bx = r.x + pad;
    const by = r.bottom() - pad - 36;
    const cop_txt = tr("Copiar", "Copy");
    const cop_w = comp.buttonWidth(ctx, cop_txt, .soft);
    if (comp.button(ctx, dl, lk.id("convite-copiar", 0), .{ .x = bx, .y = by, .w = cop_w, .h = 36 }, cop_txt, .{ .kind = .soft })) {
        if (paraAreaDeTransferencia(texto))
            avisar(s, ctx, tr("Convite copiado", "Invite copied"))
        else
            avisar(s, ctx, tr("Não deu para copiar", "Couldn't copy"));
    }
    bx += cop_w + 10;
    const fec_txt = tr("Fechar", "Close");
    const fec_w = comp.buttonWidth(ctx, fec_txt, .primary);
    if (comp.button(ctx, dl, lk.id("convite-fechar", 0), .{ .x = bx, .y = by, .w = fec_w, .h = 36 }, fec_txt, .{})) s.dialogo = null;
    entradaCasca(ctx, cs, k);
    if (c.ImGui_IsKeyPressed(c.ImGuiKey_Escape) or cliqueFora(ctx, r, dg.aberto_em)) s.dialogo = null;
}

/// Extrai rede e senha de um convite colado (`Rede:`/`Network:` e `Senha:`/`Password:`).
fn colarConvite(s: *Estado, ctx: *d.Ctx, dg: *Dialogo) void {
    const raw = c.SDL_GetClipboardText() orelse return avisar(s, ctx, tr("Área de transferência vazia", "Clipboard is empty"));
    defer c.SDL_free(raw);
    const txt = std.mem.span(raw);
    // Cada rótulo (nos dois idiomas do convite) e o campo que ele preenche.
    const Rotulo = struct { prefixo: []const u8, rede: bool };
    const rotulos = [_]Rotulo{
        .{ .prefixo = "Rede:", .rede = true },
        .{ .prefixo = "Network:", .rede = true },
        .{ .prefixo = "Senha:", .rede = false },
        .{ .prefixo = "Password:", .rede = false },
    };
    var achou_rede = false;
    var it = std.mem.splitScalar(u8, txt, '\n');
    while (it.next()) |linha| {
        const l = std.mem.trim(u8, linha, " \t\r");
        for (rotulos) |rt| if (std.mem.startsWith(u8, l, rt.prefixo)) {
            const v = std.mem.trim(u8, l[rt.prefixo.len..], " \t");
            const campo_: []u8 = if (rt.rede) &dg.nome else &dg.senha;
            @memset(campo_, 0);
            const n = @min(v.len, campo_.len - 1);
            @memcpy(campo_[0..n], v[0..n]);
            if (rt.rede) achou_rede = true;
            break;
        };
    }
    if (achou_rede) {
        avisar(s, ctx, tr("Convite preenchido", "Invite filled in"));
    } else {
        avisar(s, ctx, tr("Nenhum convite válido na área de transferência", "No valid invite in clipboard"));
    }
}

fn dialogoConfirmar(s: *Estado, ctx: *d.Ctx, k: f32) void {
    const dl = ctx.dl;
    const cf = &(s.confirmacao orelse return);
    const w = @min(@as(f32, 420), ctx.win.w - 32);
    const pad: f32 = 22;
    const texto = cf.texto_buf[0..cf.texto_len];
    const th = comp.wrapText(null, f(ctx, .medium), 14, 0, 0, w - 2 * pad, texto, 4, ctx.col(.text));
    const cs = casca(ctx, k, w, pad + th + 24 + 38 + pad);
    const r = cs.r;
    _ = comp.wrapText(dl, f(ctx, .medium), 14, r.x + pad, r.y + pad, w - 2 * pad, texto, 4, ctx.col(.text));
    const bh: f32 = 38;
    const by = r.bottom() - pad - bh;
    const ok_w = comp.buttonWidth(ctx, cf.botao, .primary);
    const ok_r: Rect = .{ .x = r.right() - pad - ok_w, .y = by, .w = ok_w, .h = bh };
    const cancel_txt = tr("Cancelar", "Cancel");
    const cancel_w = comp.buttonWidth(ctx, cancel_txt, .soft);
    const fechar = comp.button(ctx, dl, lk.id("cf-cancelar", 0), .{ .x = ok_r.x - 10 - cancel_w, .y = by, .w = cancel_w, .h = bh }, cancel_txt, .{ .kind = .soft });
    const sim = comp.button(ctx, dl, lk.id("cf-ok", 0), ok_r, cf.botao, .{ .danger = true });
    entradaCasca(ctx, cs, k);
    if (sim) {
        _ = enviar(s, ctx, .{ .cmd = cf.cmd, .rede = cf.rede(), .rid = cf.rid });
        s.confirmacao = null;
        return;
    }
    if (fechar or cliqueFora(ctx, r, cf.aberta_em) or c.ImGui_IsKeyPressed(c.ImGuiKey_Escape)) s.confirmacao = null;
}

fn selecionarLobby(dg: *Dialogo, nome: []const u8) void {
    @memset(dg.nome[0..], 0);
    @memset(dg.senha[0..], 0);
    const nn = @min(nome.len, dg.nome.len - 1);
    @memcpy(dg.nome[0..nn], nome[0..nn]);
    dg.erro_len = 0;
}

/// Desenha um arco giratório compacto em `(cx, cy)`.
fn spinner(dl: *c.ImDrawList, ctx: *d.Ctx, cx: f32, cy: f32, rad: f32, cor: Rgba) void {
    const t: f32 = @as(f32, @floatFromInt(@mod(ctx.now_ms, 100_000))) / 1000.0 * 5.8;
    c.ImDrawList_PathArcTo(dl, d.v(cx, cy), rad, t, t + 4.1, 20);
    c.ImDrawList_PathStroke(dl, cor.u(), 0, 2);
    anim.at(ctx.now_ms + 16);
}

/// Faixa de erro arredondada dentro dos diálogos.
fn bannerErro(ctx: *d.Ctx, dl: *c.ImDrawList, r: Rect, msg: []const u8) void {
    const rr = pc.raio(ctx, 9);
    d.rect(dl, r, ctx.col(.danger).alpha(0.12), rr);
    d.border(dl, r, ctx.col(.danger).alpha(0.32), rr, 1);
    pc.icone(dl, ic.alerta, 11.5, r.x + 15, r.y + r.h / 2, ctx.col(.danger));
    _ = d.textClipped(dl, f(ctx, .medium), 12.5, r.x + 28, d.centerY(r, 12.5), ctx.col(.danger), msg, r.w - 38);
}

/// O seletor em abas do diálogo de entrar: "Por nome" e "Lobbies públicos".
fn abasEntrar(dg: *Dialogo, ctx: *d.Ctx, dl: *c.ImDrawList, r: Rect) void {
    const rr = pc.raio(ctx, 11);
    d.rect(dl, r, ctx.col(.elevated).alpha(0.85), rr);
    d.border(dl, r, ctx.col(.border), rr, 1);
    const half = (r.w - 8) / 2;
    const ax = r.x + 4 + (if (dg.aba == .lobbies) half else @as(f32, 0));
    if (dg.tab_x < 0) {
        dg.tab_x = ax;
        dg.tab_w = half;
    }
    dg.tab_x = anim.step(dg.tab_x, ax, 18);
    dg.tab_w = anim.step(dg.tab_w, half, 18);
    const ind: Rect = .{ .x = dg.tab_x, .y = r.y + 4, .w = dg.tab_w, .h = r.h - 8 };
    const ir = pc.raio(ctx, 8);
    d.shadow(dl, ind, ir, 8, ctx.col(.shadow).alpha(0.28));
    d.rect(dl, ind, ctx.col(.surface), ir);
    d.border(dl, ind, ctx.col(.border).mix(ctx.col(.accent), 0.3), ir, 1);

    const itens = [_]struct { aba: @TypeOf(dg.aba), ico: []const u8, nome: []const u8 }{
        .{ .aba = .manual, .ico = ic.cadeado, .nome = tr("Por nome", "By name") },
        .{ .aba = .lobbies, .ico = ic.globo, .nome = tr("Lobbies públicos", "Public lobbies") },
    };
    for (itens, 0..) |it, i| {
        const cel: Rect = .{ .x = r.x + 4 + @as(f32, @floatFromInt(i)) * half, .y = r.y + 4, .w = half, .h = r.h - 8 };
        const h = d.hit(ctx, lk.id("dlg-aba", i), cel);
        if (h.clicked and dg.aba != it.aba) {
            dg.aba = it.aba;
            dg.erro_len = 0;
        }
        const on = anim.to(anim.id("dlg-aba-on", i), if (dg.aba == it.aba) 1 else 0, 16);
        const hk = anim.to(anim.id("dlg-aba-h", i), if (h.hovered) 1 else 0, 18);
        const cor = ctx.col(.muted).mix(ctx.col(.text), @max(on, hk * 0.7));
        const icor = ctx.col(.faint).mix(ctx.col(.text), hk * 0.5).mix(ctx.col(.accent), on);
        const tw = d.width(f(ctx, .semibold), 13, it.nome);
        const gx = cel.x + (cel.w - tw - 20) / 2;
        pc.icone(dl, it.ico, 11.5, gx + 6, cel.y + cel.h / 2, icor);
        d.text(dl, f(ctx, .semibold), 13, gx + 20, d.centerY(cel, 13), cor, it.nome);
    }
}

/// Cor e rótulo de lotação de um lobby público.
fn ocupacaoLobby(ctx: *d.Ctx, membros: u32) struct { Rgba, []const u8 } {
    if (membros < 80) return .{ ctx.col(.online), tr("Vagas livres", "Open slots") };
    if (membros < 160) return .{ ctx.col(.idle), tr("Movimentado", "Busy") };
    return .{ ctx.col(.danger), tr("Quase cheio", "Nearly full") };
}

fn dialogoEntrar(s: *Estado, ctx: *d.Ctx, k: f32) void {
    // A janela é desenhada no draw list da janela (e não no da frente): os campos de texto do
    // ImGui vão para lá, e precisam ficar por cima do véu.
    const dl = ctx.dl;
    const dg = &(s.dialogo orelse return);
    const registrar = dg.tipo == .registrar;
    const criar = dg.tipo == .criar;
    const em_lobbies = dg.tipo == .entrar and dg.aba == .lobbies;

    // Ao abrir (ou alternar para) a aba de lobbies públicos sem lista carregada, busca logo.
    if (em_lobbies and !dg.busca_iniciada and !dg.buscando and !s.m.exemplo and s.m.conexao == .online and s.m.busca.len == 0) {
        pedirBusca(s, ctx, dg, 0);
    }

    const w = @min(if (em_lobbies) @as(f32, 540) else @as(f32, 444), ctx.win.w - 32);
    const pad: f32 = 22;
    const err_h: f32 = if (dg.erro_len > 0) 42 else 0;
    const tem_rec = !em_lobbies and dg.tipo == .entrar and s.extras.n_recentes > 0;
    const rec_h: f32 = if (tem_rec) 64 else 0;
    const h: f32 = if (em_lobbies)
        @min(@as(f32, 568), ctx.win.h - 36)
    else if (registrar)
        220 + err_h
    else if (criar)
        270 + err_h
    else
        316 + err_h + rec_h;

    const cs = casca(ctx, k, w, h);
    const r = cs.r;

    // Cabeçalho com medalha de ícone, título, subtítulo e botão de fechar.
    var y = r.y + pad;
    const badge_r: f32 = 17;
    const bx_ico = r.x + pad + badge_r;
    const by_ico = y + badge_r;
    d.circle(dl, bx_ico, by_ico, badge_r, ctx.col(.accent).alpha(0.14));
    pc.icone(
        dl,
        if (criar) ic.mais else if (registrar) ic.rede else if (em_lobbies) ic.globo else ic.entrar,
        14,
        bx_ico,
        by_ico,
        ctx.col(.accent),
    );
    const titulo = if (criar)
        tr("Criar rede", "Create network")
    else if (registrar)
        tr("Registrar este computador", "Register this computer")
    else if (em_lobbies)
        tr("Explorar lobbies públicos", "Browse public lobbies")
    else
        tr("Entrar em rede", "Join network");
    const subtitulo = if (registrar)
        tr("O nome que os outros vão ver no Radmin.", "The name others will see in Radmin.")
    else if (criar)
        tr("Com senha a rede é privada; vazia, fica pública.", "With a password it's private; empty makes it public.")
    else if (em_lobbies)
        tr("Encontre salas abertas da comunidade e entre com um clique.", "Find open community rooms and join in one click.")
    else
        tr("Informe o nome da rede e, se for privada, a senha.", "Enter the network name and password if private.");
    d.text(dl, f(ctx, .semibold), 16.5, r.x + pad + 44, y - 1, ctx.col(.text), titulo);
    _ = d.textClipped(dl, f(ctx, .regular), 12.2, r.x + pad + 44, y + 20, ctx.col(.muted), subtitulo, w - 2 * pad - 82);

    const close_r: Rect = .{ .x = r.right() - pad - 28, .y = y + 2, .w = 28, .h = 28 };
    const h_close = d.hit(ctx, lk.id("dlg-fechar-x", 0), close_r);
    const ck = anim.to(anim.id("dlg-fechar-x", 0), if (h_close.hovered) 1 else 0, 18);
    if (ck > 0.01) d.rect(dl, close_r, ctx.col(.hover).alpha(ck * 1.8), pc.raio(ctx, 8));
    pc.icone(dl, ic.fechar, 11.5, close_r.x + 14, close_r.y + 14, ctx.col(.faint).mix(ctx.col(.text), ck));
    y += 46;

    // Abas "Por nome" / "Lobbies públicos" no diálogo de entrar.
    if (dg.tipo == .entrar) {
        abasEntrar(dg, ctx, dl, .{ .x = r.x + pad, .y = y, .w = w - 2 * pad, .h = 38 });
        y += 48;
    }

    const bh: f32 = 38;
    const by = r.bottom() - pad - bh;
    const focar = ctx.now_ms == dg.aberto_em;
    var enter = false;
    var entrar_agora = false;

    if (em_lobbies) {
        // --- Aba: Lobbies públicos ----------------------------------------------------------
        const buscar_txt = if (dg.buscando) tr("Buscando", "Searching") else tr("Buscar", "Search");
        const bw_busca = comp.buttonWidth(ctx, buscar_txt, .primary) + (if (dg.buscando) @as(f32, 22) else 0);
        const tem_texto = std.mem.sliceTo(&dg.busca_texto, 0).len > 0;
        const clear_w: f32 = if (tem_texto) 34 else 0;
        const campo_w = w - 2 * pad - bw_busca - 8 - (if (tem_texto) clear_w + 6 else 0);

        c.ImGui_BeginDisabled(dg.esperando);
        const search_enter = pc.campo(
            ctx,
            dl,
            .{ .x = r.x + pad, .y = y, .w = campo_w, .h = 40 },
            "##busca-lobby",
            &dg.busca_texto,
            tr("Buscar jogo ou lobby público…", "Search game or public lobby…"),
            ic.busca,
            .{ .focar = focar },
        );
        if (tem_texto) {
            const cr: Rect = .{ .x = r.x + pad + campo_w + 6, .y = y + 3, .w = clear_w, .h = 34 };
            if (pc.botaoIcone(ctx, dl, lk.id("dlg-limpar-busca", 0), cr, ic.fechar, tr("Limpar busca", "Clear search"))) {
                @memset(dg.busca_texto[0..], 0);
                pedirBusca(s, ctx, dg, 0);
            }
        }
        const busca_btn_r: Rect = .{ .x = r.right() - pad - bw_busca, .y = y, .w = bw_busca, .h = 40 };
        const clicou_buscar = comp.button(ctx, dl, lk.id("dlg-buscar", 0), busca_btn_r, buscar_txt, .{});
        c.ImGui_EndDisabled();
        if (dg.buscando) spinner(dl, ctx, busca_btn_r.right() - 18, busca_btn_r.y + 20, 6, ctx.col(.accent_text));
        if (!dg.esperando and (clicou_buscar or search_enter)) pedirBusca(s, ctx, dg, 0);
        y += 48;

        // Barra de resumo + ordenação.
        var cnt_buf: [64]u8 = undefined;
        const total = s.m.busca.len;
        // O que a lista mostra (o daemon guarda até `max_lobbies`): "+" quando há mais.
        const listados = @min(total, max_lobbies);
        const ha_mais = total > listados or (s.m.busca_cursor != 0 and listados >= max_lobbies);
        const resumo = if (dg.buscando and total == 0)
            tr("Consultando o servidor…", "Querying the server…")
        else if (total > 0)
            lk.i18n.fmt(&cnt_buf, "{d}{s} lobbies encontrados", "{d}{s} lobbies found", .{ listados, if (ha_mais) "+" else "" })
        else if (s.m.busca_ok)
            tr("Nenhum resultado", "No results")
        else
            tr("Lobbies da comunidade", "Community lobbies");
        d.text(dl, f(ctx, .medium), 12, r.x + pad + 2, y + 5, ctx.col(.muted), resumo);

        const sort_txt = if (dg.mais_cheios) tr("Mais cheios", "Most populated") else tr("Mais livres", "Most open");
        const sw = d.width(f(ctx, .medium), 11.5, sort_txt) + 30;
        const sort_r: Rect = .{ .x = r.right() - pad - sw, .y = y, .w = sw, .h = 24 };
        const hs = d.hit(ctx, lk.id("dlg-ordenar", 0), sort_r);
        const sk = anim.to(anim.id("dlg-ordenar", 0), if (hs.hovered) 1 else 0, 18);
        d.rect(dl, sort_r, ctx.col(.elevated).mix(ctx.col(.text), 0.06 * sk), pc.raio(ctx, 12));
        d.border(dl, sort_r, ctx.col(.border).mix(ctx.col(.accent), 0.28 * sk), pc.raio(ctx, 12), 1);
        pc.icone(dl, ic.ordenar, 9.5, sort_r.x + 12, sort_r.y + 12, ctx.col(.accent));
        d.text(dl, f(ctx, .medium), 11.5, sort_r.x + 22, d.centerY(sort_r, 11.5), ctx.col(.muted).mix(ctx.col(.text), sk), sort_txt);
        if (hs.clicked) {
            dg.mais_cheios = !dg.mais_cheios;
            dg.rol_busca.alvo = 0;
        }
        y += 30;

        if (dg.erro_len > 0) {
            bannerErro(ctx, dl, .{ .x = r.x + pad, .y = y, .w = w - 2 * pad, .h = 34 }, dg.erro[0..dg.erro_len]);
            y += 42;
        }

        // Caixa rolável de resultados.
        const list_r: Rect = .{ .x = r.x + pad, .y = y, .w = w - 2 * pad, .h = @max(80, by - 14 - y) };
        const lr = pc.raio(ctx, 12);
        d.rect(dl, list_r, ctx.col(.bg).alpha(0.55), lr);
        d.border(dl, list_r, ctx.col(.border), lr, 1);

        const inner: Rect = .{ .x = list_r.x + 6, .y = list_r.y + 6, .w = list_r.w - 12, .h = list_r.h - 12 };
        dg.rol_busca.atualizar(ctx, inner);
        c.ImGui_PushClipRect(d.v(inner.x, inner.y), d.v(inner.right(), inner.bottom()), true);

        const sel_atual = std.mem.sliceTo(&dg.nome, 0);
        if (dg.buscando and total == 0) {
            // Skeleton animado enquanto o servidor responde.
            const pulse: f32 = 0.55 + 0.35 * @sin(@as(f32, @floatFromInt(@mod(ctx.now_ms, 1400))) / 1400.0 * std.math.tau);
            anim.at(ctx.now_ms + 32);
            const sh_h: f32 = 52;
            const sh_gap: f32 = 6;
            for (0..4) |si| {
                const sy = inner.y + @as(f32, @floatFromInt(si)) * (sh_h + sh_gap);
                if (sy + sh_h > inner.bottom()) break;
                const cr: Rect = .{ .x = inner.x, .y = sy, .w = inner.w, .h = sh_h };
                d.rect(dl, cr, ctx.col(.elevated).alpha(0.45 * pulse), pc.raio(ctx, 10));
                d.circle(dl, cr.x + 26, cr.y + sh_h / 2, 15, ctx.col(.faint).alpha(0.18 * pulse));
                const nw_frac: f32 = 0.32 + 0.08 * @as(f32, @floatFromInt((si * 3) % 4));
                d.rect(dl, .{ .x = cr.x + 52, .y = cr.y + 13, .w = cr.w * nw_frac, .h = 10 }, ctx.col(.faint).alpha(0.2 * pulse), 5);
                d.rect(dl, .{ .x = cr.x + 52, .y = cr.y + 30, .w = cr.w * 0.18, .h = 8 }, ctx.col(.faint).alpha(0.12 * pulse), 4);
                d.rect(dl, .{ .x = cr.right() - 62, .y = cr.y + 15, .w = 48, .h = 22 }, ctx.col(.faint).alpha(0.14 * pulse), 11);
            }
            dg.rol_busca.altura = 0;
        } else if (total == 0) {
            // Estado vazio amigável (antes da busca ou sem resultados).
            const cx_m = inner.x + inner.w / 2;
            const cy_m = inner.y + inner.h / 2 - 22;
            d.circle(dl, cx_m, cy_m - 12, 24, ctx.col(.accent).alpha(0.11));
            pc.icone(dl, if (s.m.busca_ok) ic.busca else ic.globo, 18, cx_m, cy_m - 12, ctx.col(.accent).alpha(0.85));
            const t_vazio = if (s.m.busca_ok)
                tr("Nenhum lobby público encontrado", "No public lobby found")
            else
                tr("Explore lobbies públicos do Radmin", "Browse public Radmin lobbies");
            const d_vazio = if (s.m.busca_ok)
                tr("Tente outro termo ou limpe a busca para listar todos.", "Try another term or clear the search to list all.")
            else
                tr("Digite um jogo acima ou liste todos os lobbies disponíveis.", "Type a game above or list all available lobbies.");
            d.text(dl, f(ctx, .semibold), 14, cx_m - d.width(f(ctx, .semibold), 14, t_vazio) / 2, cy_m + 20, ctx.col(.text), t_vazio);
            d.text(dl, f(ctx, .regular), 12.2, cx_m - d.width(f(ctx, .regular), 12.2, d_vazio) / 2, cy_m + 42, ctx.col(.faint), d_vazio);
            const act_txt = tr("Listar todos os lobbies", "List all lobbies");
            const act_w = comp.buttonWidth(ctx, act_txt, .soft);
            if (!dg.esperando and comp.button(ctx, dl, lk.id("dlg-listar-todos", 0), .{ .x = cx_m - act_w / 2, .y = cy_m + 68, .w = act_w, .h = 34 }, act_txt, .{ .kind = .soft })) {
                @memset(dg.busca_texto[0..], 0);
                pedirBusca(s, ctx, dg, 0);
            }
            dg.rol_busca.altura = 0;
        } else {
            // Ordena os índices sem alterar o modelo, respeitando a escolha do usuário.
            var ord: [max_lobbies]usize = undefined;
            const n_ord = listados;
            for (0..n_ord) |i| ord[i] = i;
            const SortCtx = struct { itens: []const mo.Busca, desc: bool };
            std.mem.sort(usize, ord[0..n_ord], SortCtx{ .itens = s.m.busca, .desc = dg.mais_cheios }, struct {
                fn lt(sc: SortCtx, a: usize, b: usize) bool {
                    const ma = sc.itens[a].membros;
                    const mb = sc.itens[b].membros;
                    if (ma != mb) return if (sc.desc) ma > mb else ma < mb;
                    return a < b;
                }
            }.lt);

            const card_h: f32 = 52;
            const card_gap: f32 = 6;
            const stride = card_h + card_gap;
            const y_base = inner.y - dg.rol_busca.pos;
            const ini: usize = if (inner.y > y_base) @min(n_ord, @as(usize, @intFromFloat(@floor((inner.y - y_base) / stride)))) else 0;
            const fim: usize = if (inner.bottom() > y_base) @min(n_ord, @as(usize, @intFromFloat(@ceil((inner.bottom() - y_base) / stride))) + 1) else 0;

            const join_lbl = tr("Entrar", "Join");
            const join_w = d.width(f(ctx, .semibold), 12, join_lbl) + 30;

            var idx = ini;
            while (idx < fim) : (idx += 1) {
                const bi = ord[idx];
                const b = s.m.busca[bi];
                const cy0 = y_base + @as(f32, @floatFromInt(idx)) * stride;
                const card: Rect = .{ .x = inner.x, .y = cy0, .w = inner.w, .h = card_h };
                const sel = sel_atual.len > 0 and std.mem.eql(u8, sel_atual, b.nome);

                // Botão inline "Entrar" à direita (aparece suave ao passar o mouse ou selecionar).
                const btn_r: Rect = .{ .x = card.right() - 10 - join_w, .y = card.y + (card_h - 28) / 2, .w = join_w, .h = 28 };
                const over_card = card.contains(ctx.mouse.x, ctx.mouse.y) and inner.contains(ctx.mouse.x, ctx.mouse.y);
                const mostra_btn = (over_card or sel) and !dg.esperando;
                var clicou_btn = false;
                if (mostra_btn) {
                    const hbtn = d.hit(ctx, lk.id("lobby-go", idx), btn_r);
                    clicou_btn = hbtn.clicked;
                }
                const hcard = d.hit(ctx, lk.id("lobby-card", idx), card);
                const hk = anim.to(anim.id("lobby-h", idx), if (hcard.hovered or over_card) 1 else 0, 20);
                const sk_sel = anim.to(anim.id("lobby-sel", idx), if (sel) 1 else 0, 18);
                const btn_k = anim.to(anim.id("lobby-btn", idx), if (mostra_btn) 1 else 0, 20);

                const cr = pc.raio(ctx, 10);
                const base_bg = ctx.col(.surface).alpha(0.65).mix(ctx.col(.elevated), hk * 0.65);
                d.rect(dl, card, base_bg, cr);
                if (sk_sel > 0.01) {
                    d.rect(dl, card, ctx.col(.selected).alpha(sk_sel), cr);
                    d.rect(dl, .{ .x = card.x + 2, .y = card.y + card_h * (0.5 - 0.26 * sk_sel), .w = 3, .h = card_h * 0.52 * sk_sel }, ctx.col(.accent), pc.raio(ctx, 2));
                }
                const border_c = ctx.col(.border).alpha(0.65 + 0.35 * hk).mix(ctx.col(.accent), sk_sel * 0.7);
                d.border(dl, card, border_c, cr, 1);

                // Avatar colorido gerado pelo nome do lobby.
                const av_x = card.x + 28;
                const av_y = card.y + card_h / 2;
                pc.avatar(ctx, dl, av_x, av_y, 16, b.nome, false);

                // Pílula de membros à direita (desliza suavemente para abrir espaço ao botão "Entrar").
                const oc_cor, const oc_txt = ocupacaoLobby(ctx, b.membros);
                var mb: [24]u8 = undefined;
                const mt = std.fmt.bufPrint(&mb, "{d}", .{b.membros}) catch "";
                const pill_w = d.width(fm(ctx, .medium), 11.5, mt) + 30;
                const pill_x = card.right() - 12 - pill_w - btn_k * (join_w + 8);
                const pill_r: Rect = .{ .x = pill_x, .y = card.y + (card_h - 24) / 2, .w = pill_w, .h = 24 };
                d.rect(dl, pill_r, oc_cor.alpha(0.13), pc.raio(ctx, 12));
                pc.icone(dl, ic.usuarios, 9.5, pill_r.x + 12, pill_r.y + 12, oc_cor);
                d.text(dl, fm(ctx, .medium), 11.5, pill_r.x + 22, d.centerY(pill_r, 11.5), oc_cor.mix(ctx.col(.text), 0.15), mt);

                // Botão rápido "Entrar".
                if (btn_k > 0.02) {
                    const br_anim: Rect = .{ .x = btn_r.x + (1 - btn_k) * 8, .y = btn_r.y, .w = btn_r.w, .h = btn_r.h };
                    const b_over = br_anim.contains(ctx.mouse.x, ctx.mouse.y);
                    const b_cor = if (b_over) ctx.col(.accent).mix(ctx.col(.accent_text), 0.1) else ctx.col(.accent);
                    d.rect(dl, br_anim, b_cor.alpha(btn_k), pc.raio(ctx, 8));
                    d.text(dl, f(ctx, .semibold), 12, br_anim.x + 10, d.centerY(br_anim, 12), ctx.col(.accent_text).alpha(btn_k), join_lbl);
                    pc.icone(dl, ic.seta_dir, 9.5, br_anim.right() - 12, br_anim.y + br_anim.h / 2, ctx.col(.accent_text).alpha(btn_k));
                }

                // Nome e status de ocupação.
                const tx = card.x + 54;
                const max_tw = @max(40, pill_r.x - tx - 10);
                _ = d.textClipped(dl, f(ctx, .semibold), 13.5, tx, card.y + 9, ctx.col(.text), b.nome, max_tw);
                d.circle(dl, tx + 3.5, card.y + 35, 3, oc_cor);
                _ = d.textClipped(dl, f(ctx, .regular), 11.5, tx + 11, card.y + 28, ctx.col(.muted), oc_txt, max_tw - 11);

                if (clicou_btn) {
                    selecionarLobby(dg, b.nome);
                    entrar_agora = true;
                } else if (hcard.clicked) {
                    const dup = dg.ultimo_clique_i != null and dg.ultimo_clique_i.? == bi and (ctx.now_ms - dg.ultimo_clique_ms) < 420;
                    selecionarLobby(dg, b.nome);
                    dg.ultimo_clique_i = bi;
                    dg.ultimo_clique_ms = ctx.now_ms;
                    if (dup and !dg.esperando) entrar_agora = true;
                }
            }

            var total_h = @as(f32, @floatFromInt(n_ord)) * stride - card_gap;
            if (s.m.busca_cursor != 0 and n_ord < max_lobbies) {
                const more_y = y_base + total_h + 10;
                const more_txt = if (dg.buscando) tr("Carregando…", "Loading…") else tr("Carregar mais lobbies", "Load more lobbies");
                const more_w = comp.buttonWidth(ctx, more_txt, .soft);
                const more_r: Rect = .{ .x = inner.x + (inner.w - more_w) / 2, .y = more_y, .w = more_w, .h = 32 };
                if (more_r.bottom() >= inner.y and more_r.y <= inner.bottom()) {
                    c.ImGui_BeginDisabled(dg.esperando);
                    if (comp.button(ctx, dl, lk.id("dlg-mais-lobbies", 0), more_r, more_txt, .{ .kind = .soft }))
                        pedirBusca(s, ctx, dg, s.m.busca_cursor);
                    c.ImGui_EndDisabled();
                }
                total_h += 48;
            }
            dg.rol_busca.altura = total_h;
        }
        c.ImGui_PopClipRect();

        if (dg.rol_busca.sobra(inner)) {
            const fundo = ctx.col(.overlay);
            c.ImDrawList_AddRectFilledMultiColor(dl, d.v(inner.x, inner.bottom() - 24), d.v(inner.right(), inner.bottom()), fundo.alpha(0).u(), fundo.alpha(0).u(), fundo.alpha(0.92).u(), fundo.alpha(0.92).u());
        }
    } else {
        // --- Abas manuais: Entrar por nome, Criar ou Registrar ------------------------------
        c.ImGui_BeginDisabled(dg.esperando);
        enter = pc.campo(
            ctx,
            dl,
            .{ .x = r.x + pad, .y = y, .w = w - 2 * pad, .h = 40 },
            "##rede",
            &dg.nome,
            if (registrar) tr("Nome deste computador", "This computer's name") else tr("Nome da rede", "Network name"),
            ic.rede,
            .{ .focar = focar },
        );
        y += 50;
        if (!registrar) {
            const dica_senha = if (criar) tr("Senha (vazia: rede pública)", "Password (empty: public network)") else tr("Senha (só se for privada)", "Password (private networks only)");
            enter = pc.campo(ctx, dl, .{ .x = r.x + pad, .y = y, .w = w - 2 * pad, .h = 40 }, "##senha", &dg.senha, dica_senha, ic.cadeado, .{ .senha = true }) or enter;
            y += 50;
        } else y += 2;
        c.ImGui_EndDisabled();

        // Histórico de lobbies recentes (1 clique preenche e conecta).
        if (dg.tipo == .entrar and s.extras.n_recentes > 0) {
            d.text(dl, f(ctx, .medium), 11.5, r.x + pad + 2, y, ctx.col(.faint), tr("Recentes", "Recent"));
            var rx = r.x + pad;
            const ry = y + 18;
            const max_r = @min(s.extras.n_recentes, 6);
            for (s.extras.recentes[0..max_r], 0..) |rec, ri| {
                const nm = rec.nome();
                const rw = @min(@as(f32, 160), d.width(f(ctx, .medium), 11.5, nm) + (if (rec.privada) @as(f32, 30) else 20));
                if (rx + rw > r.right() - pad) break;
                const rr_p: Rect = .{ .x = rx, .y = ry, .w = rw, .h = 26 };
                const hr = d.hit(ctx, lk.id("dlg-rec", ri), rr_p);
                d.rect(dl, rr_p, if (hr.hovered) ctx.col(.hover).alpha(1.5) else ctx.col(.elevated), pc.raio(ctx, 13));
                d.border(dl, rr_p, if (hr.hovered) ctx.col(.accent).alpha(0.5) else ctx.col(.border), pc.raio(ctx, 13), 1);
                var tx_r = rr_p.x + 10;
                if (rec.privada) {
                    pc.icone(dl, ic.cadeado, 9, tx_r + 3, rr_p.y + 13, ctx.col(.faint));
                    tx_r += 12;
                }
                _ = d.textClipped(dl, f(ctx, .medium), 11.5, tx_r, d.centerY(rr_p, 11.5), ctx.col(.text), nm, rr_p.right() - tx_r - 8);
                if (hr.clicked and !dg.esperando) {
                    selecionarLobby(dg, nm);
                    if (s.extras.senhaRede(nm)) |pw| {
                        const pn = @min(pw.len, dg.senha.len - 1);
                        @memcpy(dg.senha[0..pn], pw[0..pn]);
                    }
                    entrar_agora = true;
                }
                rx += rw + 6;
            }
            y += 54;
        }

        if (dg.erro_len > 0) {
            bannerErro(ctx, dl, .{ .x = r.x + pad, .y = y, .w = w - 2 * pad, .h = 34 }, dg.erro[0..dg.erro_len]);
            y += 42;
        }
    }

    // Rodapé do diálogo: seleção/dica à esquerda, Cancelar + ação principal à direita.
    const ok_txt = if (registrar)
        (if (dg.esperando) tr("Registrando", "Registering") else tr("Registrar", "Register"))
    else if (criar)
        (if (dg.esperando) tr("Criando", "Creating") else tr("Criar", "Create"))
    else if (dg.esperando and !dg.buscando)
        tr("Entrando", "Joining")
    else
        tr("Entrar", "Join");
    const entrando_spin = dg.esperando and !dg.buscando;
    const ok_w = comp.buttonWidth(ctx, ok_txt, .primary) + (if (entrando_spin) @as(f32, 24) else 0);
    const ok_r: Rect = .{ .x = r.right() - pad - ok_w, .y = by, .w = ok_w, .h = bh };
    const cancel_txt = tr("Cancelar", "Cancel");
    const cancel_w = comp.buttonWidth(ctx, cancel_txt, .soft);
    const cancel_r: Rect = .{ .x = ok_r.x - 10 - cancel_w, .y = by, .w = cancel_w, .h = bh };

    if (em_lobbies) {
        const sel_txt = std.mem.sliceTo(&dg.nome, 0);
        const max_lw = @max(40, cancel_r.x - (r.x + pad) - 12);
        if (sel_txt.len > 0) {
            pc.icone(dl, ic.check, 11, r.x + pad + 7, by + bh / 2, ctx.col(.online));
            _ = d.textClipped(dl, f(ctx, .medium), 12.5, r.x + pad + 20, d.centerY(.{ .x = 0, .y = by, .w = 0, .h = bh }, 12.5), ctx.col(.text), sel_txt, max_lw - 20);
        } else {
            _ = d.textClipped(dl, f(ctx, .regular), 11.8, r.x + pad + 2, d.centerY(.{ .x = 0, .y = by, .w = 0, .h = bh }, 11.8), ctx.col(.faint), tr("Clique duas vezes num lobby para entrar", "Double-click a lobby to join"), max_lw);
        }
    } else if (dg.tipo == .entrar) {
        const col_txt = tr("Colar convite", "Paste invite");
        const col_w = comp.buttonWidth(ctx, col_txt, .soft);
        if (r.x + pad + col_w < cancel_r.x - 8 and comp.button(ctx, dl, lk.id("dlg-colar-convite", 0), .{ .x = r.x + pad, .y = by, .w = col_w, .h = bh }, col_txt, .{ .kind = .soft })) {
            colarConvite(s, ctx, dg);
        }
    }

    var fechar = h_close.clicked or comp.button(ctx, dl, lk.id("dlg-cancelar", 0), cancel_r, cancel_txt, .{ .kind = .soft });
    const pode_entrar = !dg.esperando and (!em_lobbies or std.mem.sliceTo(&dg.nome, 0).len > 0);
    c.ImGui_BeginDisabled(!pode_entrar);
    const ok = comp.button(ctx, dl, lk.id("dlg-entrar", 0), ok_r, ok_txt, .{ .kind = if (pode_entrar or dg.esperando) .primary else .soft });
    c.ImGui_EndDisabled();
    if (entrando_spin) spinner(dl, ctx, ok_r.right() - 20, ok_r.y + bh / 2, 6.5, ctx.col(.accent_text));
    entradaCasca(ctx, cs, k);

    if (!dg.esperando and (ok or enter or entrar_agora)) pedirEntrada(s, ctx, dg);
    fechar = fechar or c.ImGui_IsKeyPressed(c.ImGuiKey_Escape) or (cliqueFora(ctx, r, dg.aberto_em) and !dg.esperando);
    if (fechar) s.dialogo = null;
}

/// Leva `texto` para a área de transferência. Falso se não deu (grande demais, ou a SDL
/// recusou).
fn paraAreaDeTransferencia(texto: []const u8) bool {
    var z: [2048]u8 = undefined;
    const t = std.fmt.bufPrintSentinel(&z, "{s}", .{texto}, 0) catch return false;
    return c.SDL_SetClipboardText(t.ptr);
}

fn copiar(s: *Estado, ctx: *d.Ctx, texto: []const u8) void {
    if (!paraAreaDeTransferencia(texto)) return avisar(s, ctx, tr("Não deu para copiar", "Couldn't copy"));
    var b: [160]u8 = undefined;
    avisar(s, ctx, lk.i18n.fmt(&b, "{s} copiado", "{s} copied", .{texto}));
}

fn avisar(s: *Estado, ctx: *d.Ctx, msg: []const u8) void {
    avisarEm(s, ctx.now_ms, msg);
}

/// O balão embaixo da tela, por 2,6 s (fora do quadro também: o main processa o daemon antes).
fn avisarEm(s: *Estado, now_ms: i64, msg: []const u8) void {
    const n = @min(msg.len, s.aviso.len);
    @memcpy(s.aviso[0..n], msg[0..n]);
    s.aviso_len = n;
    s.aviso_ate = now_ms + 2600;
}

fn desenhaAviso(s: *Estado, ctx: *d.Ctx) void {
    const vis = ctx.now_ms < s.aviso_ate;
    if (vis) anim.at(s.aviso_ate);
    const k = anim.to(anim.id("aviso", 0), if (vis) 1 else 0, 16);
    if (k < 0.02) return;
    const dl = ctx.fg;
    const t = s.aviso[0..s.aviso_len];
    // Um aviso longo (os do daemon podem ser) é cortado na largura da janela.
    const tw = @min(d.width(f(ctx, .medium), 13.5, t), @max(40, ctx.win.w - 80));
    const r: Rect = .{ .x = (ctx.win.w - tw) / 2 - 22, .y = ctx.win.h - 92 + (1 - k) * 12, .w = tw + 44, .h = 40 };
    d.shadow(dl, r, pc.raio(ctx, 20), 18, ctx.col(.shadow).alpha(k));
    d.rect(dl, r, ctx.col(.overlay).alpha(k), pc.raio(ctx, 20));
    d.border(dl, r, ctx.col(.border).alpha(k), pc.raio(ctx, 20), 1);
    _ = d.textClipped(dl, f(ctx, .medium), 13.5, r.x + 22, d.centerY(r, 13.5), ctx.col(.text).alpha(k), t, tw + 1);
}
