//! As peças pequenas da tela: ícones (Font Awesome), painéis, pílulas, avatares, gráficos,
//! a caixa de busca e as contas de texto. Tudo em cima de `lk.draw` e das cores do tema.
const std = @import("std");
const lk = @import("larperkit");
const mo = @import("modelo.zig");
const c = lk.c;
const d = lk.draw;
const anim = lk.anim;
const tr = lk.i18n.tr;
pub const Rect = d.Rect;
pub const Rgba = d.Rgba;

/// A fonte dos ícones (Font Awesome 6, sólida). null: sem ícones (fonte não encontrada).
pub var fa: ?*c.ImFont = null;

/// Os ícones usados, pelo código no Font Awesome.
pub const ic = struct {
    pub const busca = "\u{f002}";
    pub const mais = "\u{2b}";
    pub const fechar = "\u{f00d}";
    pub const engrenagem = "\u{f013}";
    pub const energia = "\u{f011}";
    pub const cadeado = "\u{f023}";
    pub const globo = "\u{f0ac}";
    pub const copiar = "\u{f0c5}";
    pub const rede = "\u{f6ff}";
    pub const historico = "\u{f1da}";
    pub const mensagem = "\u{f27a}";
    pub const baixo = "\u{f063}";
    pub const cima = "\u{f062}";
    pub const raio = "\u{f0e7}";
    pub const servidor = "\u{f233}";
    pub const entrar = "\u{f2f6}";
    pub const sinal = "\u{f012}";
    pub const escudo = "\u{f3ed}";
    pub const relogio = "\u{f017}";
    pub const rota = "\u{f4d7}";
    pub const lua = "\u{f186}";
    pub const sol = "\u{f185}";
    pub const meio = "\u{f042}";
    pub const idioma = "\u{f1ab}";
    pub const paleta = "\u{f53f}";
    pub const ajustes = "\u{f1de}";
    pub const ok = "\u{f058}";
    pub const alerta = "\u{f071}";
    pub const grafico = "\u{f201}";
    pub const camadas = "\u{f5fd}";
    pub const usuarios = "\u{f0c0}";
    pub const seta_dir = "\u{f061}";
    pub const ordenar = "\u{f0dc}";
    pub const atualizar = "\u{f021}";
    pub const check = "\u{f00c}";
    pub const minimizar = "\u{f2d1}";
    pub const estrela = "\u{f005}";
    pub const lapis = "\u{f304}";
    pub const jogo = "\u{f11b}";
    pub const terminal = "\u{f120}";
    pub const usuario = "\u{f007}";
    pub const download = "\u{f019}";
    pub const upload = "\u{f093}";
    pub const colar = "\u{f0ea}";
    pub const pausar = "\u{f04c}";
    pub const play = "\u{f04b}";
    pub const arquivo = "\u{f15b}";
    pub const expandir = "\u{f065}";
    pub const comprimir = "\u{f066}";
    pub const celular = "\u{f3cd}";
    pub const enviar = "\u{f1d8}";
};

pub fn f(ctx: *d.Ctx, w: d.Weight) *c.ImFont {
    return ctx.ui.get(w);
}

pub fn fm(ctx: *d.Ctx, w: d.Weight) *c.ImFont {
    return ctx.mono.get(w);
}

/// Um ícone centrado em (cx, cy).
pub fn icone(dl: *c.ImDrawList, cp: []const u8, size: f32, cx: f32, cy: f32, cor: Rgba) void {
    const font = fa orelse return;
    const w = d.width(font, size, cp);
    d.text(dl, font, size, cx - w / 2, cy - size * 0.56, cor, cp);
}

/// Um raio de canto na escala do tema: `base` é o raio num tema de `metrics radius=9`. O
/// terminal fica quase quadrado; o vidro, mais redondo.
pub fn raio(ctx: *const d.Ctx, base: f32) f32 {
    return base * std.math.clamp(ctx.th.radius / 9, 0.15, 2);
}

/// O tema pede a fonte mono na interface inteira (`fonts ui="mono"`, o terminal).
pub fn temaMono(th: *const lk.theme.Theme) bool {
    return std.mem.eql(u8, th.font_ui, "mono");
}

/// Um painel. Com o estilo "painel" no tema, o desenho é o dele (o vidro tem reflexo, grão
/// e borda em degradê); sem, a superfície com a borda fina e uma sombra leve.
pub fn painel(ctx: *d.Ctx, dl: *c.ImDrawList, r: Rect, base: f32) void {
    // Numa janela menor que o mínimo (o Hyprland pode desenhar o primeiro quadro assim), o
    // layout chega a dar altura negativa: sem tamanho, não há cartão (e a sombra do kit quebra).
    if (r.w < 1 or r.h < 1) return;
    if (ctx.th.style("painel")) |st| {
        const key: usize = @intFromFloat(@abs(r.x) * 7 + @abs(r.y) * 13 + r.w);
        return d.drawStyle(ctx, dl, st, r, key);
    }
    const rr = raio(ctx, base);
    d.shadow(dl, r, rr, 10, ctx.col(.shadow).alpha(0.22));
    d.rect(dl, r, ctx.col(.surface), rr);
    d.border(dl, r, ctx.col(.border), rr, 1);
}

pub fn pillWidth(ctx: *d.Ctx, t: []const u8, ponto: bool) f32 {
    return d.width(f(ctx, .semibold), 11.5, t) + (if (ponto) @as(f32, 30) else 20);
}

/// Uma pílula colorida, com um ponto antes se `ponto`. Devolve a largura.
pub fn pill(ctx: *d.Ctx, dl: *c.ImDrawList, x: f32, y: f32, cor: Rgba, t: []const u8, ponto: bool) f32 {
    const w = pillWidth(ctx, t, ponto);
    const r: Rect = .{ .x = x, .y = y, .w = w, .h = 22 };
    d.rect(dl, r, cor.alpha(0.14), raio(ctx, 11));
    var tx = x + 10;
    if (ponto) {
        d.circle(dl, x + 13, y + 11, 3.2, cor);
        tx = x + 22;
    }
    d.text(dl, f(ctx, .semibold), 11.5, tx, d.centerY(r, 11.5), cor, t);
    return w;
}

/// A cor de um nome: uma das cores de cargo do tema (`roles`), sempre a mesma para o nome.
pub fn corDe(ctx: *const d.Ctx, nome: []const u8) Rgba {
    return ctx.th.role(@intCast(std.hash.Wyhash.hash(7, nome) % ctx.th.roles.len));
}

/// O véu que escurece a tela atrás de um diálogo ou da folha, com a sombra do tema (forte no
/// escuro, leve no claro). `k`: de 0 (sem véu) a 1.
pub fn veu(ctx: *const d.Ctx, k: f32) Rgba {
    const s = ctx.col(.shadow);
    return .{ .r = s.r, .g = s.g, .b = s.b, .a = std.math.clamp(s.a * 1.2, 0.25, 0.6) * k };
}

pub fn avatar(ctx: *d.Ctx, dl: *c.ImDrawList, cx: f32, cy: f32, r: f32, nome: []const u8, apagado: bool) void {
    const cor = if (apagado) ctx.col(.faint) else corDe(ctx, nome);
    d.circle(dl, cx, cy, r, cor.alpha(0.18));
    var buf: [2]u8 = undefined;
    const ini = iniciais(&buf, nome);
    const fs = r * 0.78;
    const box: Rect = .{ .x = cx - r, .y = cy - r, .w = 2 * r, .h = 2 * r };
    const tw = d.width(f(ctx, .bold), fs, ini);
    d.text(dl, f(ctx, .bold), fs, cx - tw / 2, d.centerY(box, fs), cor.mix(ctx.col(.text), 0.2), ini);
}

fn iniciais(buf: *[2]u8, nome: []const u8) []const u8 {
    if (nome.len == 0) return "?";
    buf[0] = std.ascii.toUpper(nome[0]);
    if (std.mem.findAny(u8, nome, "-_ ")) |i| if (i + 1 < nome.len) {
        buf[1] = std.ascii.toUpper(nome[i + 1]);
        return buf[0..2];
    };
    return buf[0..1];
}

/// O ponto de status no canto do avatar, com um anel da cor de fundo em volta.
pub fn pontoStatus(dl: *c.ImDrawList, cx: f32, cy: f32, r: f32, cor: Rgba, fundo: Rgba) void {
    d.circle(dl, cx, cy, r + 2.5, fundo);
    d.circle(dl, cx, cy, r, cor);
}

pub fn corRota(ctx: *d.Ctx, rota: mo.Rota) Rgba {
    return switch (rota) {
        .direta => ctx.col(.online),
        .relay => ctx.col(.idle),
        // Online apenas no roster (sem túnel confirmado): tom suave para não confundir com conectado.
        .online => ctx.col(.faint).mix(ctx.col(.online), 0.35),
        .offline => ctx.col(.faint),
    };
}

pub fn rotaTexto(rota: mo.Rota) []const u8 {
    return switch (rota) {
        .direta => tr("Direto", "Direct"),
        .relay => "Relay",
        .online => tr("Sem canal", "No tunnel"),
        .offline => "Offline",
    };
}

pub fn corPing(ctx: *d.Ctx, p: *const mo.Peer) Rgba {
    if (p.rota == .offline or p.rota == .online) return ctx.col(.faint);
    if (p.ping < 40) return ctx.col(.online);
    if (p.ping < 90) return ctx.col(.idle);
    return ctx.col(.danger);
}

/// Uma série como linha, com a área embaixo, entre `lo` e `hi`.
pub fn grafico(dl: *c.ImDrawList, r: Rect, vals: []const f32, lo: f32, hi: f32, cor: Rgba, espessura: f32) void {
    var pts: [130]c.ImVec2 = undefined;
    const n = @min(vals.len, pts.len - 2);
    if (n < 2) return;
    for (vals[0..n], 0..) |v, i| {
        const k = std.math.clamp((v - lo) / (hi - lo), 0, 1);
        pts[i] = d.v(r.x + r.w * @as(f32, @floatFromInt(i)) / @as(f32, @floatFromInt(n - 1)), r.bottom() - r.h * k);
    }
    pts[n] = d.v(r.right(), r.bottom());
    pts[n + 1] = d.v(r.x, r.bottom());
    c.ImDrawList_AddConcavePolyFilled(dl, &pts, @intCast(n + 2), cor.alpha(0.13).u());
    c.ImDrawList_AddPolyline(dl, &pts, @intCast(n), cor.u(), espessura, 0);
}

/// Os limites de uma série com folga, para o minigráfico não colar nas bordas.
pub fn faixa(vals: []const f32) [2]f32 {
    var lo: f32 = std.math.floatMax(f32);
    var hi: f32 = 0;
    for (vals) |x| {
        lo = @min(lo, x);
        hi = @max(hi, x);
    }
    const folga = @max((hi - lo) * 0.3, hi * 0.05 + 0.5);
    return .{ lo - folga, hi + folga };
}

pub fn tracejado(dl: *c.ImDrawList, x0: f32, x1: f32, y: f32, cor: Rgba) void {
    var x = x0;
    while (x < x1) : (x += 10) d.line(dl, x, y, @min(x + 5, x1), y, cor, 2);
}

pub fn no(dl: *c.ImDrawList, x: f32, y: f32, cor: Rgba) void {
    d.circle(dl, x, y, 8, cor.alpha(0.22));
    d.circle(dl, x, y, 4.5, cor);
}

/// A textura do ícone (assets/icon-128.png), criada no primeiro desenho.
var logo_tex: ?*c.SDL_Texture = null;

/// O símbolo do app: o próprio ícone (o husky na órbita), num quadrado de lado `s`. Sem
/// renderizador (os testes sem janela), não desenha nada.
pub fn logo(ctx: *d.Ctx, dl: *c.ImDrawList, x: f32, y: f32, s: f32) void {
    if (logo_tex == null) {
        const renderer = ctx.renderer orelse return;
        const png = @embedFile("icone");
        const surf = c.SDL_LoadPNG_IO(c.SDL_IOFromConstMem(png, png.len), true) orelse return;
        defer c.SDL_DestroySurface(surf);
        logo_tex = c.SDL_CreateTextureFromSurface(renderer, surf);
        if (logo_tex) |t| _ = c.SDL_SetTextureScaleMode(t, c.SDL_SCALEMODE_LINEAR);
    }
    const tex = logo_tex orelse return;
    c.ImDrawList_AddImageEx(dl, lk.ui_fx.refOf(tex), d.v(x, y), d.v(x + s, y + s), d.v(0, 0), d.v(1, 1), Rgba.white.u());
}

/// Um botão quadrado só com ícone, que acende com o mouse e mostra a dica.
pub fn botaoIcone(ctx: *d.Ctx, dl: *c.ImDrawList, id: usize, r: Rect, cp: []const u8, dica: []const u8) bool {
    const h = d.hit(ctx, id, r);
    const k = anim.to(anim.id("bi", id), if (h.hovered) 1 else 0, 18);
    d.rect(dl, r, ctx.col(.elevated).mix(ctx.col(.text), 0.06 * k), raio(ctx, 9));
    d.border(dl, r, ctx.col(.border).mix(ctx.col(.text), 0.08 * k), raio(ctx, 9), 1);
    icone(dl, cp, 13.5, r.x + r.w / 2, r.y + r.h / 2 - k * 0.8, ctx.col(.muted).mix(ctx.col(.text), k));
    if (dica.len > 0) d.tip(ctx, r, dica, h.hovered);
    return h.clicked;
}

/// A caixa de busca: um campo do ImGui sem moldura dentro do desenho do tema.
pub fn caixaBusca(ctx: *d.Ctx, r: Rect, buf: []u8, texto_dica: []const u8, focar: bool) void {
    _ = campo(ctx, ctx.dl, r, "##busca", buf, texto_dica, ic.busca, .{ .focar = focar });
}

pub const OpcoesCampo = struct {
    senha: bool = false,
    /// Pega o foco do teclado neste quadro.
    focar: bool = false,
};

/// Um campo de texto com ícone à esquerda e a borda que acende no foco. Devolve se o Enter
/// foi apertado nele.
pub fn campo(ctx: *d.Ctx, dl: *c.ImDrawList, r: Rect, comptime id: [:0]const u8, buf: []u8, texto_dica: []const u8, icone_: []const u8, o: OpcoesCampo) bool {
    var db: [96]u8 = undefined;
    const dica = std.fmt.bufPrintSentinel(&db, "{s}", .{texto_dica}, 0) catch "";
    d.rect(dl, r, ctx.col(.elevated), raio(ctx, 9));
    icone(dl, icone_, 12, r.x + 16, r.y + r.h / 2, ctx.col(.faint));
    c.ImGui_SetCursorScreenPos(d.v(r.x + 32, r.y + (r.h - 22) / 2));
    c.ImGui_PushFontFloat(f(ctx, .regular), 13.5);
    c.ImGui_PushStyleColor(c.ImGuiCol_FrameBg, 0);
    c.ImGui_PushStyleColor(c.ImGuiCol_FrameBgHovered, 0);
    c.ImGui_PushStyleColor(c.ImGuiCol_FrameBgActive, 0);
    c.ImGui_PushStyleColor(c.ImGuiCol_Text, ctx.col(.text).u());
    c.ImGui_PushStyleColor(c.ImGuiCol_TextDisabled, ctx.col(.faint).u());
    c.ImGui_PushStyleColor(c.ImGuiCol_TextSelectedBg, ctx.col(.accent).alpha(0.35).u());
    c.ImGui_PushStyleVarImVec2(c.ImGuiStyleVar_FramePadding, .{ .x = 0, .y = 4 });
    c.ImGui_SetNextItemWidth(r.w - 42);
    if (o.focar) c.ImGui_SetKeyboardFocusHere();
    const flags: c_int = (if (o.senha) c.ImGuiInputTextFlags_Password else 0) | c.ImGuiInputTextFlags_EnterReturnsTrue;
    const enter = c.ImGui_InputTextWithHint(id, dica, buf.ptr, buf.len, flags);
    const foco = c.ImGui_IsItemActive();
    c.ImGui_PopStyleVar();
    c.ImGui_PopStyleColorEx(6);
    c.ImGui_PopFont();
    const k = anim.to(anim.id(id, 0), if (foco) 1 else 0, 18);
    d.border(dl, r, ctx.col(.border).mix(ctx.col(.accent), k * 0.8), raio(ctx, 9), 1);
    return enter;
}

/// "1,2 MB/s", "340 KB/s".
pub fn taxa(buf: []u8, bps: f32) []const u8 {
    const r = if (bps >= 1e6)
        std.fmt.bufPrint(buf, "{d:.1} MB/s", .{bps / 1e6})
    else if (bps >= 1e3)
        std.fmt.bufPrint(buf, "{d:.0} KB/s", .{bps / 1e3})
    else
        std.fmt.bufPrint(buf, "{d:.0} B/s", .{bps});
    const s = r catch return "?";
    return if (lk.i18n.is("pt")) decimal(s) else s;
}

/// A vírgula decimal do português: "0.4" vira "0,4".
pub fn decimal(s: []u8) []u8 {
    for (s) |*ch| if (ch.* == '.') {
        ch.* = ',';
    };
    return s;
}

pub fn duracao(buf: []u8, min: u32) []const u8 {
    return (if (min < 60)
        std.fmt.bufPrint(buf, "{d} min", .{min})
    else if (min < 1440)
        std.fmt.bufPrint(buf, "{d} h {d} min", .{ min / 60, min % 60 })
    else
        std.fmt.bufPrint(buf, "{d} d {d} h", .{ min / 1440, min % 1440 / 60 })) catch "?";
}
