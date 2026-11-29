//! O grafo da rede: uma simulação de forças no estilo do grafo de notas do larperNotes
//! (`larperNotes/src/ui/graph.zig`), adaptada aos peers. Repulsão entre conectados, mola nos
//! links, puxão para o centro e um anel para quem está online mas ainda não tem canal.
//! Arrastar move a vista ou um peer, a roda aproxima, o hover acende os vizinhos, o clique
//! num peer abre o detalhe dele e os rótulos só aparecem onde cabem.
//! O modelo é trocado inteiro a cada estado do daemon: os nós guardam a chave do peer, e os
//! índices e textos do modelo são procurados de novo a cada modelo novo (`Modelo.geracao`).
const std = @import("std");
const lk = @import("larperkit");
const c = lk.c;
const d = lk.draw;
const mo = @import("modelo.zig");
const pc = @import("pecas.zig");
const tr = lk.i18n.tr;

const Rect = d.Rect;
const Rgba = d.Rgba;

pub const max_nodes = 80;
pub const max_edges = 80;
const max_labels = 28;
const alpha_stop: f32 = 0.008;

const Node = struct {
    x: f32 = 0,
    y: f32 = 0,
    vx: f32 = 0,
    vy: f32 = 0,
    /// A chave do peer (`chave`): o RID, ou um hash do nome nos dados de exemplo.
    rid: u64 = 0,
    /// Índices no modelo, para abrir o peer certo, e os textos dele: valem só para o modelo
    /// da geração `Estado.geracao` (são procurados de novo pela chave a cada modelo).
    rede: usize = 0,
    peer: usize = 0,
    degree: u32 = 0,
    pinned: bool = false,
    self: bool = false,
    pendente: bool = false,
    rota: mo.Rota = .offline,
    ping: f32 = 0,
    nome: []const u8 = "",
    ip: []const u8 = "",
    hk: f32 = 0,
};

const Edge = struct { a: u32, b: u32, ping: f32 = 0 };

const Pos = struct { rid: u64 = 0, x: f32 = 0, y: f32 = 0 };

pub const Estado = struct {
    nodes: [max_nodes]Node = undefined,
    n: usize = 0,
    edges: [max_edges]Edge = undefined,
    m: usize = 0,
    /// Quantos peers online/pendentes existem no modelo (pode passar de `max_nodes - 1`).
    total_online: usize = 0,
    alpha: f32 = 1,
    orphans_dirty: bool = true,
    /// Posições do quadro anterior, para um peer novo não nascer no mesmo ponto.
    pos: [max_nodes]Pos = @splat(.{}),
    pos_n: usize = 0,
    assinatura: u64 = 0,
    /// A geração do modelo a que os nós se referem (ver `Modelo.geracao`).
    geracao: u64 = std.math.maxInt(u64),
    cam_x: f32 = 0,
    cam_y: f32 = 0,
    zoom: f32 = 1,
    zoom_target: f32 = 1,
    drag: ?usize = null,
    /// Onde o botão desceu sobre o nó arrastado: soltar quase no mesmo lugar é um clique.
    drag_ini: [2]f32 = .{ 0, 0 },
    panning: bool = false,
    fit: bool = true,
    anchor: ?[4]f32 = null,
};

/// O que o desenho do grafo devolve: onde ele termina e o peer clicado (índices no modelo).
pub const Resultado = struct { fim: f32, abrir: ?[2]usize = null };

fn mass(n: Node) f32 {
    return 1 + @sqrt(@as(f32, @floatFromInt(n.degree)));
}

fn radiusOf(n: Node) f32 {
    if (n.self) return 8;
    if (n.degree == 0) return 2.6;
    return @min(3.0 + @sqrt(@as(f32, @floatFromInt(n.degree))) * 1.2, 8.5);
}

fn screenRadius(n: Node, z: f32) f32 {
    return radiusOf(n) * std.math.clamp(0.55 + 0.45 * z, 0.5, 1.6);
}

fn forcas(n: usize) struct { link: f32, repulse: f32 } {
    const k = @sqrt(@as(f32, @floatFromInt(@max(n, 1))));
    return .{ .link = 48 + @min(k * 0.8, 24), .repulse = 2.4 + @min(k * 0.05, 1.2) };
}

fn assinatura(m: *const mo.Modelo) u64 {
    var h = std.hash.Wyhash.init(0);
    h.update(std.mem.asBytes(&m.redes.len));
    // Inclui só os primeiros `max_nodes * 2` online relevantes para não re-hashar milhares de
    // peers ociosos quando apenas alguém no fim da lista pisca.
    var contados: usize = 0;
    var online_total: usize = 0;
    for (m.redes) |r| {
        h.update(r.nome);
        for (r.peers) |p| {
            if (p.rota == .offline and !p.pendente) continue;
            online_total += 1;
            const prioritario = p.rota == .direta or p.rota == .relay or p.pendente;
            if (!prioritario and contados >= max_nodes) continue;
            contados += 1;
            h.update(std.mem.asBytes(&p.rid));
            h.update(std.mem.asBytes(&p.rota));
            h.update(std.mem.asBytes(&p.pendente));
        }
    }
    h.update(std.mem.asBytes(&online_total));
    return h.final();
}

fn acharPos(s: *const Estado, rid: u64) ?Pos {
    for (s.pos[0..s.pos_n]) |p| if (p.rid == rid) return p;
    return null;
}

fn adicionarNo(s: *Estado, n: Node) ?usize {
    if (s.n == s.nodes.len) return null;
    s.nodes[s.n] = n;
    const i = s.n;
    s.n += 1;
    return i;
}

/// A chave de um peer no grafo. Nos dados de exemplo o RID é 0: usa nome + posição para não
/// juntar todos.
fn chave(ri: usize, pi: usize, p: *const mo.Peer) u64 {
    if (p.rid != 0) return p.rid;
    return (std.hash.Wyhash.hash(ri, p.nome) ^ (@as(u64, pi) << 48)) | (@as(u64, 1) << 63);
}

/// Acompanha o modelo novo: com a mesma topologia, só procura cada nó de novo pela chave
/// (os índices e os textos mudam a cada estado); senão refaz o grafo.
fn atualizar(s: *Estado, m: *const mo.Modelo) void {
    if (s.n > 0 and m.geracao == s.geracao) return;
    s.geracao = m.geracao;
    const sig = assinatura(m);
    if (s.n > 0 and sig == s.assinatura and ressincronizar(s, m)) return;
    reconstruir(s, m, sig);
}

/// Acha cada nó no modelo pela chave e atualiza índices, textos e latência. Falso se algum
/// sumiu (aí a topologia mudou e o grafo é refeito).
fn ressincronizar(s: *Estado, m: *const mo.Modelo) bool {
    const Ix = struct { k: u64, i: u32 };
    var ix: [max_nodes]Ix = undefined;
    const n = s.n - 1;
    for (s.nodes[1..s.n], ix[0..n], 1..) |nd, *o, i| o.* = .{ .k = nd.rid, .i = @intCast(i) };
    std.mem.sort(Ix, ix[0..n], {}, struct {
        fn lt(_: void, a: Ix, b: Ix) bool {
            return a.k < b.k;
        }
    }.lt);
    var achado: [max_nodes]bool = @splat(false);
    var achados: usize = 0;
    s.nodes[0].nome = if (m.eu.nome.len > 0) m.eu.nome else "eu";
    s.nodes[0].ip = m.eu.ip;
    for (m.redes, 0..) |r, ri| for (r.peers, 0..) |*p, pi| {
        if (p.rota == .offline and !p.pendente) continue;
        const k = chave(ri, pi, p);
        var lo: usize = 0;
        var hi: usize = n;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (ix[mid].k < k) lo = mid + 1 else hi = mid;
        }
        if (lo == n or ix[lo].k != k) continue;
        const ni = ix[lo].i;
        // O mesmo peer em duas redes: fica o da primeira, como na montagem.
        if (achado[ni]) continue;
        achado[ni] = true;
        achados += 1;
        const nd = &s.nodes[ni];
        nd.rede = ri;
        nd.peer = pi;
        nd.nome = p.nome;
        nd.ip = p.ip;
        nd.ping = p.ping;
    };
    if (achados != n) return false;
    for (s.edges[0..s.m]) |*e| e.ping = s.nodes[e.b].ping;
    return true;
}

/// Refaz a topologia. As posições dos peers conhecidos continuam.
/// Prioriza peers conectados (direto/relay) e pendentes antes de peers apenas online,
/// evitando que redes públicas enormes expulsem os canais ativos do grafo.
fn reconstruir(s: *Estado, m: *const mo.Modelo, sig: u64) void {
    const antes = s.n;
    const antes_m = s.m;
    s.n = 0;
    s.m = 0;
    s.total_online = 0;
    // Os índices dos nós mudam: um arrasto em andamento apontaria para outro peer.
    s.drag = null;

    const eu: Node = .{
        .rid = 0,
        .self = true,
        .pinned = true,
        .degree = 0,
        .rota = .online,
        .nome = if (m.eu.nome.len > 0) m.eu.nome else "eu",
        .ip = m.eu.ip,
    };
    _ = adicionarNo(s, eu);

    var vistos: [max_nodes]u64 = undefined;
    var nv: usize = 0;
    const fz = forcas(max_nodes);
    var novo_conectado: usize = 0;

    // Passada 0: conectados e pendentes; passada 1: online sem canal até encher o limite.
    for (0..2) |passada| {
        for (m.redes, 0..) |r, ri| {
            for (r.peers, 0..) |*p, pi| {
                if (p.rota == .offline and !p.pendente) continue;
                const prioritario = p.rota == .direta or p.rota == .relay or p.pendente;
                if (passada == 0) {
                    s.total_online += 1;
                    if (!prioritario) continue;
                } else {
                    if (prioritario) continue;
                }
                if (s.n == s.nodes.len) continue;
                const k = chave(ri, pi, p);
                if (std.mem.findScalar(u64, vistos[0..nv], k) != null or nv == vistos.len) continue;
                vistos[nv] = k;
                nv += 1;

                const antiga = acharPos(s, k);
                var x: f32 = 0;
                var y: f32 = 0;
                if (antiga) |a| {
                    x = a.x;
                    y = a.y;
                } else if (p.rota == .direta or p.rota == .relay) {
                    // Posição inicial já próxima da distância da mola: converge em poucos passos.
                    const ang = @as(f32, @floatFromInt(novo_conectado)) * 2.39996323;
                    const rr = fz.link + @min(p.ping, 260) * 0.42;
                    x = @cos(ang) * rr;
                    y = @sin(ang) * rr;
                    novo_conectado += 1;
                } else {
                    const ang = @as(f32, @floatFromInt(nv)) * 2.39996323;
                    const rr = fz.link * 2.2;
                    x = @cos(ang) * rr;
                    y = @sin(ang) * rr;
                }

                const idx = adicionarNo(s, .{
                    .x = x,
                    .y = y,
                    .rid = k,
                    .rede = ri,
                    .peer = pi,
                    .rota = p.rota,
                    .ping = p.ping,
                    .pendente = p.pendente,
                    .nome = p.nome,
                    .ip = p.ip,
                }) orelse break;
                if (p.rota == .direta or p.rota == .relay) {
                    if (s.m < s.edges.len) {
                        s.edges[s.m] = .{ .a = 0, .b = @intCast(idx), .ping = p.ping };
                        s.m += 1;
                        s.nodes[0].degree += 1;
                        s.nodes[idx].degree += 1;
                    }
                }
            }
        }
    }

    s.orphans_dirty = true;
    if (antes == 0) {
        // Primeira abertura: aquece alguns passos para o grafo já nascer organizado.
        s.alpha = 1;
        s.fit = true;
        const fz0 = forcas(s.n);
        for (0..20) |_| step(s, fz0.link, fz0.repulse);
    } else if (s.m != antes_m) {
        // Novos canais abertos/fechados: reaquece o suficiente para puxar os nós do anel externo.
        s.alpha = @max(s.alpha, 0.42);
    } else {
        // Mudança incremental (comum em redes grandes): reaquece suave sem sequestrar a câmera.
        s.alpha = @max(s.alpha, 0.22);
    }
    s.assinatura = sig;
}

fn step(s: *Estado, link_len: f32, repulse: f32) void {
    const nodes = s.nodes[0..s.n];
    if (s.alpha >= alpha_stop) {
        const reach = link_len * 4.5;
        const reach2 = reach * reach;
        var i: usize = 0;
        while (i < s.n) : (i += 1) {
            if (nodes[i].degree == 0) continue;
            const mi = mass(nodes[i]);
            const ri = radiusOf(nodes[i]);
            const xi = nodes[i].x;
            const yi = nodes[i].y;
            var j: usize = i + 1;
            while (j < s.n) : (j += 1) {
                if (nodes[j].degree == 0) continue;
                const dx = nodes[j].x - xi;
                const dy = nodes[j].y - yi;
                if (@abs(dx) > reach or @abs(dy) > reach) continue;
                const d2 = dx * dx + dy * dy;
                if (d2 > reach2) continue;
                const dist = @sqrt(@max(d2, 0.25));
                var f = repulse * mi * mass(nodes[j]) / dist * s.alpha;
                const gap = dist - (ri + radiusOf(nodes[j]) + link_len * 0.45);
                if (gap < 0) f += -gap * 0.35;
                const inv = f / dist;
                const fx = dx * inv;
                const fy = dy * inv;
                nodes[i].vx -= fx;
                nodes[i].vy -= fy;
                nodes[j].vx += fx;
                nodes[j].vy += fy;
            }
        }
        for (s.edges[0..s.m]) |e| {
            const a = &nodes[e.a];
            const b = &nodes[e.b];
            const dx = b.x - a.x;
            const dy = b.y - a.y;
            const dist = @max(@sqrt(dx * dx + dy * dy), 0.1);
            // A mola fica mais longa com a latência: perto fica perto, longe fica longe.
            const want = link_len + @min(e.ping, 260) * 0.42;
            const k = (dist - want) / dist * 0.08 * s.alpha;
            const wa = 1 / @sqrt(@as(f32, @floatFromInt(@max(a.degree, 1))));
            const wb = 1 / @sqrt(@as(f32, @floatFromInt(@max(b.degree, 1))));
            a.vx += dx * k * wa;
            a.vy += dy * k * wa;
            b.vx -= dx * k * wb;
            b.vy -= dy * k * wb;
        }
        for (nodes) |*p| {
            if (p.pinned or p.degree == 0) continue;
            const g: f32 = 0.005;
            p.vx -= p.x * g * s.alpha;
            p.vy -= p.y * g * s.alpha;
            p.vx *= 0.62;
            p.vy *= 0.62;
            p.x += std.math.clamp(p.vx, -60, 60);
            p.y += std.math.clamp(p.vy, -60, 60);
        }
        s.alpha *= 0.955;
        if (s.alpha < alpha_stop) s.alpha = 0;
    }
    if (s.orphans_dirty or s.alpha >= alpha_stop or s.drag != null) {
        placeOrphans(s, link_len);
    }
}

/// As soltas (online, sem canal) num anel em volta, em espiral de girassol.
fn placeOrphans(s: *Estado, link_len: f32) void {
    var far: f32 = 0;
    var orphans: usize = 0;
    for (s.nodes[0..s.n]) |p| {
        if (p.degree == 0 and !p.self) {
            orphans += 1;
            continue;
        }
        far = @max(far, @sqrt(p.x * p.x + p.y * p.y) + radiusOf(p));
    }
    if (orphans == 0) {
        s.orphans_dirty = false;
        return;
    }
    const r0 = if (far > 0) far + link_len * 1.35 else link_len * 1.2;
    const spacing = link_len * 0.52;
    const area = @as(f32, @floatFromInt(orphans)) * spacing * spacing;
    const r1 = @sqrt(r0 * r0 + area / std.math.pi);
    var k: usize = 0;
    var max_move: f32 = 0;
    for (s.nodes[0..s.n]) |*p| {
        if (p.degree != 0 or p.self) continue;
        const t = (@as(f32, @floatFromInt(k)) + 0.5) / @as(f32, @floatFromInt(orphans));
        const rr = @sqrt(r0 * r0 + (r1 * r1 - r0 * r0) * t);
        const ang = @as(f32, @floatFromInt(k)) * 2.39996323;
        if (p.pinned) {
            k += 1;
            continue;
        }
        const dx = (rr * @cos(ang) - p.x) * 0.24;
        const dy = (rr * @sin(ang) - p.y) * 0.24;
        p.x += dx;
        p.y += dy;
        max_move = @max(max_move, @abs(dx) + @abs(dy));
        k += 1;
    }
    if (max_move < 0.25 and s.alpha < alpha_stop and s.drag == null) s.orphans_dirty = false;
}

fn salvarPosicoes(s: *Estado) void {
    const n = @min(s.n, s.pos.len);
    for (s.nodes[0..n], 0..) |p, i| s.pos[i] = .{ .rid = p.rid, .x = p.x, .y = p.y };
    s.pos_n = n;
}

fn corDoNo(ctx: *d.Ctx, n: Node) Rgba {
    if (n.self) return ctx.col(.accent);
    if (n.pendente) return ctx.col(.danger);
    if (n.rota == .offline or n.degree == 0) return ctx.col(.faint);
    return pc.corRota(ctx, n.rota);
}

/// `interativo`: falso com um diálogo, menu ou folha por cima (o grafo lê o mouse direto, e
/// não pelos botões do ImGui, que o `BeginDisabled` já bloqueia).
pub fn desenha(s: *Estado, ctx: *d.Ctx, r: Rect, m: *const mo.Modelo, interativo: bool) Resultado {
    atualizar(s, m);
    var res: Resultado = .{ .fim = r.y + r.h };
    const fz = forcas(s.n);
    if (s.alpha >= alpha_stop or s.orphans_dirty or s.drag != null) {
        step(s, fz.link, fz.repulse);
    }

    // Enquadra.
    if (s.fit) {
        var maxx: f32 = 40;
        var maxy: f32 = 40;
        var any = false;
        for (s.nodes[0..s.n]) |n| {
            maxx = @max(maxx, @abs(n.x) + 20);
            maxy = @max(maxy, @abs(n.y) + 20);
            any = true;
        }
        if (any) {
            s.zoom_target = std.math.clamp(@min(r.w * 0.44 / maxx, r.h * 0.40 / maxy), 0.06, 3.5);
            s.cam_x = 0;
            s.cam_y = 0;
            s.anchor = null;
            if (s.alpha < 0.08) s.fit = false;
        }
    }
    s.zoom = lk.anim.step(s.zoom, s.zoom_target, 14);
    if (s.anchor) |a| {
        s.cam_x = (a[0] - (r.x + r.w / 2)) / s.zoom - a[2];
        s.cam_y = (a[1] - (r.y + r.h / 2)) / s.zoom - a[3];
        if (@abs(s.zoom - s.zoom_target) < s.zoom_target * 0.002) s.anchor = null;
    }
    if (s.alpha >= alpha_stop or s.orphans_dirty or s.drag != null or s.anchor != null) {
        lk.anim.at(ctx.now_ms + 16);
    }

    const z = s.zoom;
    const cx = r.x + r.w / 2 + s.cam_x * z;
    const cy = r.y + r.h / 2 + s.cam_y * z;
    const dl = ctx.dl;

    d.text(dl, pc.f(ctx, .semibold), 13, r.x + 4, r.y + 4, ctx.col(.muted), tr("Mapa da rede", "Network map"));
    var info_buf: [96]u8 = undefined;
    const visiveis = s.n -| 1;
    const info = if (s.total_online > visiveis)
        std.fmt.bufPrint(&info_buf, "{d}/{d} peers · {d} links · {d:.0}%", .{ visiveis, s.total_online, s.m, s.zoom * 100 }) catch ""
    else
        std.fmt.bufPrint(&info_buf, "{d} peers · {d} links · {d:.0}%", .{ visiveis, s.m, s.zoom * 100 }) catch "";
    d.text(dl, pc.fm(ctx, .regular), 10.5, r.x + 4, r.y + 21, ctx.col(.faint), info);

    // Grade discreta e leve (quadrados 2×2 adaptativos: ~40x menos triângulos que círculos).
    var grid = 34 * s.zoom;
    while (grid < 24 and grid > 0.01) grid *= 2;
    if (grid >= 24) {
        const dot_col = ctx.col(.faint).alpha(0.18);
        var gx = r.x + @mod(cx - r.x, grid);
        while (gx < r.right()) : (gx += grid) {
            var gy = r.y + @mod(cy - r.y, grid);
            while (gy < r.bottom()) : (gy += grid) {
                d.rect(dl, .{ .x = gx - 1, .y = gy - 1, .w = 2, .h = 2 }, dot_col, 0);
            }
        }
    }

    // O botão de centralizar (no rodapé) é dele: o clique ali não arrasta a vista.
    const fr: Rect = .{ .x = r.right() - 118, .y = r.bottom() - 28, .w = 108, .h = 24 };
    const hovered = interativo and c.ImGui_IsWindowHovered(0) and r.contains(ctx.mouse.x, ctx.mouse.y) and ctx.mouse.y > r.y + 28 and !fr.contains(ctx.mouse.x, ctx.mouse.y);
    var hover: ?usize = null;
    if (hovered) {
        var best: f32 = 1e9;
        for (s.nodes[0..s.n], 0..) |n, i| {
            const sx = cx + n.x * z;
            const sy = cy + n.y * z;
            const rad = screenRadius(n, z) + 8;
            const dx = ctx.mouse.x - sx;
            const dy = ctx.mouse.y - sy;
            const dd = dx * dx + dy * dy;
            if (dd < rad * rad and dd < best) {
                best = dd;
                hover = i;
            }
        }
    }
    if (s.drag) |dn| hover = dn;
    const wheel = ctx.io.*.MouseWheel;
    if (hovered and wheel != 0) {
        s.fit = false;
        const wx = (ctx.mouse.x - cx) / z;
        const wy = (ctx.mouse.y - cy) / z;
        s.anchor = .{ ctx.mouse.x, ctx.mouse.y, wx, wy };
        s.zoom_target = std.math.clamp(s.zoom_target * std.math.pow(f32, 1.18, std.math.clamp(wheel, -3, 3)), 0.05, 6);
        lk.anim.at(ctx.now_ms + 16);
    }
    if (hovered and c.ImGui_IsMouseClicked(0)) {
        s.fit = false;
        if (hover) |hn| {
            s.drag = hn;
            s.drag_ini = .{ ctx.mouse.x, ctx.mouse.y };
            s.nodes[hn].pinned = true;
        } else s.panning = true;
    }
    if (interativo and c.ImGui_IsMouseDown(0)) {
        const md = ctx.io.*.MouseDelta;
        if (s.drag) |dn| {
            s.nodes[dn].x += md.x / z;
            s.nodes[dn].y += md.y / z;
            s.alpha = @max(s.alpha, 0.2);
            s.orphans_dirty = true;
        } else if (s.panning) {
            s.anchor = null;
            s.cam_x += md.x / z;
            s.cam_y += md.y / z;
        }
    }
    if (c.ImGui_IsMouseReleased(0)) {
        if (s.drag) |dn| {
            const nd = &s.nodes[dn];
            if (!nd.self) nd.pinned = false;
            // Soltou quase onde apertou: foi um clique, e o peer abre no detalhe.
            const dx = ctx.mouse.x - s.drag_ini[0];
            const dy = ctx.mouse.y - s.drag_ini[1];
            if (interativo and !nd.self and dx * dx + dy * dy < 25 and nd.rede < m.redes.len and nd.peer < m.redes[nd.rede].peers.len)
                res.abrir = .{ nd.rede, nd.peer };
        }
        s.drag = null;
        s.panning = false;
    }

    // Vizinhos do hover, para acender só o que interessa.
    var vizinho: [max_nodes]bool = @splat(false);
    if (hover) |h| for (s.edges[0..s.m]) |e| {
        if (e.a == h) vizinho[e.b] = true;
        if (e.b == h) vizinho[e.a] = true;
    };
    const dim = lk.anim.to(lk.anim.id("grafo-dim", 0), if (hover != null) 1 else 0, 10);

    for (s.edges[0..s.m]) |e| {
        const a = s.nodes[e.a];
        const b = s.nodes[e.b];
        const lit = hover != null and (e.a == hover.? or e.b == hover.?);
        const cor = if (lit) ctx.col(.accent) else pc.corRota(ctx, if (a.self) b.rota else a.rota).alpha(0.42 * (1 - 0.7 * dim));
        d.line(dl, cx + a.x * z, cy + a.y * z, cx + b.x * z, cy + b.y * z, cor, if (lit) 2 else if (b.rota == .relay) 1 else 1.5);
    }

    for (s.nodes[0..s.n], 0..) |*n, i| {
        const sx = cx + n.x * z;
        const sy = cy + n.y * z;
        if (sx < r.x - 40 or sx > r.right() + 40 or sy < r.y - 40 or sy > r.bottom() + 40) continue;
        const is_hover = hover != null and hover.? == i;
        const is_nb = vizinho[i];
        n.hk = lk.anim.step(n.hk, if (is_hover) 1 else if (is_nb) 0.5 else 0, 14);
        const rad = screenRadius(n.*, z) * (1 + 0.25 * n.hk);
        var cor = corDoNo(ctx, n.*);
        if (hover != null and !is_hover and !is_nb) cor = cor.alpha(1 - 0.78 * dim);
        if (n.hk > 0.01) c.ImDrawList_AddCircleEx(dl, d.v(sx, sy), rad + 3 + 2 * n.hk, cor.alpha(0.45 * n.hk).u(), 0, 1.5, 0);
        d.circle(dl, sx, sy, rad + 1.2, ctx.col(.bg).alpha(cor.a * 0.9));
        d.circle(dl, sx, sy, rad, cor);
        if (n.self) {
            c.ImDrawList_AddCircleEx(dl, d.v(sx, sy), rad + 4.5, ctx.col(.online).alpha(0.85).u(), 0, 1.8, 0);
        }
    }

    desenhaRotulos(ctx, s, cx, cy, z, r, hover, &vizinho);
    salvarPosicoes(s);

    // Rodapé: centralizar e informação.
    const hc = d.hit(ctx, lk.id("grafo-centro", 0), fr);
    d.rect(dl, fr, ctx.col(.hover).alpha(if (hc.hovered) 1.6 else 0.8), pc.raio(ctx, 7));
    pc.icone(dl, pc.ic.globo, 10, fr.x + 12, fr.y + fr.h / 2, ctx.col(.accent));
    d.text(dl, pc.f(ctx, .medium), 10.5, fr.x + 26, d.centerY(fr, 10.5), ctx.col(.muted), tr("Centralizar", "Center"));
    if (hc.clicked) {
        s.fit = true;
        s.alpha = @max(s.alpha, 0.22);
        s.orphans_dirty = true;
    }
    if (hover) |h| {
        const n = s.nodes[h];
        if (n.nome.len > 0) {
            var nb: [96]u8 = undefined;
            const txt = if (n.ip.len > 0) std.fmt.bufPrint(&nb, "{s}  {s}", .{ n.nome, n.ip }) catch n.nome else n.nome;
            d.text(dl, pc.f(ctx, .medium), 11, r.x + 4, r.bottom() - 24, ctx.col(.text), txt);
        }
        // A mão: o clique abre o peer.
        if (!n.self and hovered) c.ImGui_SetMouseCursor(c.ImGuiMouseCursor_Hand);
    }
    return res;
}

/// Rótulos por prioridade, como no grafo do larperNotes: só onde não encostam num já posto.
fn desenhaRotulos(ctx: *d.Ctx, s: *Estado, cx: f32, cy: f32, z: f32, r: Rect, hover: ?usize, vizinho: *const [max_nodes]bool) void {
    const Cand = struct { i: usize, prio: f32 };
    var cands: [max_nodes]Cand = undefined;
    var nc: usize = 0;
    const min_degree: u32 = if (z < 0.35) 3 else if (z < 0.6) 2 else 0;
    for (s.nodes[0..s.n], 0..) |n, i| {
        const sx = cx + n.x * z;
        const sy = cy + n.y * z;
        if (!r.contains(sx, sy)) continue;
        const is_hover = hover != null and hover.? == i;
        const is_nb = vizinho[i];
        var prio: f32 = @floatFromInt(n.degree);
        if (n.self) prio = 1e8 + prio else if (is_hover) prio = 1e9 else if (is_nb) prio = 1e7 + prio else {
            if (n.degree == 0 and z < 1.2) continue;
            if (n.degree < min_degree) continue;
            if (hover != null) continue;
        }
        cands[nc] = .{ .i = i, .prio = prio };
        nc += 1;
    }
    std.mem.sort(Cand, cands[0..nc], {}, struct {
        fn lt(_: void, a: Cand, b: Cand) bool {
            return a.prio > b.prio;
        }
    }.lt);
    var placed: [max_labels]Rect = undefined;
    var np: usize = 0;
    for (cands[0..nc]) |cand| {
        if (np == placed.len) break;
        const n = s.nodes[cand.i];
        const strong = cand.prio >= 1e7;
        const fnt = pc.f(ctx, if (cand.prio >= 1e9) .bold else .medium);
        const fs: f32 = if (n.self) 12 else 10.5;
        const tw = d.width(fnt, fs, n.nome);
        const sx = cx + n.x * z;
        const sy = cy + n.y * z;
        const rad = screenRadius(n, z);
        const lr: Rect = .{ .x = sx - tw / 2 - 5, .y = sy + rad + 2, .w = tw + 10, .h = fs * 1.38 };
        const overlaps = for (placed[0..np]) |p| {
            if (lr.x < p.right() and lr.right() > p.x and lr.y < p.bottom() and lr.bottom() > p.y) break true;
        } else false;
        if (overlaps and !strong) continue;
        placed[np] = lr;
        np += 1;
        // Uma pílula leve atrás do rótulo evita redesenhar a fonte 5× por nó (outline antigo).
        if (strong) {
            d.rect(ctx.dl, lr, ctx.col(.overlay).alpha(0.92), 6);
            d.border(ctx.dl, lr, ctx.col(.border).alpha(0.9), 6, 1);
        } else {
            d.rect(ctx.dl, lr, ctx.col(.bg).alpha(0.76), 5);
        }
        const a: f32 = if (strong) 1 else 0.86;
        d.text(ctx.dl, fnt, fs, sx - tw / 2, lr.y + fs * 0.18, ctx.col(.text).alpha(a), n.nome);
    }
}
