//! A camada de dados (spec 03 §9): os quadros Ethernet que o canal entre peers carrega no
//! kind 0 (§8.2), o ARP, o pouco de IPv4, ICMP e UDP que o nó precisa entender, e a decisão de
//! quem recebe cada quadro (§9.5 e §9.6). Tudo puro: bytes entram, bytes saem.
//!
//! Na saída (do TAP para os peers), o remetente é o próprio nó e o destino é avaliado para cada
//! peer. Na entrada (do peer P para o TAP), o remetente é P e o destino é o próprio nó. A mesma
//! tabela vale nos dois sentidos, então `classificar` serve aos dois.
const std = @import("std");

pub const Mac = [6]u8;
pub const Ip4 = [4]u8;

/// Um nó do túnel: o VIP (pelo roster) e o MAC (pelo handshake, S1/S2; spec 03 §5.5).
pub const No = struct { mac: Mac, vip: Ip4 };

pub const tam_cabecalho = 14;
/// O MTU IP da interface virtual (§9.7).
pub const mtu = 1500;
/// O menor e o maior quadro aceitos (B1): só o cabeçalho, e 14 + 1500, sem FCS nem 802.1Q.
pub const tam_min_quadro = tam_cabecalho;
pub const tam_max_quadro = tam_cabecalho + mtu;
/// O quadro ARP IPv4 sobre Ethernet, sem padding até 60 (§9.2).
pub const tam_arp = 42;

pub const tipo_ipv4: u16 = 0x0800;
pub const tipo_arp: u16 = 0x0806;
pub const tipo_ipv6: u16 = 0x86dd;

pub const proto_icmp: u8 = 1;
pub const proto_tcp: u8 = 6;
pub const proto_udp: u8 = 17;
pub const icmp_echo_resposta: u8 = 0;
pub const icmp_echo_pedido: u8 = 8;
/// O TTL dos pacotes gerados localmente (§9.3).
pub const ttl_local: u8 = 64;

pub const mac_broadcast: Mac = @splat(0xff);
pub const mac_zero: Mac = @splat(0);
pub const ip_broadcast: Ip4 = @splat(0xff);
/// A rede é 26.0.0.0/8, e este o seu broadcast dirigido (§9.1).
pub const rede_broadcast: Ip4 = .{ 26, 255, 255, 255 };
pub const prefixo_rede = 8;

/// Se o IP está em 26.0.0.0/8.
pub fn naRede(ip: Ip4) bool {
    return ip[0] == 26;
}

/// O MAC de um nó: `02 1A` ‖ os 4 octetos do VIP (§9.1). É o que se anuncia em S1/S2 e se usa
/// como origem; o MAC efetivo de um peer é sempre o que ele mandou no handshake.
pub fn macDoVip(vip: Ip4) Mac {
    return [2]u8{ 0x02, 0x1a } ++ vip;
}

/// O bit de grupo (I/G) do MAC: broadcast e multicast.
pub fn ehGrupo(mac: Mac) bool {
    return mac[0] & 1 != 0;
}

/// O MAC de grupo de um destino IPv4 (§9.1): os dois broadcasts viram `ff…ff`, e o multicast
/// 224.0.0.0/4 vira `01:00:5e` ‖ (octeto 2 AND 0x7f) ‖ octeto 3 ‖ octeto 4. Unicast é nulo.
pub fn macDeGrupo(ip: Ip4) ?Mac {
    if (igual(ip, ip_broadcast) or igual(ip, rede_broadcast)) return mac_broadcast;
    if (ehMulticast(ip)) return .{ 0x01, 0x00, 0x5e, ip[1] & 0x7f, ip[2], ip[3] };
    return null;
}

/// O MAC de grupo de um grupo IPv6: `33:33` ‖ os últimos 32 bits (§9.1).
pub fn macDeGrupoIpv6(grupo: [16]u8) Mac {
    return [2]u8{ 0x33, 0x33 } ++ grupo[12..16].*;
}

pub fn ehMulticast(ip: Ip4) bool {
    return ip[0] & 0xf0 == 0xe0;
}

// --- O quadro ------------------------------------------------------------------------------

/// O destino Ethernet de um quadro de pelo menos `tam_cabecalho` bytes.
pub fn destino(q: []const u8) Mac {
    return q[0..6].*;
}

pub fn origem(q: []const u8) Mac {
    return q[6..12].*;
}

pub fn tipo(q: []const u8) u16 {
    return std.mem.readInt(u16, q[12..14], .big);
}

/// Escreve o cabeçalho Ethernet nos 14 primeiros bytes de `out`.
pub fn montarCabecalho(out: []u8, dst: Mac, src: Mac, ethertype: u16) void {
    out[0..6].* = dst;
    out[6..12].* = src;
    std.mem.writeInt(u16, out[12..14], ethertype, .big);
}

// --- Somas de verificação (RFC 1071) -------------------------------------------------------

/// Acumula `dados` como palavras `u16be` numa soma parcial; um byte sobrando entra como o
/// byte alto de uma palavra.
pub fn somar(parcial: u32, dados: []const u8) u32 {
    var s: u32 = parcial;
    var i: usize = 0;
    while (i + 1 < dados.len) : (i += 2) s += std.mem.readInt(u16, dados[i..][0..2], .big);
    if (i < dados.len) s += @as(u32, dados[i]) << 8;
    // Dobra já aqui, para a soma de um quadro inteiro nunca transbordar.
    return (s & 0xffff) + (s >> 16);
}

/// Dobra a soma parcial em 16 bits e complementa.
pub fn finalizar(parcial: u32) u16 {
    var s = parcial;
    while (s >> 16 != 0) s = (s & 0xffff) + (s >> 16);
    return ~@as(u16, @truncate(s));
}

/// A soma de verificação da Internet. Sobre dados que já trazem a soma certa, dá 0.
pub fn checksum(dados: []const u8) u16 {
    return finalizar(somar(0, dados));
}

/// O checksum UDP (§9.3), com o pseudo-cabeçalho (origem, destino, 0, 17, comprimento UDP).
/// O campo de checksum do segmento conta como zero. Um resultado 0 vai como `ffff`, porque 0
/// no campo quer dizer "ausente".
pub fn checksumUdp(src: Ip4, dst: Ip4, segmento: []const u8) u16 {
    var s = somar(0, &src);
    s = somar(s, &dst);
    s += proto_udp;
    s += @as(u32, @intCast(segmento.len));
    s = somar(s, segmento[0..@min(6, segmento.len)]);
    if (segmento.len > 8) s = somar(s, segmento[8..]);
    const c = finalizar(s);
    return if (c == 0) 0xffff else c;
}

// --- IPv4 (§9.3) ---------------------------------------------------------------------------

pub const Ipv4 = struct {
    /// O cabeçalho inteiro, com as opções (IHL·4 bytes).
    cabecalho: []const u8,
    /// O que vem depois do cabeçalho, até o comprimento total (sem o padding Ethernet).
    dados: []const u8,
    protocolo: u8,
    origem: Ip4,
    destino: Ip4,

    /// Se é um fragmento: offset diferente de zero ou o bit MF ligado.
    pub fn fragmento(p: Ipv4) bool {
        return std.mem.readInt(u16, p.cabecalho[6..8], .big) & 0x3fff != 0;
    }
};

/// Lê e valida um pacote IPv4 (§9.3): versão 4, IHL ≥ 5, 20 ≤ IHL·4 ≤ comprimento total ≤
/// bytes disponíveis e checksum do cabeçalho válido. Opções são permitidas. Inválido é nulo.
pub fn lerIpv4(pacote: []const u8) ?Ipv4 {
    if (pacote.len < 20 or pacote[0] >> 4 != 4) return null;
    const h = @as(usize, pacote[0] & 0x0f) * 4;
    const total = std.mem.readInt(u16, pacote[2..4], .big);
    if (h < 20 or h > total or total > pacote.len) return null;
    if (checksum(pacote[0..h]) != 0) return null;
    return .{
        .cabecalho = pacote[0..h],
        .dados = pacote[h..total],
        .protocolo = pacote[9],
        .origem = pacote[12..16].*,
        .destino = pacote[16..20].*,
    };
}

/// O pacote IPv4 de um quadro (ethertype `08 00`), validado, ou nulo.
pub fn ipv4DoQuadro(q: []const u8) ?Ipv4 {
    if (q.len < tam_cabecalho or tipo(q) != tipo_ipv4) return null;
    return lerIpv4(q[tam_cabecalho..]);
}

/// Escreve o cabeçalho de 20 bytes de um pacote gerado localmente (§9.3): TOS 0, ID 0,
/// flags e offset 0, TTL 64, checksum calculado.
pub fn montarIpv4(out: *[20]u8, src: Ip4, dst: Ip4, protocolo: u8, tam_dados: usize) void {
    out.* = .{ 0x45, 0, 0, 0, 0, 0, 0, 0, ttl_local, protocolo, 0, 0 } ++ src ++ dst;
    std.mem.writeInt(u16, out[2..4], @intCast(20 + tam_dados), .big);
    std.mem.writeInt(u16, out[10..12], checksum(out), .big);
}

// --- ARP (§9.2) ----------------------------------------------------------------------------

pub const OpArp = enum(u16) { pedido = 1, resposta = 2 };

pub const Arp = struct {
    op: OpArp,
    mac_remetente: Mac,
    ip_remetente: Ip4,
    mac_alvo: Mac,
    ip_alvo: Ip4,

    /// Gratuito: o remetente anuncia o próprio IP (IP do remetente = IP alvo).
    pub fn gratuito(a: Arp) bool {
        return igual(a.ip_remetente, a.ip_alvo);
    }
};

/// Lê o ARP de um quadro (B5): ethertype `08 06`, pelo menos 42 bytes, htype 1, ptype `0800`,
/// hlen 6, plen 4 e operação 1 ou 2. Fora disso é nulo.
pub fn lerArp(q: []const u8) ?Arp {
    if (q.len < tam_arp or tipo(q) != tipo_arp) return null;
    if (!std.mem.eql(u8, q[14..20], &.{ 0x00, 0x01, 0x08, 0x00, 6, 4 })) return null;
    const op: OpArp = switch (std.mem.readInt(u16, q[20..22], .big)) {
        1 => .pedido,
        2 => .resposta,
        else => return null,
    };
    return .{
        .op = op,
        .mac_remetente = q[22..28].*,
        .ip_remetente = q[28..32].*,
        .mac_alvo = q[32..38].*,
        .ip_alvo = q[38..42].*,
    };
}

/// Monta o quadro ARP de 42 bytes, sem padding.
pub fn montarArp(dst: Mac, src: Mac, a: Arp) [tam_arp]u8 {
    var q: [tam_arp]u8 = undefined;
    montarCabecalho(&q, dst, src, tipo_arp);
    q[14..20].* = .{ 0x00, 0x01, 0x08, 0x00, 6, 4 };
    std.mem.writeInt(u16, q[20..22], @backingInt(a.op), .big);
    q[22..28].* = a.mac_remetente;
    q[28..32].* = a.ip_remetente;
    q[32..38].* = a.mac_alvo;
    q[38..42].* = a.ip_alvo;
    return q;
}

/// O pedido de `eu` pelo MAC de `procurado`: em broadcast, com MAC alvo zerado.
pub fn arpPedido(eu: No, procurado: Ip4) [tam_arp]u8 {
    return montarArp(mac_broadcast, eu.mac, .{
        .op = .pedido,
        .mac_remetente = eu.mac,
        .ip_remetente = eu.vip,
        .mac_alvo = mac_zero,
        .ip_alvo = procurado,
    });
}

/// A resposta de `eu` ao pedido de `para`, direto para o MAC dele.
pub fn arpResposta(eu: No, para: No) [tam_arp]u8 {
    return montarArp(para.mac, eu.mac, .{
        .op = .resposta,
        .mac_remetente = eu.mac,
        .ip_remetente = eu.vip,
        .mac_alvo = para.mac,
        .ip_alvo = para.vip,
    });
}

/// O anúncio ao conectar (§9.2): resposta gratuita em broadcast, com MAC alvo `ff…ff` e IP
/// alvo igual ao próprio VIP. Vai por cada canal que fica estabelecido, e a todos de novo
/// quando a interface local é recriada.
pub fn arpAnuncio(eu: No) [tam_arp]u8 {
    return montarArp(mac_broadcast, eu.mac, .{
        .op = .resposta,
        .mac_remetente = eu.mac,
        .ip_remetente = eu.vip,
        .mac_alvo = mac_broadcast,
        .ip_alvo = eu.vip,
    });
}

// --- Validação e destinatários (§9.5 e §9.6) -----------------------------------------------

/// As duas políticas de §9.6 (ESCOLHA; o que o peer oficial valida é INCERTO). A spec
/// recomenda a estrita na saída do TAP e aceitar na entrada pelo menos o que ela aceita.
pub const Variante = enum { estrita, permissiva };

/// Quem recebe um quadro.
pub const Destino = union(enum) {
    /// Reprovado: descartar só o quadro (§8.6).
    descartar,
    /// De grupo: uma cópia para cada peer com canal estabelecido e elegível. Na entrada, é
    /// entregue (só localmente: quadro de grupo recebido nunca é reenviado a outro peer).
    todos,
    /// Para um nó só. Um campo nulo não restringe: `vip` nulo é unicast só pelo MAC (outros
    /// ethertypes na variante permissiva), `mac` nulo é ARP em broadcast para aquele VIP.
    no: Alvo,

    pub const Alvo = struct { vip: ?Ip4 = null, mac: ?Mac = null };

    /// Se o nó `n` recebe o quadro. Na saída, `n` é cada peer candidato; na entrada, o
    /// próprio nó.
    pub fn aceita(d: Destino, n: No) bool {
        return switch (d) {
            .descartar => false,
            .todos => true,
            .no => |a| (if (a.vip) |v| igual(v, n.vip) else true) and
                (if (a.mac) |m| igual(m, n.mac) else true),
        };
    }
};

/// Aplica as regras de §9.6 a um quadro mandado por `remetente` e diz quem pode recebê-lo.
pub fn classificar(q: []const u8, remetente: No, variante: Variante) Destino {
    // B1.
    if (q.len < tam_min_quadro or q.len > tam_max_quadro) return .descartar;
    const dst = destino(q);
    return switch (tipo(q)) {
        tipo_ipv4 => classificarIpv4(q, dst, remetente, variante),
        tipo_arp => classificarArp(q, dst, remetente, variante),
        else => switch (variante) {
            .estrita => .descartar,
            // MAC de origem = MAC do remetente; vale para o MAC do peer ou para um grupo.
            .permissiva => if (!igual(origem(q), remetente.mac))
                .descartar
            else if (ehGrupo(dst)) .todos else .{ .no = .{ .mac = dst } },
        },
    };
}

fn classificarIpv4(q: []const u8, dst: Mac, remetente: No, variante: Variante) Destino {
    // B2: cabeçalho válido, IP e MAC de origem do remetente.
    const p = lerIpv4(q[tam_cabecalho..]) orelse return .descartar;
    if (!igual(p.origem, remetente.vip) or !igual(origem(q), remetente.mac)) return .descartar;
    // B3: broadcast e multicast só com o MAC de grupo exato.
    if (macDeGrupo(p.destino)) |g| return if (igual(dst, g)) .todos else .descartar;
    // B4: unicast vai ao peer do IP e do MAC de destino; com destino de grupo, só na permissiva.
    if (ehGrupo(dst)) return switch (variante) {
        .estrita => .descartar,
        .permissiva => .todos,
    };
    return .{ .no = .{ .vip = p.destino, .mac = dst } };
}

fn classificarArp(q: []const u8, dst: Mac, remetente: No, variante: Variante) Destino {
    // B5.
    const a = lerArp(q) orelse return .descartar;
    const gratuito_broadcast = a.gratuito() and igual(dst, mac_broadcast);
    // Respostas isentas de B6: na estrita, só a gratuita, que vai para todos. A isenção vale só
    // em broadcast: uma gratuita com destino unicast segue B6 e B7 (leitura estrita de §9.6).
    const isenta = a.op == .resposta and switch (variante) {
        .estrita => gratuito_broadcast,
        .permissiva => true,
    };
    // B6.
    if (!isenta and (!igual(a.ip_remetente, remetente.vip) or !igual(origem(q), remetente.mac) or
        !igual(a.mac_remetente, remetente.mac))) return .descartar;
    switch (variante) {
        .estrita => {
            // Gratuito em broadcast (o anúncio, ou um pedido gratuito) vai para todos.
            if (gratuito_broadcast) return .todos;
            // B7: o peer do IP alvo, pelo MAC dele ou em broadcast; outro grupo é descartado.
            if (igual(dst, mac_broadcast)) return .{ .no = .{ .vip = a.ip_alvo } };
            if (ehGrupo(dst)) return .descartar;
            return .{ .no = .{ .vip = a.ip_alvo, .mac = dst } };
        },
        .permissiva => {
            if (ehGrupo(dst)) return .todos;
            return .{ .no = .{ .vip = a.ip_alvo, .mac = dst } };
        },
    }
}

/// Entrada: se o quadro que chegou do peer `p` pode ser entregue ao próprio nó (`eu`). Depois
/// disso, o motor ainda confere que o canal é o vínculo atual e elegível daquele RID (§9.6).
pub fn aceitaEntrada(q: []const u8, p: No, eu: No, variante: Variante) bool {
    return classificar(q, p, variante).aceita(eu);
}

// --- Respostas geradas localmente (§9.4, modo sem TAP) -------------------------------------

/// A resposta que o nó dá sozinho, sem TAP, a um quadro vindo do peer `p` e já aprovado por
/// `aceitaEntrada`: ARP de resposta a um pedido pelo próprio VIP, ou ICMP echo reply a um echo
/// request para o próprio VIP. Escreve em `out` (que precisa de `q.len` bytes) e devolve o
/// quadro a mandar de volta a `p`, ou nulo se o quadro não pede resposta.
pub fn respostaLocal(q: []const u8, eu: No, p: No, out: []u8) ?[]u8 {
    if (lerArp(q)) |a| {
        if (a.op != .pedido or !igual(a.ip_alvo, eu.vip) or out.len < tam_arp) return null;
        out[0..tam_arp].* = arpResposta(eu, p);
        return out[0..tam_arp];
    }
    const ip = ipv4DoQuadro(q) orelse return null;
    const icmp = ip.dados;
    if (ip.protocolo != proto_icmp or !igual(ip.destino, eu.vip) or ip.fragmento()) return null;
    if (icmp.len < 8 or icmp[0] != icmp_echo_pedido or checksum(icmp) != 0) return null;
    const total = tam_cabecalho + 20 + icmp.len;
    if (out.len < total) return null;
    montarCabecalho(out, p.mac, eu.mac, tipo_ipv4);
    montarIpv4(out[tam_cabecalho..][0..20], eu.vip, p.vip, proto_icmp, icmp.len);
    const r = out[tam_cabecalho + 20 .. total];
    @memcpy(r, icmp);
    // Tipo 0, código 0; identificador, sequência e dados iguais.
    r[0] = icmp_echo_resposta;
    r[1] = 0;
    r[2] = 0;
    r[3] = 0;
    std.mem.writeInt(u16, r[2..4], checksum(r), .big);
    return out[0..total];
}

// --- Detector de servidores LAN e escudo de redes públicas ---------------------------------

/// Um servidor de jogo detectado no tráfego UDP vindo de um peer.
pub const ServidorLan = struct {
    jogo: []const u8,
    porta: u16,
    /// O nome que o servidor anuncia (o MOTD), em ASCII imprimível.
    nome_buf: [48]u8 = undefined,
    nome_len: u8 = 0,

    pub fn nome(s: *const ServidorLan) []const u8 {
        return s.nome_buf[0..s.nome_len];
    }

    fn comNome(s: ServidorLan, bruto: []const u8) ServidorLan {
        var r = s;
        r.nome_len = @intCast(sanitizarAscii(bruto, &r.nome_buf).len);
        return r;
    }
};

/// O grupo do anúncio de mundo aberto na LAN do Minecraft Java, e a porta.
pub const grupo_minecraft: Ip4 = .{ 224, 0, 2, 60 };
pub const porta_anuncio_minecraft = 4445;
/// A constante "offline message" do RakNet, que todo pacote desconectado traz.
const magia_raknet = [16]u8{ 0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78 };
const raknet_pong: u8 = 0x1c;

/// Reconhece dois sinais de servidor de jogo que têm formato conhecido:
///   * o anúncio do Minecraft Java ("Abrir para LAN"): multicast em 224.0.2.60:4445 com
///     `[MOTD]nome[/MOTD][AD]porta[/AD]`, mandado pelo próprio servidor a cada 1,5 s;
///   * a resposta de um servidor Minecraft Bedrock (RakNet Unconnected Pong, 0x1c) à busca da
///     aba Amigos, que chega em unicast a quem perguntou: 0x1c, tempo (8), GUID (8), a constante
///     do RakNet (16), o tamanho (u16be) e `MCPE;motd;protocolo;versão;jogadores;máximo;id;
///     mundo;modo;n;portaV4;portaV6;`.
/// Portas de jogo sozinhas não dizem nada (um broadcast para uma porta conhecida costuma ser um
/// cliente procurando servidor), então não contam.
pub fn detectarServidorLan(q: []const u8) ?ServidorLan {
    const ip = ipv4DoQuadro(q) orelse return null;
    if (ip.protocolo != proto_udp or ip.fragmento() or ip.dados.len < 8) return null;
    const src_port = std.mem.readInt(u16, ip.dados[0..2], .big);
    const dst_port = std.mem.readInt(u16, ip.dados[2..4], .big);
    const payload = ip.dados[8..];

    if (dst_port == porta_anuncio_minecraft and macDeGrupo(ip.destino) != null) {
        const motd = entre(payload, "[MOTD]", "[/MOTD]") orelse return null;
        // Sem o [AD], a porta padrão do servidor.
        var porta: u16 = 25565;
        if (entre(payload, "[AD]", "[/AD]")) |ad| {
            porta = std.fmt.parseInt(u16, std.mem.trim(u8, ad, " \r\n\t"), 10) catch return null;
            if (porta == 0) return null;
        }
        return (ServidorLan{ .jogo = "Minecraft", .porta = porta }).comNome(motd);
    }
    return pongBedrock(payload, src_port);
}

fn pongBedrock(p: []const u8, src_port: u16) ?ServidorLan {
    if (p.len < 35 or p[0] != raknet_pong or !std.mem.eql(u8, p[17..33], &magia_raknet)) return null;
    const n = std.mem.readInt(u16, p[33..35], .big);
    if (n > p.len - 35) return null;
    var campos = std.mem.splitScalar(u8, p[35..][0..n], ';');
    if (!std.mem.eql(u8, campos.first(), "MCPE")) return null;
    const motd = campos.next() orelse return null;
    // O 11º campo é a porta IPv4; sem ele (versões antigas), a porta de onde a resposta saiu.
    var porta = src_port;
    var i: usize = 2;
    while (campos.next()) |c| : (i += 1) if (i == 10) {
        porta = std.fmt.parseInt(u16, c, 10) catch src_port;
        break;
    };
    if (porta == 0) return null;
    return (ServidorLan{ .jogo = "Minecraft Bedrock", .porta = porta }).comNome(motd);
}

fn entre(s: []const u8, ini: []const u8, fim: []const u8) ?[]const u8 {
    const a = std.mem.find(u8, s, ini) orelse return null;
    const resto = s[a + ini.len ..];
    const b = std.mem.find(u8, resto, fim) orelse return null;
    return resto[0..b];
}

fn sanitizarAscii(src: []const u8, out: []u8) []const u8 {
    var n: usize = 0;
    for (src) |ch| {
        if (n == out.len) break;
        if (ch >= 0x20 and ch < 0x7f) {
            out[n] = ch;
            n += 1;
        }
    }
    const t = std.mem.trim(u8, out[0..n], " ");
    std.mem.copyForwards(u8, out[0..t.len], t);
    return out[0..t.len];
}

/// Resumo de um pacote IPv4 unicast TCP/UDP para o escudo de redes públicas.
pub const PacoteEscudo = struct {
    proto: u8,
    peer_ip: Ip4,
    porta_local: u16,
    porta_remota: u16,
    /// TCP com SYN e sem ACK: a abertura de uma conexão. Em UDP, sempre false.
    eh_syn: bool,
    /// O primeiro fragmento de um datagrama maior (MF ligado, offset 0), com a identificação IP:
    /// os fragmentos seguintes, que não trazem portas, passam ou não junto com ele.
    primeiro_fragmento: ?u16 = null,
};

/// Um fragmento IPv4 que não é o primeiro (offset ≠ 0): sem cabeçalho de transporte.
pub const FragmentoSeguinte = struct { proto: u8, peer_ip: Ip4, id: u16 };

/// O que o escudo vê num quadro.
pub const InspecaoEscudo = union(enum) {
    /// Fora do escudo: ARP, ICMP, broadcast e multicast, protocolos sem portas.
    livre,
    /// TCP ou UDP que não dá para avaliar com segurança: o cabeçalho de transporte incompleto
    /// (um TCP com menos de 20 bytes, inclusive num primeiro fragmento, RFC 1858) ou um
    /// fragmento TCP de offset 1, que reescreveria as flags na remontagem. Sob o escudo, cai.
    malformado,
    /// Um pacote inteiro, ou o primeiro fragmento, com as portas.
    pacote: PacoteEscudo,
    seguinte: FragmentoSeguinte,
};

/// Lê um quadro IPv4 para o escudo. `saida`: o quadro vai desta máquina para um peer (o peer é
/// o destino); senão, chegou de um peer (o peer é a origem).
pub fn inspecionarEscudo(q: []const u8, saida: bool) InspecaoEscudo {
    const ip = ipv4DoQuadro(q) orelse return .livre;
    if (macDeGrupo(ip.destino) != null) return .livre;
    if (ip.protocolo != proto_tcp and ip.protocolo != proto_udp) return .livre;
    const peer_ip = if (saida) ip.destino else ip.origem;
    const campo = std.mem.readInt(u16, ip.cabecalho[4..6], .big);
    const flags_off = std.mem.readInt(u16, ip.cabecalho[6..8], .big);
    const offset = flags_off & 0x1fff;
    const mais = (flags_off & 0x2000) != 0;
    if (offset != 0) {
        if (ip.protocolo == proto_tcp and offset == 1) return .malformado;
        return .{ .seguinte = .{ .proto = ip.protocolo, .peer_ip = peer_ip, .id = campo } };
    }
    const minimo: usize = if (ip.protocolo == proto_tcp) 20 else 8;
    if (ip.dados.len < minimo) return .malformado;
    const src_p = std.mem.readInt(u16, ip.dados[0..2], .big);
    const dst_p = std.mem.readInt(u16, ip.dados[2..4], .big);
    const syn = ip.protocolo == proto_tcp and (ip.dados[13] & 0x12) == 0x02;
    return .{ .pacote = .{
        .proto = ip.protocolo,
        .peer_ip = peer_ip,
        .porta_local = if (saida) src_p else dst_p,
        .porta_remota = if (saida) dst_p else src_p,
        .eh_syn = syn,
        .primeiro_fragmento = if (mais) campo else null,
    } };
}

/// O firewall de entrada das redes públicas: bloqueia o que um peer abre nesta máquina, menos
/// as portas liberadas, e deixa passar as respostas dos fluxos que esta máquina abriu. Puro: o
/// tempo vem de quem chama, e a trava também.
pub const Escudo = struct {
    portas: [16]u16 = .{25565} ++ @as([15]u16, @splat(0)),
    n_portas: usize = 1,
    fluxos: [256]Fluxo = @splat(.{}),
    fragmentos: [64]Fragmento = @splat(.{}),

    /// Quanto um fluxo sem tráfego continua liberando respostas.
    pub const validade_fluxo_ms = 120_000;
    /// Quanto os fragmentos seguintes de um primeiro fragmento liberado podem chegar (a remontagem
    /// dos sistemas desiste em 30 a 60 s; os fragmentos de um datagrama vêm juntos).
    pub const validade_fragmento_ms = 15_000;

    /// Um fluxo TCP/UDP aberto por esta máquina (`ate_ms` 0: vaga livre).
    const Fluxo = struct {
        proto: u8 = 0,
        peer_ip: Ip4 = @splat(0),
        porta_local: u16 = 0,
        porta_remota: u16 = 0,
        ate_ms: i64 = 0,

        fn de(f: Fluxo, pk: PacoteEscudo) bool {
            return f.proto == pk.proto and f.porta_local == pk.porta_local and
                f.porta_remota == pk.porta_remota and igual(f.peer_ip, pk.peer_ip);
        }
    };

    /// Um datagrama fragmentado cujo primeiro fragmento passou.
    const Fragmento = struct {
        proto: u8 = 0,
        peer_ip: Ip4 = @splat(0),
        id: u16 = 0,
        ate_ms: i64 = 0,

        fn de(f: Fragmento, s: FragmentoSeguinte) bool {
            return f.proto == s.proto and f.id == s.id and igual(f.peer_ip, s.peer_ip);
        }
    };

    pub fn configurar(e: *Escudo, portas: []const u16) void {
        const n = @min(portas.len, e.portas.len);
        @memcpy(e.portas[0..n], portas[0..n]);
        e.n_portas = n;
    }

    /// Um quadro que sai desta máquina para um peer: anota o fluxo. Só um pacote inteiro ou um
    /// primeiro fragmento traz portas; os fragmentos seguintes não anotam nada.
    pub fn saida(e: *Escudo, q: []const u8, agora: i64) void {
        const pk = switch (inspecionarEscudo(q, true)) {
            .pacote => |pk| pk,
            else => return,
        };
        const ate = agora + validade_fluxo_ms;
        for (&e.fluxos) |*f| if (f.de(pk) and f.ate_ms > agora) {
            f.ate_ms = ate;
            return;
        };
        e.fluxos[vagaMaisVelha(Fluxo, &e.fluxos)] = .{
            .proto = pk.proto,
            .peer_ip = pk.peer_ip,
            .porta_local = pk.porta_local,
            .porta_remota = pk.porta_remota,
            .ate_ms = ate,
        };
    }

    /// Um quadro que chegou de um peer sob o escudo: se passa.
    pub fn entrada(e: *Escudo, q: []const u8, agora: i64) bool {
        switch (inspecionarEscudo(q, false)) {
            .livre => return true,
            .malformado => return false,
            .seguinte => |s| {
                for (e.fragmentos) |f| if (f.ate_ms > agora and f.de(s)) return true;
                return false;
            },
            .pacote => |pk| {
                if (!e.permite(pk, agora)) return false;
                if (pk.primeiro_fragmento) |id| e.fragmentos[vagaMaisVelha(Fragmento, &e.fragmentos)] = .{
                    .proto = pk.proto,
                    .peer_ip = pk.peer_ip,
                    .id = id,
                    .ate_ms = agora + validade_fragmento_ms,
                };
                return true;
            },
        }
    }

    /// Uma porta liberada recebe tudo; fora dela, só o que não abre conexão e é de um fluxo
    /// desta máquina ainda válido.
    fn permite(e: *Escudo, pk: PacoteEscudo, agora: i64) bool {
        for (e.portas[0..e.n_portas]) |p| if (p != 0 and p == pk.porta_local) return true;
        if (pk.eh_syn) return false;
        for (&e.fluxos) |*f| if (f.ate_ms > agora and f.de(pk)) {
            f.ate_ms = agora + validade_fluxo_ms;
            return true;
        };
        return false;
    }

    /// A vaga para uma entrada nova: a que vence antes. Uma livre ou vencida sempre vence antes
    /// de qualquer válida, então só se perde um fluxo vivo com a tabela cheia de vivos.
    fn vagaMaisVelha(comptime T: type, lista: []const T) usize {
        var melhor: usize = 0;
        for (lista, 0..) |x, i| if (x.ate_ms < lista[melhor].ate_ms) {
            melhor = i;
        };
        return melhor;
    }
};

fn igual(a: anytype, b: @TypeOf(a)) bool {
    return std.mem.eql(u8, &a, &b);
}

// --- Testes (spec 03, apêndice A) ----------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

const vip_i: Ip4 = .{ 26, 10, 20, 30 };
const vip_a: Ip4 = .{ 26, 40, 50, 60 };
const no_i: No = .{ .mac = hex("021a1a0a141e"), .vip = vip_i };
const no_a: No = .{ .mac = hex("021a1a28323c"), .vip = vip_a };
const no_c: No = .{ .mac = macDoVip(.{ 26, 1, 2, 3 }), .vip = .{ 26, 1, 2, 3 } };

const v_anuncio_a = hex("ffffffffffff021a1a28323c08060001080006040002" ++ "021a1a28323c1a28323cffffffffffff1a28323c");
const v_pedido_i = hex("ffffffffffff021a1a0a141e08060001080006040001" ++ "021a1a0a141e1a0a141e0000000000001a28323c");
const v_resposta_a = hex("021a1a0a141e021a1a28323c08060001080006040002" ++ "021a1a28323c1a28323c021a1a0a141e1a0a141e");
const v_echo_pedido = hex("021a1a28323c021a1a0a141e0800" ++ "4500002700000000400100" ++ "4b1a0a141e1a28323c" ++
    "0800afb742420001737065632d632d6563686f");
const v_echo_resposta = hex("021a1a0a141e021a1a28323c0800" ++ "4500002700000000400100" ++ "4b1a28323c1a0a141e" ++
    "0000b7b742420001737065632d632d6563686f");
const v_udp_multicast = hex("01005e00023c021a1a0a141e0800" ++ "4500002a0000000040116a5f1a0a141ee000023c" ++
    "c350115d0016f0565b4d4f54445d785b2f4d4f54445d");
const v_udp_broadcast = hex("ffffffffffff021a1a0a141e0800" ++ "4500001e00000000401131a91a0a141e1affffff" ++
    "c351c352000ac7a56869");

test "MAC do nó e MACs de grupo (§9.1, A.2)" {
    try testing.expectEqual(hex("021a1a0a141e"), macDoVip(vip_i));
    try testing.expectEqual(hex("021a1a28323c"), macDoVip(vip_a));
    try testing.expectEqual(hex("01005e0000fb"), macDeGrupo(.{ 224, 0, 0, 251 }).?);
    try testing.expectEqual(hex("01005e7ffffa"), macDeGrupo(.{ 239, 255, 255, 250 }).?);
    try testing.expectEqual(hex("01005e00023c"), macDeGrupo(.{ 224, 0, 2, 60 }).?);
    try testing.expectEqual(mac_broadcast, macDeGrupo(.{ 26, 255, 255, 255 }).?);
    try testing.expectEqual(mac_broadcast, macDeGrupo(.{ 255, 255, 255, 255 }).?);
    try testing.expectEqual(@as(?Mac, null), macDeGrupo(vip_a));
    try testing.expectEqual(@as(?Mac, null), macDeGrupo(.{ 10, 255, 255, 255 }));
    try testing.expectEqual(hex("333300000001"), macDeGrupoIpv6(hex("ff020000000000000000000000000001")));
    try testing.expectEqual(hex("3333ff0a141e"), macDeGrupoIpv6(hex("ff0200000000000000000001ff0a141e")));
    try testing.expect(ehGrupo(mac_broadcast) and ehGrupo(hex("01005e000001")) and !ehGrupo(no_i.mac));
    try testing.expect(naRede(vip_i) and !naRede(.{ 25, 255, 255, 255 }) and !naRede(.{ 27, 0, 0, 0 }));
}

test "ARP: pedido, resposta e anúncio gratuito (§9.2, A.6)" {
    try testing.expectEqual(v_pedido_i, arpPedido(no_i, vip_a));
    try testing.expectEqual(v_resposta_a, arpResposta(no_a, no_i));
    try testing.expectEqual(v_anuncio_a, arpAnuncio(no_a));

    const p = lerArp(&v_pedido_i).?;
    try testing.expectEqual(OpArp.pedido, p.op);
    try testing.expectEqual(no_i.mac, p.mac_remetente);
    try testing.expectEqual(vip_i, p.ip_remetente);
    try testing.expectEqual(mac_zero, p.mac_alvo);
    try testing.expectEqual(vip_a, p.ip_alvo);
    try testing.expect(!p.gratuito());
    const g = lerArp(&v_anuncio_a).?;
    try testing.expect(g.op == .resposta and g.gratuito());

    // B5: tamanho, ethertype, htype, ptype, hlen, plen e operação.
    try testing.expectEqual(@as(?Arp, null), lerArp(v_pedido_i[0..41]));
    const trocas = [_]struct { at: usize, v: u8 }{
        .{ .at = 13, .v = 0x05 }, .{ .at = 15, .v = 0x06 }, .{ .at = 16, .v = 0x86 },
        .{ .at = 18, .v = 0x08 }, .{ .at = 19, .v = 0x10 }, .{ .at = 21, .v = 0x03 },
    };
    for (trocas) |t| {
        var q = v_pedido_i;
        q[t.at] = t.v;
        try testing.expectEqual(@as(?Arp, null), lerArp(&q));
    }
    // Padding Ethernet depois dos 42 bytes é aceito.
    const longo = v_pedido_i ++ @as([18]u8, @splat(0));
    try testing.expect(lerArp(&longo) != null);
}

test "IPv4, ICMP e UDP: cabeçalhos e somas dos vetores (§9.3, A.6)" {
    const e = ipv4DoQuadro(&v_echo_pedido).?;
    try testing.expectEqual(proto_icmp, e.protocolo);
    try testing.expectEqual(vip_i, e.origem);
    try testing.expectEqual(vip_a, e.destino);
    try testing.expectEqual(@as(usize, 19), e.dados.len);
    try testing.expect(!e.fragmento());
    try testing.expectEqual(@as(u16, 0), checksum(e.dados));

    var h: [20]u8 = undefined;
    montarIpv4(&h, vip_i, vip_a, proto_icmp, 19);
    try testing.expectEqualSlices(u8, v_echo_pedido[14..34], &h);

    for ([_][]const u8{ &v_udp_multicast, &v_udp_broadcast }) |q| {
        const u = ipv4DoQuadro(q).?;
        try testing.expectEqual(proto_udp, u.protocolo);
        const guardado = std.mem.readInt(u16, u.dados[6..8], .big);
        try testing.expectEqual(guardado, checksumUdp(u.origem, u.destino, u.dados));
        montarIpv4(&h, u.origem, u.destino, proto_udp, u.dados.len);
        try testing.expectEqualSlices(u8, u.cabecalho, &h);
    }

    // Um checksum calculado igual a 0 vai como ffff. Com origem e destino zerados, o
    // pseudo-cabeçalho e o cabeçalho sem checksum somam 17 + 8 + 8; com a porta de origem
    // `ff de`, dá 0xffff, e o complemento seria 0.
    const z = hex("ffde000000080000");
    try testing.expectEqual(@as(u16, 0xffff), checksumUdp(@splat(0), @splat(0), &z));
}

test "IPv4 inválido (§9.3)" {
    const bom = v_echo_pedido[14..];
    try testing.expect(lerIpv4(bom) != null);
    var q: [39]u8 = bom.*;
    q[0] = 0x65; // versão 6
    try testing.expectEqual(@as(?Ipv4, null), lerIpv4(&q));
    q = bom.*;
    q[0] = 0x44; // IHL 4
    try testing.expectEqual(@as(?Ipv4, null), lerIpv4(&q));
    q = bom.*;
    q[3] = 0x13; // comprimento total 19 < 20
    try testing.expectEqual(@as(?Ipv4, null), lerIpv4(&q));
    q = bom.*;
    q[3] = 0x28; // comprimento total além dos bytes
    try testing.expectEqual(@as(?Ipv4, null), lerIpv4(&q));
    q = bom.*;
    q[8] = 0x3f; // TTL trocado, checksum errado
    try testing.expectEqual(@as(?Ipv4, null), lerIpv4(&q));
    try testing.expectEqual(@as(?Ipv4, null), lerIpv4(bom[0..19]));
    // Padding depois do comprimento total fica fora de `dados`.
    const longo = bom.* ++ @as([7]u8, @splat(0));
    try testing.expectEqual(@as(usize, 19), lerIpv4(&longo).?.dados.len);
    // Com opções (IHL 6): ainda válido.
    var op: [43]u8 = undefined;
    op[0..20].* = bom[0..20].*;
    op[0] = 0x46;
    std.mem.writeInt(u16, op[2..4], 43, .big);
    op[20..24].* = .{ 1, 1, 1, 0 }; // NOP, NOP, NOP, EOL
    op[24..].* = bom[20..].*;
    op[10] = 0;
    op[11] = 0;
    std.mem.writeInt(u16, op[10..12], checksum(op[0..24]), .big);
    const p = lerIpv4(&op).?;
    try testing.expectEqual(@as(usize, 24), p.cabecalho.len);
    try testing.expectEqualSlices(u8, bom[20..], p.dados);
}

test "respostas locais: ARP e ICMP echo (§9.4, A.6)" {
    var out: [tam_max_quadro]u8 = undefined;
    // A responde ao pedido de I e ao echo request de I exatamente como nos vetores.
    try testing.expectEqualSlices(u8, &v_resposta_a, respostaLocal(&v_pedido_i, no_a, no_i, &out).?);
    try testing.expectEqualSlices(u8, &v_echo_resposta, respostaLocal(&v_echo_pedido, no_a, no_i, &out).?);

    // Pedido por outro IP, resposta ARP e anúncio: nada.
    try testing.expectEqual(@as(?[]u8, null), respostaLocal(&v_pedido_i, no_c, no_i, &out));
    try testing.expectEqual(@as(?[]u8, null), respostaLocal(&v_resposta_a, no_i, no_a, &out));
    try testing.expectEqual(@as(?[]u8, null), respostaLocal(&v_anuncio_a, no_i, no_a, &out));
    // Echo reply, destino errado, fragmento, ICMP curto ou com checksum errado: nada.
    try testing.expectEqual(@as(?[]u8, null), respostaLocal(&v_echo_resposta, no_i, no_a, &out));
    try testing.expectEqual(@as(?[]u8, null), respostaLocal(&v_echo_pedido, no_c, no_i, &out));
    var q = v_echo_pedido;
    q[34 + 4] ^= 1; // identificador muda, checksum ICMP não confere
    try testing.expectEqual(@as(?[]u8, null), respostaLocal(&q, no_a, no_i, &out));
    q = v_echo_pedido;
    q[14 + 6] = 0x20; // MF
    q[14 + 10] = 0;
    q[14 + 11] = 0;
    std.mem.writeInt(u16, q[24..26], checksum(q[14..34]), .big);
    try testing.expectEqual(@as(?[]u8, null), respostaLocal(&q, no_a, no_i, &out));
    // Buffer pequeno demais.
    try testing.expectEqual(@as(?[]u8, null), respostaLocal(&v_echo_pedido, no_a, no_i, out[0..52]));
}

test "destinatários na variante estrita (§9.5 e §9.6)" {
    const e = Variante.estrita;
    // ARP gratuito (anúncio): todos.
    try testing.expectEqual(Destino.todos, classificar(&v_anuncio_a, no_a, e));
    // Pedido em broadcast pelo VIP de A: só A, qualquer que seja o MAC dele.
    const d = classificar(&v_pedido_i, no_i, e);
    try testing.expect(d.aceita(no_a) and !d.aceita(no_c) and !d.aceita(.{ .mac = no_a.mac, .vip = no_c.vip }));
    // Resposta unicast: só o nó do IP e do MAC alvo.
    const r = classificar(&v_resposta_a, no_a, e);
    try testing.expect(r.aceita(no_i) and !r.aceita(no_c) and !r.aceita(.{ .mac = no_c.mac, .vip = vip_i }));
    // IPv4 unicast: VIP e MAC de destino.
    const u = classificar(&v_echo_pedido, no_i, e);
    try testing.expect(u.aceita(no_a) and !u.aceita(.{ .mac = no_c.mac, .vip = vip_a }) and !u.aceita(no_c));
    // Multicast e broadcast IPv4: todos.
    try testing.expectEqual(Destino.todos, classificar(&v_udp_multicast, no_i, e));
    try testing.expectEqual(Destino.todos, classificar(&v_udp_broadcast, no_i, e));

    // B2: origem IP ou MAC que não são do remetente.
    try testing.expectEqual(Destino.descartar, classificar(&v_echo_pedido, no_c, e));
    try testing.expectEqual(Destino.descartar, classificar(&v_echo_pedido, .{ .mac = no_c.mac, .vip = vip_i }, e));
    // B3: broadcast IPv4 com o MAC de grupo errado.
    var q = v_udp_multicast;
    q[5] = 0x3d;
    try testing.expectEqual(Destino.descartar, classificar(&q, no_i, e));
    var b = v_udp_broadcast;
    b[0..6].* = hex("01005e000001");
    try testing.expectEqual(Destino.descartar, classificar(&b, no_i, e));
    // B4: unicast com destino Ethernet de grupo.
    var g = v_echo_pedido;
    g[0..6].* = mac_broadcast;
    try testing.expectEqual(Destino.descartar, classificar(&g, no_i, e));
    // B6: pedido com remetente ARP ou MAC Ethernet de outro.
    try testing.expectEqual(Destino.descartar, classificar(&v_pedido_i, no_c, e));
    var p = v_pedido_i;
    p[22..28].* = no_c.mac;
    try testing.expectEqual(Destino.descartar, classificar(&p, no_i, e));
    // Resposta não gratuita de terceiro: segue B6 e cai.
    try testing.expectEqual(Destino.descartar, classificar(&v_resposta_a, no_c, e));
    // Anúncio gratuito de terceiro (proxy ARP): isento de B6, vai para todos.
    try testing.expectEqual(Destino.todos, classificar(&v_anuncio_a, no_c, e));
    // Anúncio gratuito unicast: não satisfaz B7.
    var gu = v_anuncio_a;
    gu[0..6].* = no_i.mac;
    try testing.expect(!classificar(&gu, no_a, e).aceita(no_i));
    // Gratuito unicast de terceiro que reclama o VIP de I: sem isenção, cai em B6.
    var gt = arpAnuncio(no_i);
    gt[0..6].* = no_i.mac;
    gt[6..12].* = no_c.mac;
    gt[22..28].* = no_c.mac;
    try testing.expectEqual(Destino.descartar, classificar(&gt, no_c, e));
    // Pedido gratuito em broadcast: todos (com B6).
    var pg = v_pedido_i;
    pg[38..42].* = vip_i;
    try testing.expectEqual(Destino.todos, classificar(&pg, no_i, e));
    // ARP com destino multicast: descartado.
    var am = v_pedido_i;
    am[0..6].* = hex("01005e000001");
    try testing.expectEqual(Destino.descartar, classificar(&am, no_i, e));
    // IPv6 e outros ethertypes: descartados, unicast ou de grupo.
    var v6 = v_udp_multicast;
    v6[0..6].* = hex("333300000001");
    v6[12..14].* = .{ 0x86, 0xdd };
    try testing.expectEqual(Destino.descartar, classificar(&v6, no_i, e));
    // B1: curto e longo demais.
    try testing.expectEqual(Destino.descartar, classificar(v_pedido_i[0..13], no_i, e));
    const grande: [tam_max_quadro + 1]u8 = @splat(0);
    try testing.expectEqual(Destino.descartar, classificar(&grande, no_i, e));
    // IPv4 com cabeçalho inválido.
    var ruim = v_echo_pedido;
    ruim[22] = 0x3f;
    try testing.expectEqual(Destino.descartar, classificar(&ruim, no_i, e));
}

test "destinatários na variante permissiva (§9.6)" {
    const pv = Variante.permissiva;
    // Toda resposta ARP fica isenta de B6.
    const r = classificar(&v_resposta_a, no_c, pv);
    try testing.expect(r.aceita(no_i) and !r.aceita(no_a));
    // ARP com destino de grupo vai para todos, inclusive o pedido não gratuito.
    try testing.expectEqual(Destino.todos, classificar(&v_pedido_i, no_i, pv));
    // Pedidos continuam com B6.
    try testing.expectEqual(Destino.descartar, classificar(&v_pedido_i, no_c, pv));
    // IPv4 unicast com destino de grupo: todos.
    var g = v_echo_pedido;
    g[0..6].* = mac_broadcast;
    try testing.expectEqual(Destino.todos, classificar(&g, no_i, pv));
    // Outros ethertypes: MAC de origem do remetente; grupo vai para todos, unicast pelo MAC.
    var v6 = v_udp_multicast;
    v6[0..6].* = hex("333300000001");
    v6[12..14].* = .{ 0x86, 0xdd };
    try testing.expectEqual(Destino.todos, classificar(&v6, no_i, pv));
    try testing.expectEqual(Destino.descartar, classificar(&v6, no_c, pv));
    v6[0..6].* = no_a.mac;
    const u = classificar(&v6, no_i, pv);
    try testing.expect(u.aceita(no_a) and !u.aceita(no_c));
}

test "entrada: o próprio nó como destino" {
    const e = Variante.estrita;
    try testing.expect(aceitaEntrada(&v_echo_pedido, no_i, no_a, e));
    try testing.expect(!aceitaEntrada(&v_echo_pedido, no_i, no_c, e));
    try testing.expect(aceitaEntrada(&v_pedido_i, no_i, no_a, e));
    try testing.expect(!aceitaEntrada(&v_pedido_i, no_i, no_c, e));
    try testing.expect(aceitaEntrada(&v_anuncio_a, no_a, no_i, e));
    try testing.expect(aceitaEntrada(&v_udp_broadcast, no_i, no_a, e));
    // Quadro de A que diz vir de I: reprovado.
    try testing.expect(!aceitaEntrada(&v_echo_pedido, no_a, no_i, e));
}

/// Um quadro IPv4 de `de` para `para` com `l4` como dados; `id` e `frag` (flags e offset em
/// unidades de 8 bytes) vão no cabeçalho, com o checksum refeito.
fn quadroIp(buf: []u8, de: No, para: No, proto: u8, id: u16, frag: u16, l4: []const u8) []u8 {
    const q = buf[0 .. tam_cabecalho + 20 + l4.len];
    montarCabecalho(q, para.mac, de.mac, tipo_ipv4);
    const h = q[tam_cabecalho..][0..20];
    montarIpv4(h, de.vip, para.vip, proto, l4.len);
    std.mem.writeInt(u16, h[4..6], id, .big);
    std.mem.writeInt(u16, h[6..8], frag, .big);
    std.mem.writeInt(u16, h[10..12], 0, .big);
    std.mem.writeInt(u16, h[10..12], checksum(h), .big);
    @memcpy(q[tam_cabecalho + 20 ..], l4);
    return q;
}

/// Um cabeçalho TCP de 20 bytes com as portas e as flags (0x02 SYN, 0x12 SYN+ACK, 0x10 ACK).
fn tcp(sport: u16, dport: u16, flags: u8) [20]u8 {
    var t: [20]u8 = @splat(0);
    std.mem.writeInt(u16, t[0..2], sport, .big);
    std.mem.writeInt(u16, t[2..4], dport, .big);
    t[12] = 0x50;
    t[13] = flags;
    return t;
}

/// Um datagrama UDP (sem checksum, que o escudo e o detector não olham).
fn udp(buf: []u8, sport: u16, dport: u16, payload: []const u8) []u8 {
    const d = buf[0 .. 8 + payload.len];
    std.mem.writeInt(u16, d[0..2], sport, .big);
    std.mem.writeInt(u16, d[2..4], dport, .big);
    std.mem.writeInt(u16, d[4..6], @intCast(d.len), .big);
    std.mem.writeInt(u16, d[6..8], 0, .big);
    @memcpy(d[8..], payload);
    return d;
}

const mf: u16 = 0x2000;

test "detector LAN: o anúncio do Minecraft Java e a resposta do Bedrock, e nada além" {
    // v_udp_multicast é o anúncio em 224.0.2.60:4445 com [MOTD]x[/MOTD] e sem [AD].
    const srv = detectarServidorLan(&v_udp_multicast).?;
    try testing.expectEqualStrings("Minecraft", srv.jogo);
    try testing.expectEqual(@as(u16, 25565), srv.porta);
    try testing.expectEqualStrings("x", srv.nome());

    var b: [256]u8 = undefined;
    var qb: [512]u8 = undefined;
    const grupo: No = .{ .mac = macDeGrupo(grupo_minecraft).?, .vip = grupo_minecraft };
    const java = quadroIp(&qb, no_i, grupo, proto_udp, 0, 0, udp(&b, 50123, 4445, "[MOTD]Mundo do  Zé[/MOTD][AD]41234[/AD]"));
    const j = detectarServidorLan(java).?;
    try testing.expectEqual(@as(u16, 41234), j.porta);
    try testing.expectEqualStrings("Mundo do  Z", j.nome());
    // O mesmo texto em unicast não é o anúncio, nem um [AD] que não é porta.
    try testing.expectEqual(@as(?ServidorLan, null), detectarServidorLan(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 50123, 4445, "[MOTD]a[/MOTD][AD]1[/AD]"))));
    try testing.expectEqual(@as(?ServidorLan, null), detectarServidorLan(quadroIp(&qb, no_i, grupo, proto_udp, 0, 0, udp(&b, 50123, 4445, "[MOTD]a[/MOTD][AD]x[/AD]"))));

    // O pong do Bedrock: 0x1c, tempo, GUID, a constante do RakNet e a string MCPE.
    const mcpe = "MCPE;Casa do Bob;712;1.21.30;1;10;1234567890;Mundo;Survival;1;19140;19141;";
    var pong: [35 + mcpe.len]u8 = undefined;
    pong[0] = raknet_pong;
    @memset(pong[1..17], 0x33);
    pong[17..33].* = magia_raknet;
    std.mem.writeInt(u16, pong[33..35], mcpe.len, .big);
    @memcpy(pong[35..], mcpe);
    const be = detectarServidorLan(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 19132, 54000, &pong))).?;
    try testing.expectEqualStrings("Minecraft Bedrock", be.jogo);
    try testing.expectEqual(@as(u16, 19140), be.porta);
    try testing.expectEqualStrings("Casa do Bob", be.nome());
    // Sem a constante do RakNet, não é pong.
    var torto = pong;
    torto[20] ^= 1;
    try testing.expectEqual(@as(?ServidorLan, null), detectarServidorLan(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 19132, 54000, &torto))));

    // Broadcasts de clientes procurando servidor (Source em 27015, a busca do Bedrock em
    // 19132) e portas de jogo sozinhas não são servidores.
    const bc: No = .{ .mac = mac_broadcast, .vip = rede_broadcast };
    try testing.expectEqual(@as(?ServidorLan, null), detectarServidorLan(quadroIp(&qb, no_i, bc, proto_udp, 0, 0, udp(&b, 50000, 27015, "\xff\xff\xff\xffTSource Engine Query\x00"))));
    try testing.expectEqual(@as(?ServidorLan, null), detectarServidorLan(quadroIp(&qb, no_i, bc, proto_udp, 0, 0, udp(&b, 50000, 19132, "\x01MCPE;"))));
    try testing.expectEqual(@as(?ServidorLan, null), detectarServidorLan(quadroIp(&qb, no_i, bc, proto_udp, 0, 0, udp(&b, 50000, 7777, "oi"))));
}

test "inspecionarEscudo: portas, SYN, fragmentos e o que fica de fora" {
    var qb: [256]u8 = undefined;
    // TCP SYN de 26.10.20.30:50000 para 26.40.50.60:22, visto na entrada.
    const pk = inspecionarEscudo(quadroIp(&qb, no_i, no_a, proto_tcp, 0, 0, &tcp(50000, 22, 0x02)), false).pacote;
    try testing.expectEqual(proto_tcp, pk.proto);
    try testing.expectEqual(vip_i, pk.peer_ip);
    try testing.expectEqual(@as(u16, 22), pk.porta_local);
    try testing.expectEqual(@as(u16, 50000), pk.porta_remota);
    try testing.expect(pk.eh_syn);
    try testing.expectEqual(@as(?u16, null), pk.primeiro_fragmento);
    // SYN+ACK não abre conexão; na saída, o peer é o destino e as portas trocam de lado.
    const sa = inspecionarEscudo(quadroIp(&qb, no_a, no_i, proto_tcp, 0, 0, &tcp(22, 50000, 0x12)), true).pacote;
    try testing.expect(!sa.eh_syn);
    try testing.expectEqual(vip_i, sa.peer_ip);
    try testing.expectEqual(@as(u16, 22), sa.porta_local);
    // Primeiro fragmento: com a identificação; seguinte: sem portas; TCP curto ou de offset 1: malformado.
    try testing.expectEqual(@as(?u16, 77), inspecionarEscudo(quadroIp(&qb, no_i, no_a, proto_tcp, 77, mf, &tcp(1, 2, 0x10)), false).pacote.primeiro_fragmento);
    const sg = inspecionarEscudo(quadroIp(&qb, no_i, no_a, proto_udp, 77, 185, &tcp(1, 25565, 0)), false).seguinte;
    try testing.expectEqual(@as(u16, 77), sg.id);
    try testing.expectEqual(InspecaoEscudo.malformado, inspecionarEscudo(quadroIp(&qb, no_i, no_a, proto_tcp, 9, mf, tcp(1, 2, 0x10)[0..16]), false));
    try testing.expectEqual(InspecaoEscudo.malformado, inspecionarEscudo(quadroIp(&qb, no_i, no_a, proto_tcp, 9, 0, tcp(1, 2, 0x10)[0..12]), false));
    try testing.expectEqual(InspecaoEscudo.malformado, inspecionarEscudo(quadroIp(&qb, no_i, no_a, proto_tcp, 9, 1, &tcp(1, 2, 0x02)), false));
    try testing.expectEqual(InspecaoEscudo.malformado, inspecionarEscudo(quadroIp(&qb, no_i, no_a, proto_udp, 9, 0, &.{ 1, 2, 3 }), false));
    // Multicast, ICMP e ARP passam direto.
    try testing.expectEqual(InspecaoEscudo.livre, inspecionarEscudo(&v_udp_multicast, false));
    try testing.expectEqual(InspecaoEscudo.livre, inspecionarEscudo(&v_echo_pedido, false));
    try testing.expectEqual(InspecaoEscudo.livre, inspecionarEscudo(&v_pedido_i, false));
}

test "escudo: SYN fora das portas cai, porta liberada passa, resposta de fluxo local passa" {
    var e: Escudo = .{};
    var qb: [256]u8 = undefined;
    var b: [256]u8 = undefined;
    // Do peer I para esta máquina (A): SYN para o SSH cai, para a porta liberada passa.
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 0, 0, &tcp(50000, 22, 0x02)), 0));
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 0, 0, &tcp(50000, 25565, 0x02)), 0));
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 50000, 25565, "x")), 0));
    // ACK solto (varredura) e UDP não pedido caem.
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 0, 0, &tcp(80, 40000, 0x10)), 0));
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 53, 40001, "x")), 0));
    // A abre uma conexão para I:80 e manda UDP para I:53: as respostas passam.
    e.saida(quadroIp(&qb, no_a, no_i, proto_tcp, 0, 0, &tcp(40000, 80, 0x02)), 1_000);
    e.saida(quadroIp(&qb, no_a, no_i, proto_udp, 0, 0, udp(&b, 40001, 53, "q")), 1_000);
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 0, 0, &tcp(80, 40000, 0x12)), 2_000));
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 53, 40001, "r")), 2_000));
    // Outra porta remota, outro peer, um SYN no fluxo ou o fluxo vencido: não.
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 0, 0, &tcp(81, 40000, 0x12)), 2_000));
    try testing.expect(!e.entrada(quadroIp(&qb, no_c, no_a, proto_tcp, 0, 0, &tcp(80, 40000, 0x12)), 2_000));
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 0, 0, &tcp(80, 40000, 0x02)), 2_000));
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 53, 40001, "r")), 2_000 + Escudo.validade_fluxo_ms + 1));
    // Sem nenhuma porta liberada, nem a 25565.
    e.configurar(&.{});
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 0, 0, &tcp(50000, 25565, 0x02)), 0));
    // ICMP e multicast nunca caem.
    try testing.expect(e.entrada(&v_echo_pedido, 0) and e.entrada(&v_udp_multicast, 0));
}

test "escudo: fragmentos só passam junto com um primeiro fragmento que passou" {
    var e: Escudo = .{};
    var qb: [256]u8 = undefined;
    var b: [256]u8 = undefined;
    // Um fragmento seguinte cujos bytes parecem portas liberadas não engana o escudo.
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 5, 185, udp(&b, 50000, 25565, "x")), 0));
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 5, 185, &tcp(50000, 25565, 0x10)), 0));
    // O primeiro fragmento TCP sem as flags (< 20 bytes) e o de offset 1 caem, mesmo na porta liberada.
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 6, mf, tcp(50000, 25565, 0x02)[0..8]), 0));
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 6, mf | 1, &tcp(50000, 22, 0x02)), 0));
    // Um datagrama UDP grande para a porta liberada: o primeiro passa e leva os seguintes.
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 7, mf, udp(&b, 50000, 25565, "parte 1")), 0));
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 7, mf | 185, "parte 2"), 10));
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 7, 370, "fim"), 20));
    // Outra identificação, outro peer, outro protocolo ou tarde demais: não.
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 8, 185, "x"), 20));
    try testing.expect(!e.entrada(quadroIp(&qb, no_c, no_a, proto_udp, 7, 185, "x"), 20));
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_tcp, 7, 185, "x"), 20));
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 7, 185, "x"), Escudo.validade_fragmento_ms + 1));
    // A resposta grande a um fluxo local (DNS de A para I): o primeiro casa com o fluxo.
    e.saida(quadroIp(&qb, no_a, no_i, proto_udp, 0, 0, udp(&b, 40001, 53, "q")), 0);
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 9, mf, udp(&b, 53, 40001, "r1")), 100));
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 9, 185, "r2"), 110));
    // Um fragmento seguinte que sai não anota fluxo com os bytes dele.
    e.saida(quadroIp(&qb, no_a, no_i, proto_udp, 3, 185, udp(&b, 41000, 7000, "lixo")), 0);
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 7000, 41000, "x")), 10));
}

test "escudo: a tabela cheia cede o fluxo que vence antes, não o mais antigo" {
    var e: Escudo = .{};
    var qb: [256]u8 = undefined;
    var b: [256]u8 = undefined;
    for (0..e.fluxos.len) |i| e.saida(quadroIp(&qb, no_a, no_i, proto_udp, 0, 0, udp(&b, @intCast(30000 + i), 53, "q")), @intCast(i));
    // O primeiro fluxo segue em uso (a resposta renova); o segundo, não.
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 53, 30000, "r")), 60_000));
    e.saida(quadroIp(&qb, no_a, no_i, proto_udp, 0, 0, udp(&b, 39999, 53, "q")), 100_000);
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 53, 30000, "r")), 100_001));
    try testing.expect(!e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 53, 30001, "r")), 100_001));
    try testing.expect(e.entrada(quadroIp(&qb, no_i, no_a, proto_udp, 0, 0, udp(&b, 53, 39999, "r")), 100_001));
}
