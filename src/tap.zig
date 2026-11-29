//! A interface de rede virtual da máquina: de onde vêm e para onde vão os quadros Ethernet que
//! o canal entre peers carrega no kind 0 (spec 03 §8.2 e §9). A interface é a mesma nos dois
//! sistemas (abrir, configurar, ler um quadro, escrever um quadro, fechar), e a implementação
//! é escolhida na compilação:
//!
//! * Linux: um TAP em `/dev/net/tun`, configurado por netlink (spec 03 §10);
//! * Windows: o Wintun, que só troca pacotes IP. A `Ponte` põe e tira o cabeçalho Ethernet e
//!   responde ao ARP sozinha, para o resto do motor continuar vendo quadros Ethernet.
//!
//! Nenhuma das duas valida os quadros: isso é `ethernet.classificar`, no motor (§9.6).
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const ethernet = @import("ethernet.zig");

const Mac = ethernet.Mac;
const Ip4 = ethernet.Ip4;

pub const Erro = error{
    /// O sistema não tem o dispositivo: sem `/dev/net/tun`, ou sem a `wintun.dll`.
    SemDispositivo,
    /// Sem privilégio para criar ou configurar a interface (CAP_NET_ADMIN, administrador).
    SemPermissao,
    /// O nome já é de uma interface que não pode ser anexada.
    Ocupada,
    NomeInvalido,
    /// O quadro a escrever tem menos de 14 ou mais de 1514 bytes.
    QuadroInvalido,
    /// O kernel recusou o endereço IPv6 (IPv6 desligado ou ausente). O resto já está
    /// configurado.
    SemIpv6,
    /// A interface sumiu ou foi fechada.
    Fechada,
    /// Ainda não feito nesta plataforma.
    NaoImplementado,
    /// Plataforma sem interface virtual.
    NaoSuportado,
    Inesperado,
} || Io.Cancelable;

pub const Config = struct {
    /// 1 a 15 caracteres ASCII, sem espaço, `/` nem `:` (spec 03 §10). No Linux, `%d` vira o
    /// primeiro número livre.
    nome: []const u8 = "radminvpn0",
    /// O VIP, em 26.0.0.0/8 (spec 01 §10.3, spec 02 §7.3).
    vip: Ip4,
    /// O MAC da interface. Nulo é o derivado do VIP, o mesmo que se anuncia em S1/S2 (§9.1).
    mac: ?Mac = null,
    /// O endereço companheiro de 16 bytes (spec 01 §10.3). O uso dele no túnel é INCERTO
    /// (spec 03 §9.1), então só entra se for dado, sem DAD e com o prefixo abaixo.
    ipv6: ?[16]u8 = null,
    /// /128 é a leitura estrita: o endereço sem rota on-link (a spec não dá prefixo).
    ipv6_prefixo: u8 = 128,
    /// Rotas de 224.0.0.0/4 e 255.255.255.255/32 pela interface, para a descoberta de LAN de
    /// jogos (spec 03 §10, ESCOLHA).
    rotas_grupo: bool = false,
    /// Anexar uma interface que já existe (persistente, criada com dono). Desligado, a
    /// abertura usa IFF_TUN_EXCL e falha se o nome já existe, para não sequestrar uma
    /// interface alheia.
    anexar_existente: bool = false,

    pub fn macEfetivo(c: Config) Mac {
        return c.mac orelse ethernet.macDoVip(c.vip);
    }

    pub fn no(c: Config) ethernet.No {
        return .{ .mac = c.macEfetivo(), .vip = c.vip };
    }
};

/// A interface virtual desta plataforma. Todas têm:
///
/// * `abrir(cfg) Erro!Tap`: cria (ou anexa) a interface, sem configurar a rede;
/// * `configurar(*Tap) Erro!void`: MAC, MTU, endereços, subir e rotas (precisa de privilégio);
/// * `ler(*Tap, io, buf) Erro!usize`: espera um quadro e o põe em `buf` (≥ 1514 bytes);
///   cancelável pelo `io`;
/// * `escrever(*Tap, io, quadro) Erro!void`: entrega um quadro à máquina;
/// * `fechar(*Tap) void`, e `nome(*const Tap) []const u8`, o nome real.
///
/// `ler` e `escrever` podem rodar em threads diferentes ao mesmo tempo.
pub const Tap = switch (builtin.os.tag) {
    .linux => Linux,
    .windows => Wintun,
    else => Nenhuma,
};

pub const ifnamsiz = 16;

/// Se o nome serve para uma interface: 1 a 15 bytes ASCII visíveis, sem `/` nem `:`, e
/// diferente de `.` e `..` (as regras do kernel, que a spec resume em §10).
pub fn nomeValido(nome: []const u8) bool {
    if (nome.len == 0 or nome.len >= ifnamsiz) return false;
    if (std.mem.eql(u8, nome, ".") or std.mem.eql(u8, nome, "..")) return false;
    for (nome) |c| if (c <= ' ' or c >= 0x7f or c == '/' or c == ':') return false;
    return true;
}

// --- A ponte para uma interface de camada 3 ------------------------------------------------

/// Entre os quadros Ethernet do motor e uma interface que só troca pacotes IP (o Wintun).
/// Põe e tira o cabeçalho Ethernet, responde sozinha aos pedidos ARP pelo próprio VIP e
/// resolve os MACs dos peers por ARP, como o kernel faria num TAP. Só IPv4 passa: IPv6 fica
/// de fora, como na variante estrita (§9.6). Pura; quem a usa de duas threads a protege.
pub const Ponte = struct {
    eu: ethernet.No,
    vizinhos: [max_vizinhos]Vizinho = @splat(.{}),
    /// Os quadros gerados aqui (pedidos e respostas ARP), à espera de `proximoLocal`.
    locais: [max_locais][ethernet.tam_arp]u8 = undefined,
    primeiro: usize = 0,
    n_locais: usize = 0,

    /// O VIP de cada vizinho e o MAC que ele anunciou. Cabe a rede inteira que se vê na
    /// prática; cheia, um vizinho novo toma o lugar de outro, que é resolvido de novo.
    pub const max_vizinhos = 1024;
    pub const max_locais = 16;
    /// Sem resposta, um pedido ARP a cada tantos pacotes para o mesmo IP.
    pub const insistencia = 16;
    const sonda = 8;

    /// IP zero é vaga livre: nenhum VIP é 0.0.0.0. `mac` nulo é resolução pendente.
    const Vizinho = struct { ip: Ip4 = @splat(0), mac: ?Mac = null, espera: u8 = 0 };

    pub fn init(eu: ethernet.No) Ponte {
        return .{ .eu = eu };
    }

    /// Um pacote IP que a máquina mandou vira o quadro para o motor, em `out` (≥ 1514 bytes).
    /// Nulo: o pacote foi descartado, ou o MAC do destino ainda não é conhecido; nesse caso o
    /// pedido ARP fica em `proximoLocal` e o pacote se perde, como numa fila cheia.
    pub fn deIp(p: *Ponte, pacote: []const u8, out: []u8) ?[]u8 {
        const ip = ethernet.lerIpv4(pacote) orelse return null;
        const total = ip.cabecalho.len + ip.dados.len;
        if (total > ethernet.mtu or out.len < ethernet.tam_cabecalho + total) return null;
        const dst = ethernet.macDeGrupo(ip.destino) orelse p.resolver(ip.destino) orelse return null;
        ethernet.montarCabecalho(out, dst, p.eu.mac, ethernet.tipo_ipv4);
        @memcpy(out[ethernet.tam_cabecalho..][0..total], pacote[0..total]);
        return out[0 .. ethernet.tam_cabecalho + total];
    }

    /// Um quadro do motor, já aprovado por `ethernet.aceitaEntrada`, para a máquina. Devolve
    /// o pacote IP a entregar (um pedaço de `quadro`) ou nulo. O ARP termina aqui: ensina o
    /// MAC do remetente, e um pedido pelo próprio VIP ganha resposta em `proximoLocal`.
    pub fn paraIp(p: *Ponte, quadro: []const u8) ?[]const u8 {
        if (quadro.len < ethernet.tam_min_quadro or quadro.len > ethernet.tam_max_quadro) return null;
        if (ethernet.lerArp(quadro)) |a| {
            p.aprender(a.ip_remetente, a.mac_remetente);
            if (a.op == .pedido and igual(a.ip_alvo, p.eu.vip))
                p.enfileirar(ethernet.arpResposta(p.eu, .{ .mac = a.mac_remetente, .vip = a.ip_remetente }));
            return null;
        }
        const dst = ethernet.destino(quadro);
        if (!igual(dst, p.eu.mac) and !ethernet.ehGrupo(dst)) return null;
        const ip = ethernet.ipv4DoQuadro(quadro) orelse return null;
        p.aprender(ip.origem, ethernet.origem(quadro));
        return quadro[ethernet.tam_cabecalho..][0 .. ip.cabecalho.len + ip.dados.len];
    }

    /// O próximo quadro gerado aqui, copiado para `out`, ou nulo.
    pub fn proximoLocal(p: *Ponte, out: []u8) ?[]u8 {
        if (p.n_locais == 0 or out.len < ethernet.tam_arp) return null;
        out[0..ethernet.tam_arp].* = p.locais[p.primeiro];
        p.primeiro = (p.primeiro + 1) % max_locais;
        p.n_locais -= 1;
        return out[0..ethernet.tam_arp];
    }

    pub fn temLocal(p: *const Ponte) bool {
        return p.n_locais != 0;
    }

    fn enfileirar(p: *Ponte, q: [ethernet.tam_arp]u8) void {
        if (p.n_locais == max_locais) return;
        p.locais[(p.primeiro + p.n_locais) % max_locais] = q;
        p.n_locais += 1;
    }

    fn aprender(p: *Ponte, ip: Ip4, mac: Mac) void {
        if (!ethernet.naRede(ip) or igual(ip, p.eu.vip) or igual(ip, ethernet.rede_broadcast)) return;
        if (ethernet.ehGrupo(mac) or igual(mac, ethernet.mac_zero)) return;
        p.vaga(ip).* = .{ .ip = ip, .mac = mac };
    }

    fn resolver(p: *Ponte, ip: Ip4) ?Mac {
        // Fora de 26.0.0.0/8 não há vizinho (a rede não tem gateway), e o próprio VIP não sai.
        if (!ethernet.naRede(ip) or igual(ip, p.eu.vip)) return null;
        const v = p.vaga(ip);
        if (igual(v.ip, ip)) {
            if (v.mac) |m| return m;
        } else v.* = .{ .ip = ip };
        if (v.espera == 0) p.enfileirar(ethernet.arpPedido(p.eu, ip));
        v.espera = (v.espera + 1) % insistencia;
        return null;
    }

    /// A entrada do IP, ou a vaga onde ele entra. Tabela de endereçamento aberto sem remoção;
    /// sem vaga nas posições sondadas, a primeira é sobrescrita.
    fn vaga(p: *Ponte, ip: Ip4) *Vizinho {
        const h: usize = @intCast((std.mem.readInt(u32, &ip, .big) *% 0x9e3779b1) >> 22);
        for (0..sonda) |i| {
            const v = &p.vizinhos[(h + i) % max_vizinhos];
            if (igual(v.ip, ip) or igual(v.ip, @as(Ip4, @splat(0)))) return v;
        }
        return &p.vizinhos[h];
    }
};

fn igual(a: anytype, b: @TypeOf(a)) bool {
    return std.mem.eql(u8, &a, &b);
}

// --- Linux: TAP (spec 03 §10) --------------------------------------------------------------

const Linux = struct {
    fd: linux.fd_t,
    cfg: Config,
    nome_buf: [ifnamsiz]u8 = @splat(0),

    const linux = std.os.linux;

    /// `_IOW('T', 202, int)`: 0x400454CA na maioria das arquiteturas, 0x800454CA em MIPS,
    /// PowerPC, SPARC e Alpha.
    const tunsetiff = linux.IOCTL.IOW('T', 202, c_int);
    const iff_tap = 0x0002;
    const iff_no_pi = 0x1000;
    const iff_tun_excl = 0x8000;
    const siocgifindex = 0x8933;

    /// `struct ifreq`: o nome e, na mesma union, as flags (TUNSETIFF) ou o índice.
    const IfReq = extern struct {
        nome: [ifnamsiz]u8 = @splat(0),
        dados: extern union { flags: u16, indice: i32, bytes: [24]u8 } = .{ .bytes = @splat(0) },
    };

    pub fn abrir(cfg: Config) Erro!Linux {
        if (!nomeValido(cfg.nome)) return error.NomeInvalido;
        // Bloqueante: a leitura espera no `Io`, que sabe cancelá-la. (A spec recomenda
        // O_NONBLOCK, mas não o exige.)
        const rc = linux.open("/dev/net/tun", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .NOENT, .NODEV, .NXIO => return error.SemDispositivo,
            .ACCES, .PERM => return error.SemPermissao,
            else => return error.Inesperado,
        }
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);

        var ifr: IfReq = .{};
        @memcpy(ifr.nome[0..cfg.nome.len], cfg.nome);
        ifr.dados.flags = iff_tap | iff_no_pi | @as(u16, if (cfg.anexar_existente) 0 else iff_tun_excl);
        switch (linux.errno(linux.ioctl(fd, tunsetiff, @intFromPtr(&ifr)))) {
            .SUCCESS => {},
            .PERM, .ACCES => return error.SemPermissao,
            // EBUSY: já existe e IFF_TUN_EXCL; EINVAL: o nome é de outro tipo de interface.
            .BUSY, .INVAL => return error.Ocupada,
            else => return error.Inesperado,
        }
        var t: Linux = .{ .fd = fd, .cfg = cfg };
        // O kernel devolve o nome real (com o `%d` expandido).
        t.nome_buf = ifr.nome;
        t.nome_buf[ifnamsiz - 1] = 0;
        t.cfg.nome = "";
        return t;
    }

    pub fn nome(t: *const Linux) []const u8 {
        return std.mem.sliceTo(&t.nome_buf, 0);
    }

    /// Na ordem de §10: MAC e MTU, o modo de geração IPv6 `none` (antes de subir, para o
    /// kernel não criar link-local, que a variante estrita descartaria), o VIP/8 com
    /// broadcast 26.255.255.255, subir com multicast, as rotas de grupo e por último o IPv6
    /// companheiro. Repetir é inofensivo.
    pub fn configurar(t: *Linux) Erro!void {
        var nl = try Netlink.abrir();
        defer nl.fechar();
        const indice = try nl.indice(t.nome());

        nl.comecar(rtm_newlink, 0, &ifinfomsg(indice, 0, 0));
        nl.atributo(ifla_address, &t.cfg.macEfetivo());
        nl.atributo(ifla_mtu, &std.mem.toBytes(@as(u32, ethernet.mtu)));
        try exigir(try nl.pedir());

        nl.comecar(rtm_newlink, 0, &ifinfomsg(indice, 0, 0));
        const spec = nl.abrirNinho(ifla_af_spec);
        const inet6 = nl.abrirNinho(af_inet6);
        nl.atributo(ifla_inet6_addr_gen_mode, &.{in6_addr_gen_mode_none});
        nl.fecharNinho(inet6);
        nl.fecharNinho(spec);
        switch (try nl.pedir()) {
            // Sem IPv6 no kernel, não há link-local a evitar.
            .AFNOSUPPORT => {},
            else => |e| try exigir(e),
        }

        nl.comecar(rtm_newaddr, nlm_f_create | nlm_f_replace, &ifaddrmsg(af_inet, ethernet.prefixo_rede, 0, indice));
        nl.atributo(ifa_local, &t.cfg.vip);
        nl.atributo(ifa_address, &t.cfg.vip);
        nl.atributo(ifa_broadcast, &ethernet.rede_broadcast);
        try exigir(try nl.pedir());

        const flags = iff_up | iff_multicast;
        nl.comecar(rtm_newlink, 0, &ifinfomsg(indice, flags, flags));
        try exigir(try nl.pedir());

        if (t.cfg.rotas_grupo) {
            const rotas = [_]struct { dst: Ip4, prefixo: u8 }{
                .{ .dst = .{ 224, 0, 0, 0 }, .prefixo = 4 },
                .{ .dst = ethernet.ip_broadcast, .prefixo = 32 },
            };
            for (rotas) |r| {
                nl.comecar(rtm_newroute, nlm_f_create | nlm_f_excl, &rtmsg(r.prefixo));
                nl.atributo(rta_dst, &r.dst);
                nl.atributo(rta_oif, &std.mem.toBytes(indice));
                nl.atributo(rta_prefsrc, &t.cfg.vip);
                nl.atributo(rta_priority, &std.mem.toBytes(@as(u32, metrica_grupo)));
                switch (try nl.pedir()) {
                    .EXIST => {},
                    else => |e| try exigir(e),
                }
            }
        }

        if (t.cfg.ipv6) |v6| {
            nl.comecar(rtm_newaddr, nlm_f_create | nlm_f_replace, &ifaddrmsg(af_inet6, t.cfg.ipv6_prefixo, ifa_f_nodad, indice));
            nl.atributo(ifa_local, &v6);
            nl.atributo(ifa_address, &v6);
            switch (try nl.pedir()) {
                // EACCES aqui é IPv6 desligado na interface, não falta de privilégio (EPERM).
                .AFNOSUPPORT, .ACCES => return error.SemIpv6,
                else => |e| try exigir(e),
            }
        }
    }

    /// Um quadro inteiro por leitura, sem cabeçalho PI nem FCS (§10). Um quadro maior que
    /// `buf` chega truncado (o kernel devolve o tamanho real) e é descartado.
    pub fn ler(t: *Linux, io: Io, buf: []u8) Erro!usize {
        while (true) {
            const n = t.arquivo().readStreaming(io, &.{buf}) catch |e| return switch (e) {
                error.Canceled => error.Canceled,
                error.EndOfStream => error.Fechada,
                else => error.Inesperado,
            };
            if (n >= ethernet.tam_min_quadro and n <= buf.len) return n;
        }
    }

    /// Exatamente um quadro por escrita (§10).
    pub fn escrever(t: *Linux, io: Io, quadro: []const u8) Erro!void {
        if (quadro.len < ethernet.tam_min_quadro or quadro.len > ethernet.tam_max_quadro) return error.QuadroInvalido;
        const n = t.arquivo().writeStreaming(io, "", &.{quadro}, 1) catch |e| return switch (e) {
            error.Canceled => error.Canceled,
            else => error.Inesperado,
        };
        if (n != quadro.len) return error.Inesperado;
    }

    /// Sem TUNSETPERSIST, a interface e as rotas somem quando o último descritor fecha.
    pub fn fechar(t: *Linux) void {
        _ = linux.close(t.fd);
        t.fd = -1;
    }

    fn arquivo(t: *const Linux) Io.File {
        return .{ .handle = t.fd, .flags = .{ .nonblocking = false } };
    }

    // O rtnetlink (linux/rtnetlink.h, if_link.h, if_addr.h).
    const af_inet = 2;
    const af_inet6 = 10;
    const rtm_newlink = 16;
    const rtm_newaddr = 20;
    const rtm_newroute = 24;
    const nlmsg_error = 2;
    const nlm_f_request = 0x01;
    const nlm_f_ack = 0x04;
    const nlm_f_replace = 0x100;
    const nlm_f_excl = 0x200;
    const nlm_f_create = 0x400;
    const ifla_address = 1;
    const ifla_mtu = 4;
    const ifla_af_spec = 26;
    const ifla_inet6_addr_gen_mode = 8;
    const in6_addr_gen_mode_none = 1;
    const ifa_address = 1;
    const ifa_local = 2;
    const ifa_broadcast = 4;
    const ifa_f_nodad = 0x02;
    const rta_dst = 1;
    const rta_oif = 4;
    const rta_priority = 6;
    const rta_prefsrc = 7;
    const iff_up = 0x1;
    const iff_multicast = 0x1000;
    /// Métrica alta, para as rotas de grupo não competirem com a rede física (§10).
    const metrica_grupo = 500;

    fn ifinfomsg(indice: u32, flags: u32, mudar: u32) [16]u8 {
        var m: [16]u8 = @splat(0);
        std.mem.writeInt(u32, m[4..8], indice, .native);
        std.mem.writeInt(u32, m[8..12], flags, .native);
        std.mem.writeInt(u32, m[12..16], mudar, .native);
        return m;
    }

    fn ifaddrmsg(familia: u8, prefixo: u8, flags: u8, indice: u32) [8]u8 {
        var m: [8]u8 = .{ familia, prefixo, flags, 0, 0, 0, 0, 0 };
        std.mem.writeInt(u32, m[4..8], indice, .native);
        return m;
    }

    /// Rota IPv4 na tabela principal, de escopo link, como `ip route add … dev`.
    fn rtmsg(prefixo: u8) [12]u8 {
        const rt_table_main = 254;
        const rtprot_boot = 3;
        const rt_scope_link = 253;
        const rtn_unicast = 1;
        return .{ af_inet, prefixo, 0, 0, rt_table_main, rtprot_boot, rt_scope_link, rtn_unicast, 0, 0, 0, 0 };
    }

    fn exigir(e: linux.E) Erro!void {
        return switch (e) {
            .SUCCESS => {},
            .PERM, .ACCES => error.SemPermissao,
            .NODEV => error.Fechada,
            else => error.Inesperado,
        };
    }

    /// Um socket rtnetlink e uma mensagem sendo montada.
    const Netlink = struct {
        fd: linux.fd_t,
        seq: u32 = 0,
        buf: [256]u8 align(4) = undefined,
        len: usize = 0,

        fn abrir() Erro!Netlink {
            const rc = linux.socket(linux.AF.NETLINK, linux.SOCK.RAW | linux.SOCK.CLOEXEC, linux.NETLINK.ROUTE);
            return switch (linux.errno(rc)) {
                .SUCCESS => .{ .fd = @intCast(rc) },
                else => error.Inesperado,
            };
        }

        fn fechar(nl: *Netlink) void {
            _ = linux.close(nl.fd);
        }

        fn indice(nl: *Netlink, nome_if: []const u8) Erro!u32 {
            var ifr: IfReq = .{};
            @memcpy(ifr.nome[0..nome_if.len], nome_if);
            return switch (linux.errno(linux.ioctl(nl.fd, siocgifindex, @intFromPtr(&ifr)))) {
                .SUCCESS => @intCast(ifr.dados.indice),
                .NODEV => error.Fechada,
                else => error.Inesperado,
            };
        }

        /// O `nlmsghdr` (o tamanho entra em `pedir`) e o cabeçalho da família.
        fn comecar(nl: *Netlink, tipo: u16, flags: u16, cabecalho: []const u8) void {
            nl.seq +%= 1;
            nl.len = 16;
            std.mem.writeInt(u16, nl.buf[4..6], tipo, .native);
            std.mem.writeInt(u16, nl.buf[6..8], nlm_f_request | nlm_f_ack | flags, .native);
            std.mem.writeInt(u32, nl.buf[8..12], nl.seq, .native);
            std.mem.writeInt(u32, nl.buf[12..16], 0, .native);
            nl.juntar(cabecalho);
        }

        fn juntar(nl: *Netlink, bytes: []const u8) void {
            @memcpy(nl.buf[nl.len..][0..bytes.len], bytes);
            nl.len += bytes.len;
            while (nl.len % 4 != 0) : (nl.len += 1) nl.buf[nl.len] = 0;
        }

        fn atributo(nl: *Netlink, tipo: u16, valor: []const u8) void {
            std.mem.writeInt(u16, nl.buf[nl.len..][0..2], @intCast(4 + valor.len), .native);
            std.mem.writeInt(u16, nl.buf[nl.len + 2 ..][0..2], tipo, .native);
            nl.len += 4;
            nl.juntar(valor);
        }

        fn abrirNinho(nl: *Netlink, tipo: u16) usize {
            const at = nl.len;
            nl.atributo(tipo, &.{});
            return at;
        }

        fn fecharNinho(nl: *Netlink, at: usize) void {
            std.mem.writeInt(u16, nl.buf[at..][0..2], @intCast(nl.len - at), .native);
        }

        /// Manda a mensagem e espera o ack. Devolve o errno que o kernel respondeu.
        fn pedir(nl: *Netlink) Erro!linux.E {
            std.mem.writeInt(u32, nl.buf[0..4], @intCast(nl.len), .native);
            const kernel: linux.sockaddr.nl = .{ .pid = 0, .groups = 0 };
            const rc = linux.sendto(nl.fd, &nl.buf, nl.len, 0, @ptrCast(&kernel), @sizeOf(linux.sockaddr.nl));
            if (linux.errno(rc) != .SUCCESS) return error.Inesperado;
            var resp: [1024]u8 align(4) = undefined;
            while (true) {
                const n = linux.recvfrom(nl.fd, &resp, resp.len, 0, null, null);
                switch (linux.errno(n)) {
                    .SUCCESS => {},
                    .INTR => continue,
                    else => return error.Inesperado,
                }
                var at: usize = 0;
                while (at + 16 <= n) {
                    const tam = std.mem.readInt(u32, resp[at..][0..4], .native);
                    if (tam < 16 or tam > n - at) break;
                    const tipo = std.mem.readInt(u16, resp[at + 4 ..][0..2], .native);
                    const seq = std.mem.readInt(u32, resp[at + 8 ..][0..4], .native);
                    if (tipo == nlmsg_error and seq == nl.seq and tam >= 20) {
                        const err = std.mem.readInt(i32, resp[at + 16 ..][0..4], .native);
                        return linux.errno(@as(usize, @bitCast(@as(isize, err))));
                    }
                    at += std.mem.alignForward(usize, tam, 4);
                }
            }
        }
    };
};

// --- Windows: Wintun -----------------------------------------------------------------------

const Wintun = struct {
    dll: win.HMODULE,
    f: Funcoes,
    adaptador: *Adaptador,
    sessao: *Sessao,
    /// O evento do Wintun (do anel de recepção) e o nosso, para acordar a leitura quando a
    /// escrita gera uma resposta ARP.
    leitura: win.HANDLE,
    acordar: win.HANDLE,
    trava: std.atomic.Mutex = .unlocked,
    ponte: Ponte,
    cfg: Config,
    nome_buf: [ifnamsiz]u8 = @splat(0),

    const win = std.os.windows;

    /// 4 MiB, entre WINTUN_MIN_RING_CAPACITY (128 KiB) e WINTUN_MAX_RING_CAPACITY (64 MiB).
    const capacidade_anel = 0x400000;
    /// A espera pelo anel é fatiada para a leitura notar o cancelamento do `Io`.
    const fatia_ms = 100;
    const tipo_tunel = std.unicode.utf8ToUtf16LeStringLiteral("larperRadmin");
    const load_library_search_application_dir = 0x200;
    const load_library_search_system32 = 0x800;
    const wait_failed = 0xffffffff;

    const Adaptador = opaque {};
    const Sessao = opaque {};

    /// As funções da `wintun.dll`, com os nomes exportados (wintun.h).
    const Funcoes = struct {
        WintunCreateAdapter: *const fn (nome: win.LPCWSTR, tipo: win.LPCWSTR, guid: ?*const win.GUID) callconv(.winapi) ?*Adaptador,
        WintunCloseAdapter: *const fn (a: *Adaptador) callconv(.winapi) void,
        WintunStartSession: *const fn (a: *Adaptador, capacidade: win.DWORD) callconv(.winapi) ?*Sessao,
        WintunEndSession: *const fn (s: *Sessao) callconv(.winapi) void,
        WintunGetReadWaitEvent: *const fn (s: *Sessao) callconv(.winapi) win.HANDLE,
        WintunReceivePacket: *const fn (s: *Sessao, tam: *win.DWORD) callconv(.winapi) ?[*]u8,
        WintunReleaseReceivePacket: *const fn (s: *Sessao, p: [*]const u8) callconv(.winapi) void,
        WintunAllocateSendPacket: *const fn (s: *Sessao, tam: win.DWORD) callconv(.winapi) ?[*]u8,
        WintunSendPacket: *const fn (s: *Sessao, p: [*]const u8) callconv(.winapi) void,
        WintunGetAdapterLUID: *const fn (a: *Adaptador, luid: *u64) callconv(.winapi) void,
    };

    /// As funções da `iphlpapi.dll` que configuram o adaptador (netioapi.h). As linhas vão
    /// como bytes, com os deslocamentos do x86-64 e do aarch64 (iguais nos dois).
    const Ip = struct {
        InitializeUnicastIpAddressEntry: *const fn (row: *anyopaque) callconv(.winapi) void,
        CreateUnicastIpAddressEntry: *const fn (row: *const anyopaque) callconv(.winapi) win.DWORD,
        InitializeIpInterfaceEntry: *const fn (row: *anyopaque) callconv(.winapi) void,
        GetIpInterfaceEntry: *const fn (row: *anyopaque) callconv(.winapi) win.DWORD,
        SetIpInterfaceEntry: *const fn (row: *anyopaque) callconv(.winapi) win.DWORD,

        /// MIB_UNICASTIPADDRESS_ROW: Address (SOCKADDR_INET, 28 bytes) em 0, InterfaceLuid em
        /// 32, OnLinkPrefixLength em 60, DadState em 64; 80 bytes.
        const tam_endereco = 80;
        const off_luid_endereco = 32;
        const off_prefixo = 60;
        const off_dad = 64;
        /// MIB_IPINTERFACE_ROW: Family em 0, InterfaceLuid em 8, SitePrefixLength em 144,
        /// NlMtu em 152; 168 bytes.
        const tam_interface = 168;
        const off_luid_interface = 8;
        const off_site_prefix = 144;
        const off_mtu = 152;
        const af_inet = 2;
        const af_inet6 = 23;
        const dad_preferido = 4;
        const ja_existe = 5010;
        const acesso_negado = 5;
    };

    const k32 = struct {
        extern "kernel32" fn LoadLibraryExW(nome: win.LPCWSTR, arquivo: ?win.HANDLE, flags: win.DWORD) callconv(.winapi) ?win.HMODULE;
        extern "kernel32" fn GetProcAddress(m: win.HMODULE, nome: [*:0]const u8) callconv(.winapi) ?win.FARPROC;
        extern "kernel32" fn FreeLibrary(m: win.HMODULE) callconv(.winapi) c_int;
        extern "kernel32" fn CreateEventW(atributos: ?*anyopaque, manual: c_int, inicial: c_int, nome: ?win.LPCWSTR) callconv(.winapi) ?win.HANDLE;
        extern "kernel32" fn SetEvent(h: win.HANDLE) callconv(.winapi) c_int;
        extern "kernel32" fn WaitForMultipleObjects(n: win.DWORD, hs: [*]const win.HANDLE, todos: c_int, ms: win.DWORD) callconv(.winapi) win.DWORD;
        extern "kernel32" fn CloseHandle(h: win.HANDLE) callconv(.winapi) c_int;
    };

    /// Carrega a `wintun.dll` (só da pasta do programa ou do System32, contra sequestro de
    /// DLL), cria o adaptador e abre a sessão. Criar o adaptador exige administrador.
    pub fn abrir(cfg: Config) Erro!Wintun {
        // O `%d` é do kernel Linux; aqui o nome é literal.
        if (!nomeValido(cfg.nome) or std.mem.findScalar(u8, cfg.nome, '%') != null) return error.NomeInvalido;
        const dll = k32.LoadLibraryExW(std.unicode.utf8ToUtf16LeStringLiteral("wintun.dll"), null, load_library_search_application_dir | load_library_search_system32) orelse
            return error.SemDispositivo;
        errdefer _ = k32.FreeLibrary(dll);
        var f: Funcoes = undefined;
        inline for (@typeInfo(Funcoes).@"struct".field_names) |simbolo| {
            const p = k32.GetProcAddress(dll, simbolo) orelse return error.SemDispositivo;
            @field(f, simbolo) = @ptrCast(@alignCast(p));
        }

        var nome16: [ifnamsiz]u16 = @splat(0);
        _ = std.unicode.utf8ToUtf16Le(&nome16, cfg.nome) catch return error.NomeInvalido;
        const adaptador = f.WintunCreateAdapter(@ptrCast(&nome16), tipo_tunel, null) orelse return switch (win.GetLastError()) {
            .ACCESS_DENIED => error.SemPermissao,
            .ALREADY_EXISTS => error.Ocupada,
            else => error.Inesperado,
        };
        errdefer f.WintunCloseAdapter(adaptador);
        const sessao = f.WintunStartSession(adaptador, capacidade_anel) orelse return error.Inesperado;
        errdefer f.WintunEndSession(sessao);
        const acordar = k32.CreateEventW(null, 0, 0, null) orelse return error.Inesperado;

        var t: Wintun = .{
            .dll = dll,
            .f = f,
            .adaptador = adaptador,
            .sessao = sessao,
            .leitura = f.WintunGetReadWaitEvent(sessao),
            .acordar = acordar,
            .ponte = .init(cfg.no()),
            .cfg = cfg,
        };
        @memcpy(t.nome_buf[0..cfg.nome.len], cfg.nome);
        t.cfg.nome = "";
        return t;
    }

    pub fn nome(t: *const Wintun) []const u8 {
        return std.mem.sliceTo(&t.nome_buf, 0);
    }

    /// Dá ao adaptador o VIP/8 e, se dado, o IPv6 companheiro, e MTU 1500 (o tamanho dos
    /// quadros que a `Ponte` monta), pela iphlpapi. Repetir é inofensivo. As rotas de grupo
    /// (`CreateIpForwardEntry2`) ficam para depois. O MAC não existe no Wintun: a `Ponte` usa
    /// `cfg.macEfetivo()` como se fosse o da interface.
    pub fn configurar(t: *Wintun) Erro!void {
        const dll = k32.LoadLibraryExW(std.unicode.utf8ToUtf16LeStringLiteral("iphlpapi.dll"), null, load_library_search_system32) orelse
            return error.Inesperado;
        defer _ = k32.FreeLibrary(dll);
        var ip: Ip = undefined;
        inline for (@typeInfo(Ip).@"struct".field_names) |simbolo| {
            const p = k32.GetProcAddress(dll, simbolo) orelse return error.Inesperado;
            @field(ip, simbolo) = @ptrCast(@alignCast(p));
        }
        var luid: u64 = 0;
        t.f.WintunGetAdapterLUID(t.adaptador, &luid);

        try mtu(&ip, luid, Ip.af_inet);
        var v4: [28]u8 = @splat(0);
        std.mem.writeInt(u16, v4[0..2], Ip.af_inet, .little);
        v4[4..8].* = t.ponte.eu.vip;
        try endereco(&ip, luid, &v4, 8);
        if (t.cfg.ipv6) |companion| {
            mtu(&ip, luid, Ip.af_inet6) catch return error.SemIpv6;
            var v6: [28]u8 = @splat(0);
            std.mem.writeInt(u16, v6[0..2], Ip.af_inet6, .little);
            v6[8..24].* = companion;
            endereco(&ip, luid, &v6, t.cfg.ipv6_prefixo) catch return error.SemIpv6;
        }
        // A descoberta de jogos na LAN precisa das rotas de grupo pela interface. O Wintun
        // não as cria sozinho, e a `CreateIpForwardEntry2` exigiria montar à mão a
        // MIB_IPFORWARD_ROW2; o `netsh`, que já roda como administrador, faz o mesmo.
        if (t.cfg.rotas_grupo) {
            rotaGrupo(t.nome(), "224.0.0.0/4");
            rotaGrupo(t.nome(), "255.255.255.255/32");
        }
    }

    /// `netsh interface ipv4 add route prefix=… interface=… metric=… store=active`. Repetir
    /// devolve erro (a rota já existe), que não importa.
    fn rotaGrupo(interface_nome: []const u8, destino: []const u8) void {
        var threaded: Io.Threaded = .init_single_threaded;
        const io = threaded.io();
        var pb: [160]u8 = undefined;
        var ib: [160]u8 = undefined;
        const prefixo = std.fmt.bufPrint(&pb, "prefix={s}", .{destino}) catch return;
        const interface = std.fmt.bufPrint(&ib, "interface={s}", .{interface_nome}) catch return;
        const r = std.process.run(std.heap.page_allocator, io, .{
            .argv = &.{ "netsh", "interface", "ipv4", "add", "route", prefixo, interface, "metric=500", "store=active" },
            .create_no_window = true,
        }) catch return;
        std.heap.page_allocator.free(r.stdout);
        std.heap.page_allocator.free(r.stderr);
    }

    fn endereco(ip: *const Ip, luid: u64, sockaddr: *const [28]u8, prefixo: u8) Erro!void {
        var row: [Ip.tam_endereco]u8 align(8) = undefined;
        ip.InitializeUnicastIpAddressEntry(&row);
        row[0..28].* = sockaddr.*;
        std.mem.writeInt(u64, row[Ip.off_luid_endereco..][0..8], luid, .little);
        row[Ip.off_prefixo] = prefixo;
        std.mem.writeInt(u32, row[Ip.off_dad..][0..4], Ip.dad_preferido, .little);
        return switch (ip.CreateUnicastIpAddressEntry(&row)) {
            0, Ip.ja_existe => {},
            Ip.acesso_negado => error.SemPermissao,
            else => error.Inesperado,
        };
    }

    fn mtu(ip: *const Ip, luid: u64, familia: u16) Erro!void {
        var row: [Ip.tam_interface]u8 align(8) = undefined;
        ip.InitializeIpInterfaceEntry(&row);
        std.mem.writeInt(u16, row[0..2], familia, .little);
        std.mem.writeInt(u64, row[Ip.off_luid_interface..][0..8], luid, .little);
        if (ip.GetIpInterfaceEntry(&row) != 0) return error.Inesperado;
        // O Set de IPv4 exige SitePrefixLength 0.
        if (familia == Ip.af_inet) std.mem.writeInt(u32, row[Ip.off_site_prefix..][0..4], 0, .little);
        std.mem.writeInt(u32, row[Ip.off_mtu..][0..4], ethernet.mtu, .little);
        return switch (ip.SetIpInterfaceEntry(&row)) {
            0 => {},
            Ip.acesso_negado => error.SemPermissao,
            else => error.Inesperado,
        };
    }

    /// Primeiro os quadros gerados aqui (respostas e pedidos ARP), depois o anel do Wintun.
    pub fn ler(t: *Wintun, io: Io, buf: []u8) Erro!usize {
        while (true) {
            try io.checkCancel();
            t.travar();
            const local = t.ponte.proximoLocal(buf);
            t.destravar();
            if (local) |q| return q.len;

            var tam: win.DWORD = 0;
            if (t.f.WintunReceivePacket(t.sessao, &tam)) |pacote| {
                defer t.f.WintunReleaseReceivePacket(t.sessao, pacote);
                t.travar();
                const q = t.ponte.deIp(pacote[0..tam], buf);
                t.destravar();
                if (q) |x| return x.len;
                continue;
            }
            switch (win.GetLastError()) {
                .NO_MORE_ITEMS => {
                    const hs = [2]win.HANDLE{ t.leitura, t.acordar };
                    if (k32.WaitForMultipleObjects(hs.len, &hs, 0, fatia_ms) == wait_failed) return error.Inesperado;
                },
                .HANDLE_EOF => return error.Fechada,
                else => return error.Inesperado,
            }
        }
    }

    /// O ARP fica na `Ponte`; o IPv4 vai para o anel. Anel cheio descarta o pacote sem
    /// bloquear, como uma fila cheia.
    pub fn escrever(t: *Wintun, io: Io, quadro: []const u8) Erro!void {
        _ = io;
        if (quadro.len < ethernet.tam_min_quadro or quadro.len > ethernet.tam_max_quadro) return error.QuadroInvalido;
        t.travar();
        const ip = t.ponte.paraIp(quadro);
        const tem_local = t.ponte.temLocal();
        t.destravar();
        if (tem_local) _ = k32.SetEvent(t.acordar);
        const p = ip orelse return;
        const dst = t.f.WintunAllocateSendPacket(t.sessao, @intCast(p.len)) orelse return switch (win.GetLastError()) {
            .BUFFER_OVERFLOW => {},
            .HANDLE_EOF => error.Fechada,
            else => error.Inesperado,
        };
        @memcpy(dst[0..p.len], p);
        t.f.WintunSendPacket(t.sessao, dst);
    }

    /// Ninguém pode estar em `ler` ou `escrever`: cancele a leitura antes.
    pub fn fechar(t: *Wintun) void {
        t.f.WintunEndSession(t.sessao);
        t.f.WintunCloseAdapter(t.adaptador);
        _ = k32.CloseHandle(t.acordar);
        _ = k32.FreeLibrary(t.dll);
    }

    /// As seções protegidas são curtas (copiar um quadro), então a espera gira.
    fn travar(t: *Wintun) void {
        while (!t.trava.tryLock()) std.atomic.spinLoopHint();
    }

    fn destravar(t: *Wintun) void {
        t.trava.unlock();
    }
};

// --- Outras plataformas --------------------------------------------------------------------

const Nenhuma = struct {
    pub fn abrir(cfg: Config) Erro!Nenhuma {
        _ = cfg;
        return error.NaoSuportado;
    }

    pub fn nome(t: *const Nenhuma) []const u8 {
        _ = t;
        return "";
    }

    pub fn configurar(t: *Nenhuma) Erro!void {
        _ = t;
        return error.NaoSuportado;
    }

    pub fn ler(t: *Nenhuma, io: Io, buf: []u8) Erro!usize {
        _ = .{ t, io, buf };
        return error.NaoSuportado;
    }

    pub fn escrever(t: *Nenhuma, io: Io, quadro: []const u8) Erro!void {
        _ = .{ t, io, quadro };
        return error.NaoSuportado;
    }

    pub fn fechar(t: *Nenhuma) void {
        _ = t;
    }
};

// --- Testes --------------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

// Os nós e quadros do apêndice A.6 da spec 03.
const no_i: ethernet.No = .{ .mac = hex("021a1a0a141e"), .vip = .{ 26, 10, 20, 30 } };
const no_a: ethernet.No = .{ .mac = hex("021a1a28323c"), .vip = .{ 26, 40, 50, 60 } };
const v_pedido_i = hex("ffffffffffff021a1a0a141e08060001080006040001" ++ "021a1a0a141e1a0a141e0000000000001a28323c");
const v_resposta_a = hex("021a1a0a141e021a1a28323c08060001080006040002" ++ "021a1a28323c1a28323c021a1a0a141e1a0a141e");
const v_echo_pedido = hex("021a1a28323c021a1a0a141e0800" ++ "45000027000000004001004b1a0a141e1a28323c" ++
    "0800afb742420001737065632d632d6563686f");
const v_udp_broadcast = hex("ffffffffffff021a1a0a141e0800" ++ "4500001e00000000401131a91a0a141e1affffff" ++
    "c351c352000ac7a56869");

test "a interface desta plataforma compila" {
    testing.refAllDecls(Tap);
}

test "nomes de interface" {
    try testing.expect(nomeValido("radminvpn0"));
    try testing.expect(nomeValido("larper%d"));
    try testing.expect(nomeValido("a"));
    try testing.expect(nomeValido("123456789012345"));
    try testing.expect(!nomeValido(""));
    try testing.expect(!nomeValido("1234567890123456"));
    try testing.expect(!nomeValido("radmin vpn"));
    try testing.expect(!nomeValido("radmin/vpn"));
    try testing.expect(!nomeValido("radmin:0"));
    try testing.expect(!nomeValido("."));
    try testing.expect(!nomeValido(".."));
    try testing.expect(!nomeValido("radmín"));
    try testing.expectEqual(ethernet.macDoVip(no_a.vip), (Config{ .vip = no_a.vip }).macEfetivo());
}

test "ponte: o kernel ausente, a ponte responde ao ARP e resolve os vizinhos" {
    var p: Ponte = .init(no_a);
    var out: [ethernet.tam_max_quadro]u8 = undefined;

    // O pedido de I pelo VIP de A: nada vai para a máquina, a resposta sai pela leitura, e o
    // MAC de I fica conhecido.
    try testing.expectEqual(@as(?[]const u8, null), p.paraIp(&v_pedido_i));
    try testing.expectEqualSlices(u8, &v_resposta_a, p.proximoLocal(&out).?);
    try testing.expectEqual(@as(?[]u8, null), p.proximoLocal(&out));

    // Um pacote de A para I já sai com o MAC de I: o quadro é o reply do vetor, ida e volta.
    const reply = hex("021a1a0a141e021a1a28323c0800" ++ "45000027000000004001004b1a28323c1a0a141e" ++
        "0000b7b742420001737065632d632d6563686f");
    try testing.expectEqualSlices(u8, &reply, p.deIp(reply[14..], &out).?);
    // E o echo request de I entra na máquina sem o cabeçalho Ethernet.
    try testing.expectEqualSlices(u8, v_echo_pedido[14..], p.paraIp(&v_echo_pedido).?);
}

test "ponte: destino desconhecido pede ARP, com insistência limitada" {
    var p: Ponte = .init(no_i);
    var out: [ethernet.tam_max_quadro]u8 = undefined;
    const pacote = v_echo_pedido[14..];

    try testing.expectEqual(@as(?[]u8, null), p.deIp(pacote, &out));
    try testing.expectEqualSlices(u8, &ethernet.arpPedido(no_i, no_a.vip), p.proximoLocal(&out).?);
    // Os pacotes seguintes, ainda sem resposta, não repetem o pedido até a insistência.
    for (1..Ponte.insistencia) |_| try testing.expectEqual(@as(?[]u8, null), p.deIp(pacote, &out));
    try testing.expect(!p.temLocal());
    _ = p.deIp(pacote, &out);
    try testing.expect(p.temLocal());
    _ = p.proximoLocal(&out);

    // A resposta de A ensina o MAC; o pacote então sai como o quadro do vetor.
    try testing.expectEqual(@as(?[]const u8, null), p.paraIp(&v_resposta_a));
    try testing.expect(!p.temLocal());
    try testing.expectEqualSlices(u8, &v_echo_pedido, p.deIp(pacote, &out).?);

    // A fila de quadros locais tem limite: o excesso é descartado.
    for (0..Ponte.max_locais + 4) |k| {
        const alvo: Ip4 = .{ 26, 0, 1, @intCast(k + 1) };
        var q = pacote.*;
        q[16..20].* = alvo;
        q[10] = 0;
        q[11] = 0;
        std.mem.writeInt(u16, q[10..12], ethernet.checksum(q[0..20]), .big);
        try testing.expectEqual(@as(?[]u8, null), p.deIp(&q, &out));
    }
    var n: usize = 0;
    while (p.proximoLocal(&out)) |_| n += 1;
    try testing.expectEqual(@as(usize, Ponte.max_locais), n);
}

test "ponte: grupos, IPv6, fora da rede e quadros para outros" {
    var p: Ponte = .init(no_i);
    var out: [ethernet.tam_max_quadro]u8 = undefined;

    // Broadcast da rede: MAC ff…ff, sem ARP; é o quadro do vetor.
    try testing.expectEqualSlices(u8, &v_udp_broadcast, p.deIp(v_udp_broadcast[14..], &out).?);
    // Multicast: o MAC de grupo correspondente.
    var m = v_udp_broadcast[14..].*;
    m[16..20].* = .{ 224, 0, 2, 60 };
    m[10] = 0;
    m[11] = 0;
    std.mem.writeInt(u16, m[10..12], ethernet.checksum(m[0..20]), .big);
    try testing.expectEqual(hex("01005e00023c"), ethernet.destino(p.deIp(&m, &out).?));
    // Fora de 26.0.0.0/8, para o próprio VIP, IPv6 e lixo: descartados, sem pedido ARP.
    var fora = m;
    fora[16..20].* = .{ 10, 0, 0, 1 };
    fora[10] = 0;
    fora[11] = 0;
    std.mem.writeInt(u16, fora[10..12], ethernet.checksum(fora[0..20]), .big);
    try testing.expectEqual(@as(?[]u8, null), p.deIp(&fora, &out));
    var v6: [48]u8 = @splat(0);
    v6[0] = 0x60;
    try testing.expectEqual(@as(?[]u8, null), p.deIp(&v6, &out));
    try testing.expectEqual(@as(?[]u8, null), p.deIp(v_udp_broadcast[14..30], &out));
    try testing.expect(!p.temLocal());

    // Para a máquina: quadro de grupo passa; unicast para outro MAC, IPv6 e lixo, não.
    var pa: Ponte = .init(no_a);
    try testing.expectEqualSlices(u8, v_udp_broadcast[14..], pa.paraIp(&v_udp_broadcast).?);
    var outro = v_echo_pedido;
    outro[0..6].* = hex("021a1a010203");
    try testing.expectEqual(@as(?[]const u8, null), pa.paraIp(&outro));
    var q6 = v_echo_pedido;
    q6[12..14].* = .{ 0x86, 0xdd };
    try testing.expectEqual(@as(?[]const u8, null), pa.paraIp(&q6));
    try testing.expectEqual(@as(?[]const u8, null), pa.paraIp(v_echo_pedido[0..13]));
    // Padding Ethernet não entra no pacote.
    const longo = v_echo_pedido ++ @as([7]u8, @splat(0));
    try testing.expectEqualSlices(u8, v_echo_pedido[14..], pa.paraIp(&longo).?);
}

/// Lê do TAP com prazo, pelo `poll` do descritor (só para os testes).
fn lerComPrazo(t: *Tap, buf: []u8, prazo_ms: i32) !?[]u8 {
    var pfd = [1]std.os.linux.pollfd{.{ .fd = t.fd, .events = std.os.linux.POLL.IN }};
    if (std.os.linux.poll(&pfd, 1, prazo_ms) == 0) return null;
    return buf[0..try t.ler(testing.io, buf)];
}

/// Lê até achar um quadro que satisfaça `cond`, pulando o resto (o kernel manda MLD e afins).
fn esperarQuadro(t: *Tap, buf: []u8, ctx: anytype, comptime cond: fn (@TypeOf(ctx), []const u8) bool) ![]u8 {
    for (0..64) |_| {
        const q = try lerComPrazo(t, buf, 3000) orelse return error.SemQuadro;
        if (cond(ctx, q)) return q;
    }
    return error.SemQuadro;
}

/// Os ioctls SIOCGIF* de leitura num socket AF_INET: o valor começa no byte 16 do ifreq.
fn lerIfreq(fd: i32, pedido: u32, nome_if: []const u8) ![24]u8 {
    var ifr: Linux.IfReq = .{};
    @memcpy(ifr.nome[0..nome_if.len], nome_if);
    if (std.os.linux.errno(std.os.linux.ioctl(fd, pedido, @intFromPtr(&ifr))) != .SUCCESS) return error.Ioctl;
    return ifr.dados.bytes;
}

test "TAP no Linux: cria, configura, e o kernel responde ARP e ping pela interface" {
    switch (builtin.os.tag) {
        .linux => try testeTapLinux(),
        else => return error.SkipZigTest,
    }
}

fn testeTapLinux() !void {
    const linux = std.os.linux;
    if (builtin.cpu.arch == .x86_64) try testing.expectEqual(@as(u32, 0x400454CA), Linux.tunsetiff);

    const companheiro_a = hex("fdfd00000000000000000000" ++ "1a28323c");
    var t = Tap.abrir(.{ .nome = "larpertst%d", .vip = no_a.vip, .ipv6 = companheiro_a, .rotas_grupo = true }) catch |e| switch (e) {
        // Fora de um namespace com CAP_NET_ADMIN (p. ex. `unshare -rn`), não há o que testar.
        error.SemPermissao, error.SemDispositivo => return error.SkipZigTest,
        else => return e,
    };
    var aberta = true;
    defer if (aberta) t.fechar();
    try testing.expect(std.mem.startsWith(u8, t.nome(), "larpertst"));
    try t.configurar();
    try t.configurar(); // de novo: inofensivo

    // O que ficou na interface, pelos ioctls de leitura.
    const s4: i32 = @intCast(linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0));
    defer _ = linux.close(s4);
    try testing.expectEqualSlices(u8, &no_a.mac, (try lerIfreq(s4, 0x8927, t.nome()))[2..8]); // SIOCGIFHWADDR
    try testing.expectEqual(@as(i32, 1500), std.mem.readInt(i32, (try lerIfreq(s4, 0x8921, t.nome()))[0..4], .native)); // SIOCGIFMTU
    const flags = std.mem.readInt(u16, (try lerIfreq(s4, 0x8913, t.nome()))[0..2], .native); // SIOCGIFFLAGS
    try testing.expect(flags & 0x1 != 0 and flags & 0x1000 != 0); // UP, MULTICAST
    try testing.expectEqualSlices(u8, &no_a.vip, (try lerIfreq(s4, 0x8915, t.nome()))[4..8]); // SIOCGIFADDR
    try testing.expectEqualSlices(u8, &.{ 255, 0, 0, 0 }, (try lerIfreq(s4, 0x891b, t.nome()))[4..8]); // SIOCGIFNETMASK
    try testing.expectEqualSlices(u8, &ethernet.rede_broadcast, (try lerIfreq(s4, 0x8919, t.nome()))[4..8]); // SIOCGIFBRDADDR

    var buf: [65536]u8 = undefined;
    const io = testing.io;

    // O pedido ARP de I (A.6) entra; o kernel de A responde com exatamente a resposta de A.
    try t.escrever(io, &v_pedido_i);
    const resp = try esperarQuadro(&t, &buf, {}, struct {
        fn f(_: void, q: []const u8) bool {
            return ethernet.lerArp(q) != null and ethernet.lerArp(q).?.op == .resposta;
        }
    }.f);
    try testing.expectEqualSlices(u8, &v_resposta_a, resp);
    try testing.expect(ethernet.aceitaEntrada(resp, no_a, no_i, .estrita));

    // O echo request de I (A.6) entra; o kernel devolve o echo reply, que passa na
    // validação estrita de saída para I e traz o mesmo identificador, sequência e dados.
    try t.escrever(io, &v_echo_pedido);
    const eco = try esperarQuadro(&t, &buf, {}, struct {
        fn f(_: void, q: []const u8) bool {
            const ip = ethernet.ipv4DoQuadro(q) orelse return false;
            return ip.protocolo == ethernet.proto_icmp and ip.dados.len >= 8 and ip.dados[0] == ethernet.icmp_echo_resposta;
        }
    }.f);
    const ip = ethernet.ipv4DoQuadro(eco).?;
    try testing.expectEqualSlices(u8, v_echo_pedido[34 + 4 ..], ip.dados[4..]);
    try testing.expectEqual(@as(u16, 0), ethernet.checksum(ip.dados));
    try testing.expect(ethernet.classificar(eco, no_a, .estrita).aceita(no_i));
    try testing.expect(!ethernet.classificar(eco, no_a, .estrita).aceita(no_a));

    // Um UDP do kernel para 26.255.255.255 sai em broadcast, para todos, com o checksum que
    // `ethernet.checksumUdp` calcula.
    const su: i32 = @intCast(linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0));
    defer _ = linux.close(su);
    const um: c_int = 1;
    _ = linux.setsockopt(su, linux.SOL.SOCKET, linux.SO.BROADCAST, std.mem.asBytes(&um), @sizeOf(c_int));
    const origem: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 50001), .addr = @bitCast(no_a.vip) };
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.bind(su, @ptrCast(&origem), @sizeOf(linux.sockaddr.in))));
    const destino: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 50002), .addr = @bitCast(ethernet.rede_broadcast) };
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.sendto(su, "hi", 2, 0, @ptrCast(&destino), @sizeOf(linux.sockaddr.in))));
    const bc = try esperarQuadro(&t, &buf, {}, struct {
        fn f(_: void, q: []const u8) bool {
            const u = ethernet.ipv4DoQuadro(q) orelse return false;
            return u.protocolo == ethernet.proto_udp and std.mem.eql(u8, &u.destino, &ethernet.rede_broadcast);
        }
    }.f);
    try testing.expectEqual(ethernet.mac_broadcast, ethernet.destino(bc));
    try testing.expectEqual(ethernet.Destino.todos, ethernet.classificar(bc, no_a, .estrita));
    const udp = ethernet.ipv4DoQuadro(bc).?;
    try testing.expectEqual(std.mem.readInt(u16, udp.dados[6..8], .big), ethernet.checksumUdp(udp.origem, udp.destino, udp.dados));
    try testing.expectEqualStrings("hi", udp.dados[8..]);

    // Fechado o descritor, a interface some.
    var nome_buf: [ifnamsiz]u8 = undefined;
    const nome_if = nome_buf[0..t.nome().len];
    @memcpy(nome_if, t.nome());
    t.fechar();
    aberta = false;
    try testing.expectError(error.Ioctl, lerIfreq(s4, 0x8933, nome_if)); // SIOCGIFINDEX
}
