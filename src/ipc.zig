//! O que o daemon e a janela trocam pelo socket local: a cada mudança, o daemon manda o estado
//! inteiro numa linha JSON; a janela manda comandos, também um por linha (`Comando`).
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const anexacao = @import("anexacao.zig");
const malha = @import("malha.zig");

pub const Peer = struct {
    nome: []const u8,
    ip: []const u8,
    online: bool,
    /// Há canal estabelecido com ele, com este RTT.
    conectado: bool = false,
    ms: u32 = 0,
    /// Perda de pacotes em por-mil (0..1000) e jitter em ms.
    perda_pm: u16 = 0,
    jitter_ms: u32 = 0,
    /// Por onde o canal passa: "tcp" ou "udp" (direto) ou "relay"; vazio sem canal.
    rota: []const u8 = "",
    /// Servidor LAN de jogo detectado neste peer (ex.: "Minecraft", porta 25565).
    lan_jogo: []const u8 = "",
    lan_porta: u16 = 0,
    rid: u64 = 0,
    /// O papel dele nesta rede: "pendente", "membro" ou "admin".
    papel: []const u8 = "membro",
    /// Bytes por segundo recebidos e enviados pelo canal, e há quantos segundos ele abriu.
    rx: u32 = 0,
    tx: u32 = 0,
    segundos: u32 = 0,
};

/// Algo que aconteceu: "direta" ou "relay" (um canal abriu), "caiu" (fechou) ou "voce" (este
/// computador entrou numa rede), há `segundos`.
pub const Evento = struct { tipo: []const u8, quem: []const u8 = "", rede: []const u8 = "", segundos: u32 = 0 };
pub const Rede = struct {
    nome: []const u8,
    peers: []const Peer,
    /// O papel deste computador na rede: "pendente", "membro" ou "admin".
    papel: []const u8 = "membro",
    /// A rede pede senha (deduzido do que este computador já viu; o protocolo não manda).
    privada: bool = false,
    /// Rede pausada localmente (não disca nem aceita canais dela, sem sair da rede).
    pausada: bool = false,
};

/// Uma rede pública achada pela busca (op 43 → 45).
pub const Busca = struct {
    nome: []const u8,
    membros: u32 = 0,
};

pub const Estado = struct {
    /// "sem_identidade", "conectando", "online", "espera" ou "parado".
    conexao: []const u8,
    nome: []const u8 = "",
    ip: []const u8 = "",
    ipv6: []const u8 = "",
    redes: []const Rede = &.{},
    /// A latência do heartbeat até o servidor de coordenação, em ms (0: ainda não mediu).
    servidor_ms: u32 = 0,
    /// A interface virtual: "", "ligada", "sem_permissao" ou "indisponivel".
    rede_virtual: []const u8 = "",
    /// As rotas de broadcast e multicast pela interface, para a descoberta de jogos na LAN.
    lan: bool = true,
    /// Escudo para redes públicas (firewall de entrada): ativo, portas liberadas e bloqueios.
    escudo: bool = false,
    escudo_portas: []const u8 = "25565",
    escudo_bloqueados: u64 = 0,
    /// Prioridade DSCP/QoS nos sockets de túnel.
    dscp: bool = true,
    /// DNS mágico `.larper`. `dns_magico` é a opção (o que a janela ligou); `dns_endereco`, onde
    /// o servidor local escuta (sempre no loopback; vazio: não abriu); `dns_ativo`, o sistema
    /// operacional aceitou mandar as consultas `.larper` para ele (só então os nomes resolvem);
    /// `dns_erro`, por que o sistema ainda não aceitou (vazio: sem erro).
    dns_magico: bool = false,
    dns_ativo: bool = false,
    dns_endereco: []const u8 = "",
    dns_erro: []const u8 = "",
    /// Painel Web local para celular: no ar, e a URL com a chave de acesso (`?t=`) para abrir no
    /// celular (quem não tem a chave não usa a API).
    web_ativo: bool = false,
    web_url: []const u8 = "",
    /// Perfis de identidade salvos e qual está ativa. Cada perfil é `<nome>-<rid>` (o nome do
    /// arquivo em `identidades/`, veja `nomePerfil`): é o que o "trocar_identidade" leva.
    identidade_ativa: []const u8 = "",
    identidades: []const []const u8 = &.{},
    /// Os últimos eventos, do mais novo para o mais velho.
    eventos: []const Evento = &.{},
    /// O último aviso (o resultado de um comando), e um número que muda a cada aviso novo.
    aviso: []const u8 = "",
    aviso_n: u64 = 0,
    /// O comando do aviso deu certo.
    aviso_ok: bool = false,
    /// O comando que gerou o aviso; vazio num aviso espontâneo.
    aviso_cmd: []const u8 = "",
    /// A rede de que o aviso fala (Comando.rede, como a janela mandou).
    aviso_rede: []const u8 = "",
    /// A última busca de redes públicas: os resultados, o cursor e o erro (se houve).
    busca: []const Busca = &.{},
    busca_cursor: u64 = 0,
    busca_ok: bool = false,
    busca_erro: []const u8 = "",
    /// Muda quando uma busca começa e quando o resultado chega; a janela usa isso para não
    /// confundir uma lista antiga com o resultado que está esperando.
    busca_versao: u64 = 0,
    /// As transferências de arquivo entre larperRadmin, em andamento e recentes.
    transferencias: []const Transferencia = &.{},
    /// Onde os arquivos recebidos são gravados.
    pasta_recebidos: []const u8 = "",
};

/// Uma transferência de arquivo entre dois larperRadmin (enviada ou recebida).
pub const Transferencia = struct {
    id: u32,
    rid: u64,
    /// O nome do peer como a lista mostra.
    peer: []const u8 = "",
    recebendo: bool,
    /// "oferta", "aguardando", "transferindo", "verificando", "concluida", "falhou", "recusada" ou "cancelada".
    estado: []const u8,
    /// Vazio, ou o motivo: "recusou", "cancelou", "expirou", "ocupado", "disco", "dados", "corrompido", "parou", "sem_resposta", "sem_recibo", "tunel".
    motivo: []const u8 = "",
    nome: []const u8,
    total: u64,
    feitos: u64 = 0,
    bps: u32 = 0,
};

/// Um comando da janela. `cmd`:
///  - "entrar" e "criar", com `rede` e, se privada, `senha`; "sair", com `rede`;
///  - "desligar" e "ligar": a conexão com o servidor (o daemon continua de pé);
///  - "encerrar": o daemon sai;
///  - "lan", com `valor`: as rotas de broadcast e multicast (vale ao reiniciar o daemon);
///  - "registrar", com `nome`: registra este computador (só sem identidade);
///  - "expulsar" (`rede`, `rid`), "admin" (`rede`, `rid`, `valor`) e "excluir" (`rede`): a
///    gestão, para quem é administrador da rede;
///  - "buscar", com `busca` (o texto) e `cursor`: procura redes públicas;
///  - "ping", com `rede` e `rid`: mede a latência do canal agora (sem aviso: o RTT chega pelo
///    estado);
///  - "permitir" e "proibir", com `rede` e o peer: pelo `rid` (o que vale) ou, sem ele, pelo
///    `nome`, que o daemon troca pelos RIDs de quem tem esse nome na rede agora; "permitir"
///    com `segundos` > 0 é um convidado com prazo;
///  - "exportar_identidade" e "importar_identidade", com `arquivo` e `senha`: o caminho tem de
///    ficar dentro da pasta do usuário (`confinarCaminho`);
///  - "escudo", com `valor` e, em `nome`, as portas liberadas (`portasValidas`).
pub const Comando = struct {
    cmd: []const u8,
    rede: []const u8 = "",
    senha: ?[]const u8 = null,
    valor: ?bool = null,
    /// "expulsar", "admin", "permitir", "proibir" e "ping": o RID do peer.
    rid: u64 = 0,
    /// "registrar": o nome deste computador.
    nome: []const u8 = "",
    /// "buscar": o texto procurado (vazio lista tudo).
    busca: []const u8 = "",
    /// "buscar": o cursor da página anterior (0 na primeira).
    cursor: u64 = 0,
    /// "permitir": 0 para sempre, ou os segundos de um convidado temporário.
    segundos: u32 = 0,
    /// "exportar_identidade" / "importar_identidade": caminho do arquivo.
    arquivo: []const u8 = "",
    /// Transferências de arquivo: qual (o `id` de `Transferencia`) e de que lado.
    id: u32 = 0,
    recebendo: bool = false,
};

/// Onde fica o socket: no Linux, em $XDG_RUNTIME_DIR; sem ele, numa pasta privada
/// `/tmp/larperradmin-<uid>/` (que `prepararPasta` cria com 0700 e confere: um arquivo solto em
/// /tmp, outro usuário poderia criar antes); no Windows, em %LOCALAPPDATA%\larperradmin.
pub fn caminho(arena: std.mem.Allocator, env: *const std.process.Environ.Map) ![]const u8 {
    if (builtin.os.tag == .windows) {
        const base = env.get("LOCALAPPDATA") orelse return error.SemPasta;
        return std.fs.path.join(arena, &.{ base, "larperradmin", "larperd.sock" });
    }
    if (env.get("XDG_RUNTIME_DIR")) |d| if (d.len > 0 and std.fs.path.isAbsolute(d))
        return std.fs.path.join(arena, &.{ d, "larperradmin.sock" });
    if (builtin.os.tag == .linux)
        return std.fmt.allocPrint(arena, pasta_privada ++ "{d}/larperd.sock", .{std.os.linux.getuid()});
    return std.fmt.allocPrint(arena, pasta_privada ++ "{s}/larperd.sock", .{env.get("USER") orelse "usuario"});
}

const pasta_privada = "/tmp/larperradmin-";

/// A trava de instância única do daemon, ao lado do socket. Quem a segura (`flock` no Linux, um
/// lock exclusivo no Windows) é o único que pode apagar e recriar o socket.
pub fn caminhoTrava(arena: std.mem.Allocator, sock: []const u8) ![]const u8 {
    return std.fmt.allocPrint(arena, "{s}.lock", .{sock});
}

pub const ErroPasta = error{PastaInsegura};

/// Para o daemon: cria a pasta do socket, se faltar. A pasta privada em /tmp tem de ser um
/// diretório de verdade (não um link), deste usuário; criada antes por outro, alguém poderia
/// pôr ali um socket falso e ouvir a janela. Com o dono certo e a permissão larga (a janela
/// cria a pasta para o log antes de subir o daemon), aperta para 0700.
pub fn prepararPasta(io: Io, sock: []const u8) !void {
    const dir = std.fs.path.dirname(sock) orelse return;
    if (builtin.os.tag != .linux) {
        Io.Dir.cwd().createDirPath(io, dir) catch {};
        return;
    }
    if (!ehPastaPrivada(sock)) {
        Io.Dir.cwd().createDirPath(io, dir) catch {};
        return;
    }
    Io.Dir.createDirAbsolute(io, dir, .fromMode(0o700)) catch |e| switch (e) {
        error.PathAlreadyExists => {},
        else => return e,
    };
    conferirPastaLinux(dir, true) catch return error.PastaInsegura;
}

/// Para quem conecta (a janela, a linha de comando): a pasta privada do socket, se existe, é
/// um diretório deste usuário. Fora dela (XDG_RUNTIME_DIR, Windows) não há o que conferir.
pub fn conferirPasta(sock: []const u8) ErroPasta!void {
    if (!ehPastaPrivada(sock)) return;
    const dir = std.fs.path.dirname(sock) orelse return;
    conferirPastaLinux(dir, false) catch |e| switch (e) {
        error.FileNotFound => {},
        error.PastaInsegura => return error.PastaInsegura,
    };
}

/// Linux: o socket só para o dono (a pasta já protege; isto vale também no XDG_RUNTIME_DIR).
pub fn restringirSocket(sock: []const u8) void {
    if (builtin.os.tag != .linux) return;
    const linux = std.os.linux;
    var z: [max_caminho + 1]u8 = undefined;
    if (sock.len > max_caminho) return;
    @memcpy(z[0..sock.len], sock);
    z[sock.len] = 0;
    _ = linux.fchmodat(linux.AT.FDCWD, z[0..sock.len :0], 0o600);
}

fn ehPastaPrivada(sock: []const u8) bool {
    return builtin.os.tag == .linux and std.mem.startsWith(u8, sock, pasta_privada);
}

fn conferirPastaLinux(dir: []const u8, apertar: bool) error{ PastaInsegura, FileNotFound }!void {
    if (builtin.os.tag != .linux) return;
    const linux = std.os.linux;
    var z: [max_caminho + 1]u8 = undefined;
    if (dir.len > max_caminho) return error.PastaInsegura;
    @memcpy(z[0..dir.len], dir);
    z[dir.len] = 0;
    const zp = z[0..dir.len :0];
    var st: linux.Statx = undefined;
    switch (linux.errno(linux.statx(linux.AT.FDCWD, zp, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .MODE = true, .UID = true }, &st))) {
        .SUCCESS => {},
        .NOENT => return error.FileNotFound,
        else => return error.PastaInsegura,
    }
    if (st.mode & linux.S.IFMT != linux.S.IFDIR or st.uid != linux.getuid()) return error.PastaInsegura;
    if (apertar and st.mode & 0o077 != 0) {
        if (linux.errno(linux.fchmodat(linux.AT.FDCWD, zp, 0o700)) != .SUCCESS) return error.PastaInsegura;
    }
}

// --- O que vem da janela ---------------------------------------------------------------------

/// O maior caminho que o daemon aceita de um cliente.
pub const max_caminho = 4096;

pub const ErroCaminho = error{ CaminhoInvalido, NameTooLong, ForaDaPasta, SemPastaUsuario };

/// Confere um caminho que veio de um cliente do socket (a janela, ou qualquer programa deste
/// usuário) antes de o daemon ler ou gravar nele. No Windows o daemon roda como administrador:
/// sem isto, quem fala com o socket gravaria e leria qualquer arquivo do sistema por ele.
///
/// O caminho tem de ser absoluto, sem `..` e, depois de normalizado (`normalizarCaminho`),
/// ficar dentro de `pasta_usuario` (HOME, USERPROFILE). O que já existe dele, com links e
/// junções resolvidos, tem de continuar dentro da pasta (resolvida também), e o próprio
/// arquivo não pode ser um link. Devolve o caminho normalizado, em `out`.
///
/// Sobra uma janela entre a conferência e o uso (um link trocado no meio). Quem grava deve
/// fazer como `gravarAtomico` do daemon (temporário + rename, que troca o link em vez de
/// segui-lo) e quem lê deve abrir sem seguir links (`follow_symlinks = false`).
pub fn confinarCaminho(io: Io, pasta_usuario: []const u8, caminho_cliente: []const u8, out: []u8) ErroCaminho![]const u8 {
    const win = builtin.os.tag == .windows;
    var bb: [max_caminho]u8 = undefined;
    const base = normalizarCaminho(pasta_usuario, &bb, win) catch return error.SemPastaUsuario;
    const alvo = try normalizarCaminho(caminho_cliente, out, win);
    var rb: [max_caminho]u8 = undefined;
    var nb: [max_caminho]u8 = undefined;
    // A pasta como o cliente a escreve e como ela é de fato (`/home` pode ser um link).
    const real_base = blk: {
        const n = Io.Dir.realPathFileAbsolute(io, base, &rb) catch return error.SemPastaUsuario;
        break :blk normalizarCaminho(rb[0..n], &nb, win) catch return error.SemPastaUsuario;
    };
    const Pasta = struct {
        fn contem(b: []const u8, rb_: []const u8, c: []const u8, w: bool) bool {
            return dentroDe(b, c, w) or dentroDe(rb_, c, w);
        }
    };
    if (std.mem.eql(u8, alvo, base) or std.mem.eql(u8, alvo, real_base) or !Pasta.contem(base, real_base, alvo, win)) return error.ForaDaPasta;
    // O ancestral mais fundo que já existe (o próprio alvo, se existe), resolvido.
    var cb: [max_caminho]u8 = undefined;
    var atual: []const u8 = alvo;
    while (true) {
        const n = Io.Dir.realPathFileAbsolute(io, atual, &rb) catch |e| switch (e) {
            error.FileNotFound => {
                atual = std.fs.path.dirname(atual) orelse return error.ForaDaPasta;
                if (!Pasta.contem(base, real_base, atual, win)) return error.ForaDaPasta;
                continue;
            },
            else => return error.CaminhoInvalido,
        };
        const real = normalizarCaminho(rb[0..n], &cb, win) catch return error.ForaDaPasta;
        if (!dentroDe(real_base, real, win)) return error.ForaDaPasta;
        break;
    }
    if (Io.Dir.cwd().statFile(io, alvo, .{ .follow_symlinks = false })) |st| {
        if (st.kind == .sym_link) return error.ForaDaPasta;
    } else |_| {}
    return alvo;
}

/// Normaliza um caminho absoluto: os separadores do sistema, sem componentes vazios nem `.`.
/// Recusa `..`, bytes de controle e, com `windows`, o que não for `X:\...` (UNC, `\\?\`,
/// relativo à unidade), `:` fora da unidade (fluxos alternativos), os caracteres que o Windows
/// não aceita, nomes de dispositivo (`NUL`, `COM1`...) e componentes que terminam em ponto ou
/// espaço (o Windows os apara: `.. ` viraria `..`).
pub fn normalizarCaminho(caminho_bruto: []const u8, out: []u8, windows: bool) error{ CaminhoInvalido, NameTooLong }![]const u8 {
    if (caminho_bruto.len == 0) return error.CaminhoInvalido;
    for (caminho_bruto) |ch| if (ch < 0x20 or ch == 0x7f) return error.CaminhoInvalido;
    const sep: u8 = if (windows) '\\' else '/';
    var n: usize = 0;
    var resto: []const u8 = undefined;
    if (windows) {
        const c = caminho_bruto;
        if (c.len < 3 or !std.ascii.isAlphabetic(c[0]) or c[1] != ':' or (c[2] != '\\' and c[2] != '/')) return error.CaminhoInvalido;
        if (out.len < 2) return error.NameTooLong;
        out[0] = std.ascii.toUpper(c[0]);
        out[1] = ':';
        n = 2;
        resto = c[3..];
    } else {
        if (caminho_bruto[0] != '/') return error.CaminhoInvalido;
        resto = caminho_bruto[1..];
    }
    var it = std.mem.tokenizeAny(u8, resto, if (windows) "\\/" else "/");
    var componentes: usize = 0;
    while (it.next()) |c| {
        if (std.mem.eql(u8, c, ".")) continue;
        if (std.mem.eql(u8, c, "..")) return error.CaminhoInvalido;
        if (windows and !componenteWindows(c)) return error.CaminhoInvalido;
        if (n + 1 + c.len > out.len) return error.NameTooLong;
        out[n] = sep;
        @memcpy(out[n + 1 ..][0..c.len], c);
        n += 1 + c.len;
        componentes += 1;
    }
    if (componentes == 0) {
        if (n + 1 > out.len) return error.NameTooLong;
        out[n] = sep;
        n += 1;
    }
    return out[0..n];
}

fn componenteWindows(c: []const u8) bool {
    if (std.mem.findAny(u8, c, ":*?\"<>|") != null) return false;
    if (c[c.len - 1] == '.' or c[c.len - 1] == ' ') return false;
    const base = c[0 .. std.mem.findScalar(u8, c, '.') orelse c.len];
    for ([_][]const u8{ "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$" }) |r| if (std.ascii.eqlIgnoreCase(base, r)) return false;
    if (base.len == 4 and (std.ascii.startsWithIgnoreCase(base, "COM") or std.ascii.startsWithIgnoreCase(base, "LPT")) and std.ascii.isDigit(base[3])) return false;
    return true;
}

/// `alvo` fica dentro de `base` (os dois já normalizados): é a própria base ou começa por ela
/// seguida de um separador. Com `windows`, sem diferenciar maiúsculas de minúsculas (só no
/// ASCII; um acento em outra caixa recusa, o que é o lado seguro).
pub fn dentroDe(base: []const u8, alvo: []const u8, windows: bool) bool {
    if (base.len == 0 or alvo.len < base.len) return false;
    const prefixo = alvo[0..base.len];
    if (!(if (windows) std.ascii.eqlIgnoreCase(prefixo, base) else std.mem.eql(u8, prefixo, base))) return false;
    if (alvo.len == base.len) return true;
    const sep: u8 = if (windows) '\\' else '/';
    return base[base.len - 1] == sep or alvo[base.len] == sep;
}

/// O texto das portas do escudo: só dígitos, vírgulas e espaços, cada porta de 1 a 65535, até
/// 16 portas e 128 bytes. Vazio vale (nenhuma porta liberada). O texto vai para `opcoes.txt`.
pub fn portasValidas(texto: []const u8) bool {
    if (texto.len > 128) return false;
    for (texto) |ch| if (!(std.ascii.isDigit(ch) or ch == ',' or ch == ' ')) return false;
    var n: usize = 0;
    var it = std.mem.tokenizeAny(u8, texto, ", ");
    while (it.next()) |tok| {
        const p = std.fmt.parseInt(u16, tok, 10) catch return false;
        if (p == 0) return false;
        n += 1;
        if (n > 16) return false;
    }
    return true;
}

/// Um nome (de rede ou de peer) que vai para os arquivos de estado do daemon, que guardam um
/// registro por linha com os campos separados por tab: UTF-8 válido, sem bytes de controle
/// (nada de `\n`, `\r` ou `\t`), de 1 a `max` bytes.
pub fn textoSeguro(s: []const u8, max: usize) bool {
    if (s.len == 0 or s.len > max or !std.unicode.utf8ValidateSlice(s)) return false;
    for (s) |ch| if (ch < 0x20 or ch == 0x7f) return false;
    return true;
}

/// O tamanho máximo do nome de um perfil (`nomePerfil`).
pub const max_perfil = 64;

/// O nome do perfil de uma identidade, que é também o nome do arquivo em `identidades/`: o nome
/// em ASCII seguro (letras, dígitos, `-` e `_`; cada trecho de outros bytes vira um `_`), até
/// 40 bytes, e `-<rid>`. É o RID que separa duas identidades de nome parecido ("a b" e "a_b",
/// ou dois nomes só com acentos): cada credencial tem o seu arquivo.
pub fn nomePerfil(nome: []const u8, rid: u64, out: *[max_perfil]u8) []const u8 {
    var n: usize = 0;
    for (nome) |ch| {
        if (n == 40) break;
        if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_') {
            out[n] = ch;
            n += 1;
        } else if (n > 0 and out[n - 1] != '_') {
            out[n] = '_';
            n += 1;
        }
    }
    while (n > 0 and (out[n - 1] == '_' or out[n - 1] == '-')) n -= 1;
    if (n == 0) {
        @memcpy(out[0..2], "id");
        n = 2;
    }
    // 40 + "-" + 20 dígitos cabem em `max_perfil`.
    const resto = std.fmt.bufPrint(out[n..], "-{d}", .{rid}) catch unreachable;
    return out[0 .. n + resto.len];
}

/// O RID no fim de um nome de perfil (`<nome>-<rid>`), se o nome é um perfil válido: só
/// letras, dígitos, `-` e `_`, e um RID diferente de zero.
pub fn ridDoPerfil(perfil: []const u8) ?u64 {
    if (perfil.len == 0 or perfil.len > max_perfil) return null;
    for (perfil) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_')) return null;
    const i = std.mem.findScalarLast(u8, perfil, '-') orelse return null;
    if (i == 0 or i + 1 == perfil.len) return null;
    const rid = std.fmt.parseInt(u64, perfil[i + 1 ..], 10) catch return null;
    return if (rid == 0) null else rid;
}

/// O estado a partir do modelo da anexação; os textos ficam em `arena`.
/// `privadas`: os nomes de rede que este computador sabe que pedem senha.
/// `pausadas`: os nomes de rede pausadas localmente.
/// `inalcancaveis`: RIDs cuja última discagem falhou na malha (mostrados como offline até responderem).
pub fn deModelo(arena: std.mem.Allocator, conexao: []const u8, nome: []const u8, m: *const anexacao.Modelo, vinculos: []const malha.Vinculo, inalcancaveis: []const u64, agora_ms: i64, servidor_ms: u32, privadas: []const []const u8, pausadas: []const []const u8) !Estado {
    // Índices O(1) para evitar O(N²·V) quando há centenas de peers numa rede pública.
    var peer_idx: std.AutoHashMapUnmanaged(u64, usize) = .empty;
    try peer_idx.ensureTotalCapacity(arena, @intCast(m.peers.items.len));
    for (m.peers.items, 0..) |p, i| peer_idx.putAssumeCapacity(p.rid, i);

    var vinc_idx: std.AutoHashMapUnmanaged(u64, usize) = .empty;
    try vinc_idx.ensureTotalCapacity(arena, @intCast(vinculos.len));
    for (vinculos, 0..) |v, i| vinc_idx.putAssumeCapacity(v.rid, i);

    var inalc_set: std.AutoHashMapUnmanaged(u64, void) = .empty;
    if (inalcancaveis.len > 0) {
        try inalc_set.ensureTotalCapacity(arena, @intCast(inalcancaveis.len));
        for (inalcancaveis) |rid| inalc_set.putAssumeCapacity(rid, {});
    }

    // Pré-aloca e formata o IP de cada peer uma única vez (mesmo que esteja em várias redes).
    const ips = try arena.alloc([]const u8, m.peers.items.len);
    const nomes_p = try arena.alloc([]const u8, m.peers.items.len);
    for (m.peers.items, ips, nomes_p) |p, *ip_out, *nome_out| {
        ip_out.* = try ip4(arena, p.vip);
        nome_out.* = try arena.dupe(u8, p.nome);
    }

    const redes = try arena.alloc(Rede, m.redes.items.len);
    var listas = try arena.alloc(std.ArrayList(Peer), m.redes.items.len);
    @memset(listas, .empty);

    var rede_idx: std.AutoHashMapUnmanaged([16]u8, usize) = .empty;
    try rede_idx.ensureTotalCapacity(arena, @intCast(m.redes.items.len));
    for (m.redes.items, 0..) |r, ri| rede_idx.putAssumeCapacity(r.nid, ri);

    for (m.associacoes.items) |as| {
        if (as.rid == m.eu_rid) continue;
        const ri = rede_idx.get(as.nid) orelse continue;
        const pi = peer_idx.get(as.rid) orelse continue;
        const p = m.peers.items[pi];
        const v: ?malha.Vinculo = if (vinc_idx.get(p.rid)) |vi| vinculos[vi] else null;
        // Sem servidor não é discável (spec 02 §7.3); e se a última discagem falhou, mostra offline.
        const discavel = p.servidor != null and (if (p.presenca) |pr| pr.discavel() else false);
        const online = v != null or (discavel and !inalc_set.contains(p.rid));
        try listas[ri].append(arena, .{
            .nome = nomes_p[pi],
            .ip = ips[pi],
            .online = online,
            .conectado = v != null,
            .ms = if (v) |x| x.rtt_ms else 0,
            .perda_pm = if (v) |x| x.perda_pm else 0,
            .jitter_ms = if (v) |x| x.jitter_ms else 0,
            .rota = if (v) |x| @tagName(x.rota) else "",
            .lan_jogo = if (v) |x| try arena.dupe(u8, x.lanJogo()) else "",
            .lan_porta = if (v) |x| x.lan_porta else 0,
            .rid = p.rid,
            .papel = nomePapel(as.papel),
            .rx = if (v) |x| x.rx_bps else 0,
            .tx = if (v) |x| x.tx_bps else 0,
            .segundos = if (v) |x| @intCast(@max(0, @divTrunc(agora_ms - x.desde_ms, 1000))) else 0,
        });
    }

    for (m.redes.items, redes, listas) |r, *out, lista| {
        // Ordena conectados (direto, depois relay) no topo, seguidos de disponíveis e offline.
        std.mem.sort(Peer, lista.items, {}, peerAntes);
        // O servidor não conta o tipo: privada é a que este computador sabe ou a que tem admin.
        var privada = m.temAdmin(r.nid);
        for (privadas) |p| {
            if (std.mem.eql(u8, p, r.nome)) {
                privada = true;
                break;
            }
        }
        var pausada = false;
        for (pausadas) |p| {
            if (std.mem.eql(u8, p, r.nome)) {
                pausada = true;
                break;
            }
        }
        out.* = .{ .nome = try arena.dupe(u8, r.nome), .peers = lista.items, .papel = nomePapel(r.papel), .privada = privada, .pausada = pausada };
    }
    return .{
        .conexao = conexao,
        .nome = try arena.dupe(u8, nome),
        .ip = if (m.vip) |v| try ip4(arena, v) else "",
        .ipv6 = if (m.companion) |cp| try ip6(arena, cp) else "",
        .redes = redes,
        .servidor_ms = servidor_ms,
    };
}

fn rankPeer(p: Peer) u8 {
    if (p.conectado) return if (std.mem.eql(u8, p.rota, "relay")) 1 else 0;
    return if (p.online) 2 else 3;
}

fn peerAntes(_: void, a: Peer, b: Peer) bool {
    const ra = rankPeer(a);
    const rb = rankPeer(b);
    if (ra != rb) return ra < rb;
    const cmp = std.ascii.orderIgnoreCase(a.nome, b.nome);
    if (cmp != .eq) return cmp == .lt;
    return a.rid < b.rid;
}

fn nomePapel(p: ?@import("controle.zig").Papel) []const u8 {
    return switch (p orelse .membro) {
        .pendente => "pendente",
        .administrador => "admin",
        else => "membro",
    };
}

fn ip4(arena: std.mem.Allocator, v: [4]u8) ![]const u8 {
    return std.fmt.allocPrint(arena, "{d}.{d}.{d}.{d}", .{ v[0], v[1], v[2], v[3] });
}

fn ip6(arena: std.mem.Allocator, b: [16]u8) ![]const u8 {
    const addr: std.Io.net.Ip6Address = .{ .bytes = b, .port = 0 };
    const s = try std.fmt.allocPrint(arena, "{f}", .{addr});
    // O formato traz "[...]:0"; fica só o endereço.
    const ini = if (std.mem.startsWith(u8, s, "[")) @as(usize, 1) else 0;
    const fim = std.mem.findScalar(u8, s, ']') orelse s.len;
    return s[ini..fim];
}

test "o estado vira JSON e volta" {
    const testing = std.testing;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const e: Estado = .{ .conexao = "online", .nome = "larper-pc", .ip = "26.43.60.77", .redes = &.{.{ .nome = "Oficina", .peers = &.{.{ .nome = "Notebook", .ip = "26.10.11.12", .online = true }} }} };
    const txt = try std.json.Stringify.valueAlloc(a, e, .{});
    const lido = try std.json.parseFromSliceLeaky(Estado, a, txt, .{ .ignore_unknown_fields = true });
    try testing.expectEqualStrings("online", lido.conexao);
    try testing.expectEqualStrings("Notebook", lido.redes[0].peers[0].nome);
    try testing.expect(lido.redes[0].peers[0].online);
    try testing.expectEqualStrings("fdfd::1a2b:3c4d", try ip6(a, @import("hex.zig").bytes("fdfd000000000000000000001a2b3c4d")));
}

test "deModelo marca inalcançáveis e sem servidor como offline e ordena conectados no topo" {
    const testing = std.testing;
    var md: anexacao.Modelo = .init(testing.allocator);
    defer md.deinit();
    const nid = [16]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const ma = md.arena.allocator();
    try md.redes.append(ma, .{ .nid = nid, .nome = "Lobby", .papel = .membro });
    try md.peers.append(ma, .{ .rid = 1, .nome = "Zeta", .vip = .{ 26, 0, 0, 1 }, .servidor = .{ 1, 2, 3, 4 }, .presenca = .online });
    try md.peers.append(ma, .{ .rid = 2, .nome = "Morto", .vip = .{ 26, 0, 0, 2 }, .servidor = .{ 1, 2, 3, 4 }, .presenca = .online });
    try md.peers.append(ma, .{ .rid = 3, .nome = "SemSrv", .vip = .{ 26, 0, 0, 3 }, .servidor = null, .presenca = .online });
    try md.peers.append(ma, .{ .rid = 4, .nome = "Relay", .vip = .{ 26, 0, 0, 4 }, .servidor = .{ 1, 2, 3, 4 }, .presenca = .online });
    try md.peers.append(ma, .{ .rid = 5, .nome = "Direto", .vip = .{ 26, 0, 0, 5 }, .servidor = .{ 1, 2, 3, 4 }, .presenca = .online });
    for ([_]u64{ 1, 2, 3, 4, 5 }) |rid| try md.associacoes.append(ma, .{ .rid = rid, .nid = nid, .papel = .membro });

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const vincs = [_]malha.Vinculo{
        .{ .rid = 4, .rtt_ms = 50, .rota = .relay, .desde_ms = 0 },
        .{ .rid = 5, .rtt_ms = 12, .rota = .udp, .desde_ms = 0 },
    };
    const inalc = [_]u64{2};
    const st = try deModelo(arena.allocator(), "online", "Eu", &md, &vincs, &inalc, 5000, 30, &.{}, &.{});
    const ps = st.redes[0].peers;
    try testing.expectEqual(@as(usize, 5), ps.len);
    try testing.expectEqualStrings("Direto", ps[0].nome);
    try testing.expect(ps[0].online and ps[0].conectado);
    try testing.expectEqualStrings("Relay", ps[1].nome);
    try testing.expect(ps[1].online and ps[1].conectado);
    try testing.expectEqualStrings("Zeta", ps[2].nome);
    try testing.expect(ps[2].online and !ps[2].conectado);
    try testing.expectEqualStrings("Morto", ps[3].nome);
    try testing.expect(!ps[3].online);
    try testing.expectEqualStrings("SemSrv", ps[4].nome);
    try testing.expect(!ps[4].online);
}

test "normalizarCaminho e dentroDe: absolutos, sem .., com a pasta como limite" {
    const testing = std.testing;
    var b: [256]u8 = undefined;
    try testing.expectEqualStrings("/home/ana/x/y.larperid", try normalizarCaminho("/home//ana/./x/y.larperid", &b, false));
    try testing.expectEqualStrings("/", try normalizarCaminho("/", &b, false));
    try testing.expectError(error.CaminhoInvalido, normalizarCaminho("relativo/x", &b, false));
    try testing.expectError(error.CaminhoInvalido, normalizarCaminho("/home/ana/../bob/x", &b, false));
    try testing.expectError(error.CaminhoInvalido, normalizarCaminho("/home/ana/x\ny", &b, false));
    try testing.expectError(error.CaminhoInvalido, normalizarCaminho("", &b, false));
    var p: [4]u8 = undefined;
    try testing.expectError(error.NameTooLong, normalizarCaminho("/abcdef", &p, false));

    try testing.expect(dentroDe("/home/ana", "/home/ana/x", false));
    try testing.expect(dentroDe("/home/ana", "/home/ana", false));
    try testing.expect(!dentroDe("/home/ana", "/home/anabela/x", false));
    try testing.expect(!dentroDe("/home/ana", "/home", false));
    try testing.expect(dentroDe("/", "/etc/passwd", false));

    // Windows: unidade em maiúscula, barras unificadas, caixa ignorada no ASCII.
    try testing.expectEqualStrings("C:\\Users\\Ana\\b.txt", try normalizarCaminho("c:/Users\\Ana//b.txt", &b, true));
    try testing.expect(dentroDe("C:\\Users\\Ana", "C:\\USERS\\ana\\b.txt", true));
    try testing.expect(!dentroDe("C:\\Users\\Ana", "C:\\Users\\Anabela", true));
    for ([_][]const u8{
        "\\\\servidor\\pasta\\x",  "\\\\?\\C:\\x",             "C:x",
        "C:\\Users\\Ana\\..\\Bob", "C:\\Users\\Ana\\.. \\Bob", "C:\\Users\\Ana\\x.txt:fluxo",
        "C:\\Users\\Ana\\NUL",     "C:\\Users\\Ana\\com1.txt", "C:\\Users\\Ana\\x.",
        "/home/ana",
    }) |c| try testing.expectError(error.CaminhoInvalido, normalizarCaminho(c, &b, true));
}

test "confinarCaminho recusa o que sai da pasta, inclusive por link" {
    const testing = std.testing;
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var rb: [max_caminho]u8 = undefined;
    const n = try tmp.dir.realPath(io, &rb);
    const raiz = rb[0..n];
    var hb: [max_caminho]u8 = undefined;
    const home = try std.fmt.bufPrint(&hb, "{s}/home", .{raiz});
    try tmp.dir.createDirPath(io, "home/docs");
    try tmp.dir.createDirPath(io, "fora");
    try tmp.dir.symLink(io, "../fora", "home/escape", .{ .is_directory = true });
    try tmp.dir.symLink(io, "../fora/x", "home/link.txt", .{});

    var ob: [max_caminho]u8 = undefined;
    var cb: [max_caminho]u8 = undefined;
    const ok = try std.fmt.bufPrint(&cb, "{s}/docs/novo/backup.larperid", .{home});
    try testing.expectEqualStrings(ok, try confinarCaminho(io, home, ok, &ob));
    for ([_][]const u8{ "/escape/x.txt", "/link.txt", "/../fora/x", "" }) |sufixo| {
        const c = try std.fmt.bufPrint(&cb, "{s}{s}", .{ home, sufixo });
        try testing.expect(std.meta.isError(confinarCaminho(io, home, c, &ob)));
    }
    const fora = try std.fmt.bufPrint(&cb, "{s}/fora/x", .{raiz});
    try testing.expectError(error.ForaDaPasta, confinarCaminho(io, home, fora, &ob));
    try testing.expectError(error.CaminhoInvalido, confinarCaminho(io, home, "docs/x", &ob));
}

test "portasValidas aceita a lista do escudo e recusa o resto" {
    const testing = std.testing;
    try testing.expect(portasValidas("25565"));
    try testing.expect(portasValidas("25565, 7777,27015"));
    try testing.expect(portasValidas(""));
    try testing.expect(!portasValidas("25565\nweb=1"));
    try testing.expect(!portasValidas("0"));
    try testing.expect(!portasValidas("65536"));
    try testing.expect(!portasValidas("80;443"));
    try testing.expect(!portasValidas("1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17"));
}

test "textoSeguro recusa quebras de linha, tabs e UTF-8 inválido" {
    const testing = std.testing;
    try testing.expect(textoSeguro("Oficina do João", 96));
    try testing.expect(!textoSeguro("a\tb", 96));
    try testing.expect(!textoSeguro("a\nb", 96));
    try testing.expect(!textoSeguro("a\rb", 96));
    try testing.expect(!textoSeguro("\xff\xfe", 96));
    try testing.expect(!textoSeguro("", 96));
    try testing.expect(!textoSeguro("abcdef", 5));
}

test "nomePerfil separa identidades pelo RID e ridDoPerfil volta" {
    const testing = std.testing;
    var a: [max_perfil]u8 = undefined;
    var b: [max_perfil]u8 = undefined;
    try testing.expectEqualStrings("Joao-123", nomePerfil("Joao", 123, &a));
    // Nomes que viravam o mesmo arquivo agora diferem pelo RID.
    try testing.expectEqualStrings("a_b-1", nomePerfil("a b", 1, &a));
    try testing.expectEqualStrings("a_b-2", nomePerfil("a_b", 2, &b));
    try testing.expectEqualStrings("Jo_o-7", nomePerfil("João", 7, &a));
    try testing.expectEqualStrings("id-9", nomePerfil("ÇÃÕ", 9, &a));
    try testing.expectEqualStrings("id-18446744073709551615", nomePerfil("", std.math.maxInt(u64), &a));
    const xs: [80]u8 = @splat('x');
    const longo = nomePerfil(&xs, std.math.maxInt(u64), &a);
    try testing.expect(longo.len <= max_perfil);
    try testing.expectEqual(@as(?u64, std.math.maxInt(u64)), ridDoPerfil(longo));
    try testing.expectEqual(@as(?u64, 123), ridDoPerfil("Joao-123"));
    try testing.expectEqual(@as(?u64, 5), ridDoPerfil("a-b-5"));
    try testing.expectEqual(@as(?u64, null), ridDoPerfil("Joao"));
    try testing.expectEqual(@as(?u64, null), ridDoPerfil("-5"));
    try testing.expectEqual(@as(?u64, null), ridDoPerfil("x-0"));
    try testing.expectEqual(@as(?u64, null), ridDoPerfil("../x-5"));
    try testing.expectEqual(@as(?u64, null), ridDoPerfil("x-5\n"));
}
