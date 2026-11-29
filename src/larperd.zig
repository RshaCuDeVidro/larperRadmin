//! larperd: o motor do larperRadmin. O daemon conversa com a janela pelo socket local
//! (`servico`); os demais subcomandos servem para registrar e inspecionar o estado à mão.
//!
//!   larperd sonda     [--host IP] [--porta N]
//!       Só o handshake: o bloco RSA de registro e o SH com um seletor, e fecha sem mandar o
//!       Login. Prova que o servidor aceita este cliente, sem registrar nada.
//!   larperd registrar --nome NOME [--host IP] [--porta N] [--dados PASTA]
//!       Registra este dispositivo e guarda a identidade em PASTA/identidade.txt.
//!   larperd servico   [--dados PASTA]
//!       O daemon: mantém a sessão de anexação de pé (reconectando com espera) e manda o
//!       estado à janela pelo socket local.
//!   larperd entrar    --rede NOME [--senha SENHA] [--dados PASTA]
//!       Entra numa rede (privada, com a senha) e sai.
//!   larperd conectar  [--dados PASTA]
//!       Abre a sessão de anexação com a identidade guardada, fica online (heartbeat a cada
//!       10 s) e mostra as redes e os peers sempre que mudam. Ctrl+C sai.
//!
//! O `servico` sai com `codigo_reiniciar` quando troca de identidade: quem o supervisiona (a
//! unidade do systemd, o laço da tarefa agendada do Windows) o sobe de novo. Sai com
//! `codigo_ja_rodando` quando outro daemon já atende, e aí não deve ser reiniciado.
//!
//! Sem --host, o servidor de bootstrap do serviço oficial. Sem --dados, a pasta de
//! configuração do usuário (~/.config/larperradmin, %APPDATA%\larperradmin).
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const larper = @import("larper");
const sessao = larper.sessao;
const cliente = larper.cliente;
const controle = larper.controle;
const rsa = larper.rsa;
const relay = larper.relay;

const host_oficial = "148.113.190.78";
/// A versão que aparece no "Sobre" e na checagem de atualização.
const versao_local = "0.1.1";
const url_ultima_versao = "https://api.github.com/repos/RshaCuDeVidro/larperRadmin/releases/latest";
/// O nome da interface virtual (no Linux, `%d` vira o primeiro número livre).
const nome_interface = if (builtin.os.tag == .windows) "larperRadmin" else "larper%d";
const porta_padrao = 17301;
const prazo_s = 20;
/// A saída do `servico` que pede para ser subido de novo (a troca de identidade).
const codigo_reiniciar: u8 = 75;
/// A saída do `servico` quando outro daemon já atende: reiniciar não adianta.
const codigo_ja_rodando: u8 = 76;

const Opcoes = struct {
    host: []const u8 = host_oficial,
    porta: u16 = porta_padrao,
    nome: ?[]const u8 = null,
    dados: ?[]const u8 = null,
    rede: ?[]const u8 = null,
    senha: ?[]const u8 = null,
    rid: u64 = 0,
    arquivo: ?[]const u8 = null,
    segundos: u32 = 0,
};

/// O que um comando recebe: a saída, os buffers dos registros e as opções.
const Ctx = struct {
    io: Io,
    gpa: std.mem.Allocator,
    out: *Io.Writer,
    rx: []u8,
    tx: []u8,
    op: Opcoes,
    dados: []const u8,
    env: *const std.process.Environ.Map = undefined,
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    var ob: [4096]u8 = undefined;
    var fw = Io.File.stdout().writer(io, &ob);
    const out = &fw.interface;
    defer out.flush() catch {};

    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 2) return uso(out);
    var op: Opcoes = .{};
    var i: usize = 2;
    while (i < args.len) : (i += 2) {
        const k = args[i];
        const v = if (i + 1 < args.len) args[i + 1] else return uso(out);
        if (std.mem.eql(u8, k, "--host")) op.host = v else if (std.mem.eql(u8, k, "--porta")) {
            op.porta = std.fmt.parseInt(u16, v, 10) catch return uso(out);
        } else if (std.mem.eql(u8, k, "--nome")) op.nome = v else if (std.mem.eql(u8, k, "--dados")) op.dados = v else if (std.mem.eql(u8, k, "--rede")) op.rede = v else if (std.mem.eql(u8, k, "--senha")) op.senha = v else if (std.mem.eql(u8, k, "--arquivo")) op.arquivo = v else if (std.mem.eql(u8, k, "--rid")) op.rid = std.fmt.parseInt(u64, v, 10) catch return uso(out) else if (std.mem.eql(u8, k, "--segundos")) op.segundos = std.fmt.parseInt(u32, v, 10) catch return uso(out) else return uso(out);
    }

    // Os registros da sessão estabelecida chegam a 4 MiB.
    const rx = try init.gpa.alloc(u8, larper.channel.max_frame);
    defer init.gpa.free(rx);
    const tx = try init.gpa.alloc(u8, larper.channel.max_frame);
    defer init.gpa.free(tx);
    var ctx: Ctx = .{ .io = io, .gpa = init.gpa, .out = out, .rx = rx, .tx = tx, .op = op, .dados = op.dados orelse pastaDados(arena, init.environ_map) };

    const cmd = args[1];
    const f: *const fn (*Ctx) anyerror!void = if (std.mem.eql(u8, cmd, "sonda"))
        sonda
    else if (std.mem.eql(u8, cmd, "registrar"))
        registrar
    else if (std.mem.eql(u8, cmd, "conectar"))
        conectar
    else if (std.mem.eql(u8, cmd, "servico"))
        servico
    else if (std.mem.eql(u8, cmd, "entrar"))
        entrar
    else if (std.mem.eql(u8, cmd, "listar"))
        listar
    else if (std.mem.eql(u8, cmd, "sair"))
        sairPelaJanela
    else if (std.mem.eql(u8, cmd, "criar"))
        criarPelaJanela
    else if (std.mem.eql(u8, cmd, "expulsar"))
        expulsarPelaJanela
    else if (std.mem.eql(u8, cmd, "admin"))
        adminPelaJanela
    else if (std.mem.eql(u8, cmd, "membro"))
        membroPelaJanela
    else if (std.mem.eql(u8, cmd, "excluir"))
        excluirPelaJanela
    else if (std.mem.eql(u8, cmd, "permitir"))
        permitirPelaJanela
    else if (std.mem.eql(u8, cmd, "proibir"))
        proibirPelaJanela
    else if (std.mem.eql(u8, cmd, "liberar"))
        liberarPelaJanela
    else if (std.mem.eql(u8, cmd, "exportar-identidade"))
        exportarIdentidade
    else if (std.mem.eql(u8, cmd, "importar-identidade"))
        importarIdentidade
    else if (std.mem.eql(u8, cmd, "verificar-atualizacao"))
        verificarAtualizacao
    else if (std.mem.eql(u8, cmd, "testar-relay"))
        testarRelayCli
    else
        return uso(out);
    // O `conectar`, o `servico` e o `testar-relay` têm seus próprios prazos.
    ctx.env = init.environ_map;
    const r = if (f == &conectar or f == &servico or f == &testarRelayCli) f(&ctx) else comPrazo(&ctx, f);
    r catch |e| {
        try out.print("\nfalhou: {s}\n  {s}\n", .{ @errorName(e), explicar(e) });
        try out.flush();
        std.process.exit(if (e == error.JaRodando) codigo_ja_rodando else 1);
    };
}

fn uso(out: *Io.Writer) !void {
    try out.writeAll(
        \\uso:
        \\  larperd sonda     [--host IP] [--porta N]
        \\  larperd registrar --nome NOME [--host IP] [--porta N] [--dados PASTA]
        \\  larperd conectar  [--dados PASTA]
        \\  larperd servico   [--dados PASTA]
        \\  larperd entrar    --rede NOME [--senha SENHA] [--dados PASTA]
        \\  larperd listar    [--dados PASTA]
        \\  larperd sair      --rede NOME [--dados PASTA]
        \\  larperd criar     --rede NOME [--senha SENHA] [--dados PASTA]
        \\  larperd expulsar  --rede NOME --rid N [--dados PASTA]
        \\  larperd admin     --rede NOME --rid N [--dados PASTA]
        \\  larperd membro    --rede NOME --rid N [--dados PASTA]
        \\  larperd excluir   --rede NOME [--dados PASTA]
        \\  larperd permitir  --rede NOME (--rid N | --nome PEER) [--segundos N] [--dados PASTA]
        \\  larperd proibir   --rede NOME (--rid N | --nome PEER) [--dados PASTA]
        \\  larperd liberar   --rede NOME [--dados PASTA]
        \\  larperd exportar-identidade --arquivo ARQ --senha SENHA [--dados PASTA]
        \\  larperd importar-identidade --arquivo ARQ --senha SENHA [--dados PASTA]
        \\  larperd testar-relay [--host IP] [--dados PASTA]
        \\  larperd verificar-atualizacao
        \\
        \\os comandos de daemon (listar, sair, criar, expulsar, admin, membro, excluir,
        \\permitir, proibir, liberar) falam com o `larperd servico` que já está rodando.
        \\permitir e proibir valem pelo RID; com --nome, o daemon procura quem tem esse nome
        \\na rede agora. No testar-relay, --host é o servidor onde as sondas se registram.
    );
}

/// Roda o comando com um prazo: se o servidor parar de responder, desiste em vez de travar.
fn comPrazo(ctx: *Ctx, f: *const fn (*Ctx) anyerror!void) anyerror!void {
    const Corrida = union(enum) { feito: anyerror!void, prazo: Io.Cancelable!void };
    var fila: [2]Corrida = undefined;
    var sel: Io.Select(Corrida) = .init(ctx.io, &fila);
    try sel.concurrent(.feito, chamar, .{ f, ctx });
    try sel.concurrent(.prazo, dormir, .{ctx.io});
    const r = try sel.await();
    sel.cancelDiscard();
    return switch (r) {
        .feito => |x| x,
        .prazo => error.Timeout,
    };
}

fn chamar(f: *const fn (*Ctx) anyerror!void, ctx: *Ctx) anyerror!void {
    return f(ctx);
}

fn dormir(io: Io) Io.Cancelable!void {
    return io.sleep(.fromSeconds(prazo_s), .awake);
}

fn explicar(e: anyerror) []const u8 {
    return switch (e) {
        error.Timeout => "o servidor não respondeu dentro do prazo",
        error.ConnectionRefused => "a porta está fechada nesse endereço",
        error.NetworkUnreachable, error.HostUnreachable => "sem rota até o servidor",
        error.EndOfStream => "o servidor fechou a conexão no meio do handshake (recusou o bloco RSA ou o SH)",
        error.BadEcho => "o servidor não devolveu o marcador 03 00 00 00 depois do bloco RSA",
        error.BadGroup => "o SH-2 trouxe um grupo diferente do esperado",
        error.BadPublic => "o servidor mandou um B inválido no SH-4",
        error.BadProof => "a prova do servidor (M2) não confere: a senha ou a derivação não batem",
        error.Malformed => "uma mensagem do SH veio fora do formato",
        error.BadTrailer, error.BadPadding, error.BadLength => "um registro cifrado não passou na verificação",
        error.FileNotFound => "não há identidade guardada: rode `larperd registrar` antes",
        error.Formato => "o arquivo de identidade está corrompido",
        error.DaemonParado => "o `larperd servico` não está rodando",
        error.FaltaRede => "falta --rede NOME",
        error.FaltaRid => "falta --rid N",
        error.FaltaArquivo => "falta --arquivo CAMINHO",
        error.FaltaNome => "falta --nome PEER (ou --rid N)",
        error.FaltaSenha => "falta --senha SENHA",
        error.SenhaCurta => "a senha precisa de pelo menos 8 caracteres",
        error.ArquivoNaoExiste => "o arquivo indicado não existe",
        error.SemIdentidade => "não há identidade guardada para exportar",
        error.SenhaErrada => "a senha não abre este arquivo (ou ele foi adulterado)",
        error.SemRelease => "ainda não há release publicado no GitHub",
        error.Recusado => "o daemon recusou o comando (veja a mensagem acima)",
        error.JaRodando => "outro larperd já atende neste usuário",
        error.PastaInsegura => "a pasta do socket não é deste usuário (ou é um link); apague-a ou defina XDG_RUNTIME_DIR",
        error.TesteEmAndamento => "já tem um teste de relay rodando (pela janela ou por outro terminal)",
        error.CriacaoRecusada => "o servidor recusou criar a sala de teste",
        error.EntradaRecusada => "a segunda sonda não entrou na sala de teste",
        error.SemResposta => "o servidor não respondeu a tempo",
        error.SemCaminhoRelay => "o canal pelo relay não abriu",
        error.SemRespostaPing => "nenhum ping voltou pelo relay",
        else => "",
    };
}

/// A pasta de configuração do usuário.
/// Prefixo UTF-8 inteiro de `s`; o JSON e o parser da janela não aceitam nome cortado no
/// meio de um caractere (o servidor às vezes trunca nomes públicos).
fn textoValido(s: []const u8) []const u8 {
    var i: usize = 0;
    while (i < s.len) {
        const n: usize = std.unicode.utf8ByteSequenceLength(s[i]) catch return s[0..i];
        if (i + n > s.len or !std.unicode.utf8ValidateSlice(s[i..][0..n])) return s[0..i];
        i += n;
    }
    return s;
}

fn nomeBusca(gpa: std.mem.Allocator, s: []const u8) ![]const u8 {
    const t = textoValido(s);
    if (std.unicode.utf8ValidateSlice(t)) return t;
    // Último recurso: se ainda veio byte inválido, fica só o ASCII imprimível. É melhor um
    // nome feio do que um estado JSON que a janela não consegue ler.
    const out = try gpa.alloc(u8, t.len);
    var n: usize = 0;
    for (t) |ch| if (ch >= 0x20 and ch < 0x7f) {
        out[n] = ch;
        n += 1;
    };
    return out[0..n];
}

fn permissaoPrivada() Io.File.Permissions {
    return if (builtin.os.tag == .windows) .default_file else .fromMode(0o600);
}

fn pastaDados(arena: std.mem.Allocator, env: *const std.process.Environ.Map) []const u8 {
    if (builtin.os.tag == .windows) {
        if (env.get("APPDATA")) |a| return std.fs.path.join(arena, &.{ a, "larperradmin" }) catch "larperradmin";
    } else {
        if (env.get("XDG_CONFIG_HOME")) |x| return std.fs.path.join(arena, &.{ x, "larperradmin" }) catch "larperradmin";
        if (env.get("HOME")) |h| return std.fs.path.join(arena, &.{ h, ".config", "larperradmin" }) catch "larperradmin";
    }
    return "larperradmin";
}

fn seletorAleatorio(io: Io) u64 {
    var b: [2]u8 = undefined;
    io.random(&b);
    return std.mem.readInt(u16, &b, .little) % controle.max_seletor + 1;
}

/// Uma conexão TCP com os buffers do leitor e do escritor.
const Conexao = struct {
    stream: Io.net.Stream,
    rb: [16384]u8 = undefined,
    wb: [16384]u8 = undefined,
    sr: Io.net.Stream.Reader = undefined,
    sw: Io.net.Stream.Writer = undefined,

    fn abrir(c: *Conexao, io: Io, ip: Io.net.IpAddress) !void {
        c.stream = try ip.connect(io, .{ .mode = .stream });
        c.sr = c.stream.reader(io, &c.rb);
        c.sw = c.stream.writer(io, &c.wb);
    }

    fn fechar(c: *Conexao, io: Io) void {
        c.stream.close(io);
    }
};

fn sonda(ctx: *Ctx) anyerror!void {
    const out = ctx.out;
    const ip = try Io.net.IpAddress.parse(ctx.op.host, ctx.op.porta);
    try out.print("conectando em {s}:{d}...\n", .{ ctx.op.host, ctx.op.porta });
    try out.flush();
    var c: Conexao = .{ .stream = undefined };
    try c.abrir(ctx.io, ip);
    defer c.fechar(ctx.io);
    const chave = rsa.PublicKey.official();
    const sorteio = sessao.Sorteio.novo(ctx.io, &chave);
    const seletor = seletorAleatorio(ctx.io);
    try out.print("TCP ok. mandando o marcador, o bloco RSA (propósito 3, chave oficial) e o SH com o seletor {d}...\n", .{seletor});
    try out.flush();
    _ = try sessao.abrirCliente(&c.sr.interface, &c.sw.interface, ctx.rx, ctx.tx, &chave, .register, seletor, "rpassword", &sorteio);
    try out.writeAll(
        \\handshake completo:
        \\  - o servidor devolveu o marcador depois do bloco RSA;
        \\  - o SH-2 trouxe o grupo de 1536 bits esperado;
        \\  - o servidor aceitou a nossa prova (M1) e a dele (M2) confere;
        \\  - o canal passou para a chave da sessão (K1).
        \\fechando sem mandar o Login: nada foi registrado.
        \\
    );
}

fn registrar(ctx: *Ctx) anyerror!void {
    const out = ctx.out;
    const nome = ctx.op.nome orelse {
        try out.writeAll("falta --nome\n");
        return error.SemNome;
    };
    const id = try ctx.gpa.create(cliente.Identidade);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(id));
        ctx.gpa.destroy(id);
    }
    try fazerRegistro(ctx.io, ctx.rx, ctx.tx, nome, try Io.net.IpAddress.parse(ctx.op.host, ctx.op.porta), id, out);
    try guardar(ctx, id);
    try out.print("registrado: RID {d}, IP {d}.{d}.{d}.{d}, servidor {d}.{d}.{d}.{d}\nidentidade guardada em {s}\n", .{
        id.rid,         id.vip[0],      id.vip[1],      id.vip[2],      id.vip[3],
        id.servidor[0], id.servidor[1], id.servidor[2], id.servidor[3], ctx.dados,
    });
}

/// Registra este computador com o nome `nome` a partir do servidor `host`, seguindo os
/// redirecionamentos (no máximo 3, spec 01 §10.2). Conta o andamento em `relato`, se houver.
/// `rx` e `tx` são os buffers dos registros desta conexão: nunca os de uma sessão viva.
fn fazerRegistro(io: Io, rx: []u8, tx: []u8, nome: []const u8, host0: Io.net.IpAddress, id: *cliente.Identidade, relato: ?*Io.Writer) !void {
    try controle.validarNome(nome);
    var host = host0;
    for (0..4) |_| {
        if (relato) |out| {
            try out.print("registrando \"{s}\" em {f}...\n", .{ nome, host });
            try out.flush();
        }
        var c: Conexao = .{ .stream = undefined };
        try c.abrir(io, host);
        defer c.fechar(io);
        const chave = rsa.PublicKey.official();
        const sorteio = sessao.Sorteio.novo(io, &chave);
        var s = try sessao.abrirCliente(&c.sr.interface, &c.sw.interface, rx, tx, &chave, .register, seletorAleatorio(io), "rpassword", &sorteio);
        switch (try cliente.registrar(&s, nome, id)) {
            .registrado => return,
            .redirecionado => |h| {
                if (relato) |out| try out.print("o servidor mandou procurar {d}.{d}.{d}.{d}\n", .{ h[0], h[1], h[2], h[3] });
                host = .{ .ip4 = .{ .bytes = h, .port = porta_padrao } };
            },
            .recusado => |m| {
                if (relato) |out| try out.print("o servidor recusou o registro (motivo {?})\n", .{m});
                return error.Recusado;
            },
        }
    }
    return error.RedirecionamentosDemais;
}

fn guardar(ctx: *Ctx, id: *const cliente.Identidade) !void {
    var buf: [16384]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    var w: Io.Writer = .fixed(&buf);
    try id.escrever(&w);
    // A credencial é segredo: só o dono lê.
    try gravarIdentidade(ctx.io, ctx.dados, w.buffered());
}

/// Grava `dados` em `caminho` de uma vez: escreve num temporário na mesma pasta e renomeia
/// por cima. Uma queda no meio deixa o arquivo antigo inteiro, nunca um pela metade, e um link
/// no lugar do arquivo é substituído, não seguido.
fn gravarAtomico(io: Io, caminho: []const u8, dados: []const u8, perm: Io.File.Permissions) !void {
    var af = try Io.Dir.cwd().createFileAtomic(io, caminho, .{ .permissions = perm, .replace = true, .make_path = true });
    defer af.deinit(io);
    try af.file.writeStreamingAll(io, dados);
    af.file.sync(io) catch {};
    try af.replace(io);
}

/// Grava `<dados>/identidade.txt` (a identidade ativa) de uma vez, só para o dono.
fn gravarIdentidade(io: Io, dados: []const u8, texto: []const u8) !void {
    var cb: [1100]u8 = undefined;
    const caminho = try std.fmt.bufPrint(&cb, "{s}/identidade.txt", .{dados});
    try gravarAtomico(io, caminho, texto, permissaoPrivada());
}

/// O RID de um texto de identidade, sem copiar a credencial.
fn ridDoTexto(texto: []const u8) ?u64 {
    var it = std.mem.splitScalar(u8, texto, '\n');
    while (it.next()) |l| {
        const linha = std.mem.trimEnd(u8, l, "\r");
        if (std.mem.startsWith(u8, linha, "rid=")) return std.fmt.parseInt(u64, linha[4..], 10) catch null;
    }
    return null;
}

/// Guarda uma identidade (`conteudo`, com este `rid`) como o perfil
/// `<dados>/identidades/<nome>-<rid>.txt` (`ipc.nomePerfil`) e devolve o nome do perfil, em
/// `out`. Nunca grava por cima de um arquivo de outro RID; um do mesmo RID só é regravado com
/// `sobrescrever`. Um arquivo ilegível no caminho fica de lado (`.ilegivel`), não some.
fn guardarPerfil(io: Io, dados: []const u8, rid: u64, nome: []const u8, conteudo: []const u8, sobrescrever: bool, out: *[larper.ipc.max_perfil]u8) ![]const u8 {
    const perfil = larper.ipc.nomePerfil(nome, rid, out);
    var cb: [1200]u8 = undefined;
    const caminho = try std.fmt.bufPrint(&cb, "{s}/identidades/{s}.txt", .{ dados, perfil });
    var vb: [16384]u8 = undefined;
    defer std.crypto.secureZero(u8, &vb);
    if (Io.Dir.cwd().readFile(io, caminho, &vb)) |velho| {
        if (std.mem.eql(u8, velho, conteudo)) return perfil;
        if (ridDoTexto(velho)) |outro| {
            if (outro != rid) return error.PerfilDeOutroRid;
            if (!sobrescrever) return perfil;
        } else {
            var lb: [1300]u8 = undefined;
            const lado = try std.fmt.bufPrint(&lb, "{s}.ilegivel", .{caminho});
            try Io.Dir.cwd().rename(caminho, Io.Dir.cwd(), lado, io);
        }
    } else |e| switch (e) {
        error.FileNotFound => {},
        else => return e,
    }
    try gravarAtomico(io, caminho, conteudo, permissaoPrivada());
    return perfil;
}

/// Lê um arquivo inteiro (até o tamanho de `buf`) sem seguir um link no último componente.
fn lerSemLink(io: Io, caminho: []const u8, buf: []u8) ![]u8 {
    var f = try Io.Dir.cwd().openFile(io, caminho, .{ .follow_symlinks = false, .allow_directory = false });
    defer f.close(io);
    var r = f.reader(io, &.{});
    const n = r.interface.readSliceShort(buf) catch return r.err.?;
    return buf[0..n];
}

fn conectar(ctx: *Ctx) anyerror!void {
    const out = ctx.out;
    const caminho = try std.fs.path.join(ctx.gpa, &.{ ctx.dados, "identidade.txt" });
    defer ctx.gpa.free(caminho);
    const texto = try Io.Dir.cwd().readFileAlloc(ctx.io, caminho, ctx.gpa, .limited(64 * 1024));
    defer {
        std.crypto.secureZero(u8, texto);
        ctx.gpa.free(texto);
    }
    const id = try ctx.gpa.create(cliente.Identidade);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(id));
        ctx.gpa.destroy(id);
    }
    id.* = try cliente.Identidade.ler(texto);

    const host: Io.net.IpAddress = .{ .ip4 = .{ .bytes = id.servidor, .port = porta_padrao } };
    try out.print("entrando como \"{s}\" (RID {d}) em {f}...\n", .{ id.nome(), id.rid, host });
    try out.flush();
    var c: Conexao = .{ .stream = undefined };
    try c.abrir(ctx.io, host);
    defer c.fechar(ctx.io);
    const chave = rsa.PublicKey.official();
    const sorteio = sessao.Sorteio.novo(ctx.io, &chave);
    var s = try sessao.abrirCliente(&c.sr.interface, &c.sw.interface, ctx.rx, ctx.tx, &chave, .attach, id.rid, id.credencial(), &sorteio);
    try cliente.entrar(&s, id.nome(), 0);
    var modelo: larper.anexacao.Modelo = .init(ctx.gpa);
    defer modelo.deinit();
    modelo.eu_rid = id.rid;
    var tela: Tela = .{ .out = out, .modelo = &modelo };
    var trava: Io.Mutex = .init;
    var a: larper.anexacao.Anexacao = .{ .io = ctx.io, .s = &s, .modelo = &modelo, .trava = &trava, .ao_mudar = mostrar, .ctx = &tela };
    switch (a.rodar()) {
        .caiu => |e| return e,
        .substituida => try out.writeAll("outra instância entrou com esta identidade; esta saiu\n"),
        .encerrada => |m| try out.print("sessão encerrada pelo servidor (motivo {?})\n", .{m}),
        .redirect => |h| try out.print("o servidor mandou usar {d}.{d}.{d}.{d}\n", .{ h[0], h[1], h[2], h[3] }),
    }
}

/// O que o `conectar` mostra a cada mudança: a saída e o modelo das redes.
const Tela = struct { out: *Io.Writer, modelo: *larper.anexacao.Modelo };

/// Chamado a cada snapshot, de dentro da sessão.
fn mostrar(p: ?*anyopaque) void {
    const t: *Tela = @ptrCast(@alignCast(p.?));
    mostrarModelo(t.out, t.modelo) catch {};
}

fn mostrarModelo(out: *Io.Writer, m: *const larper.anexacao.Modelo) !void {
    if (m.vip) |v| try out.print("\nonline como {d}.{d}.{d}.{d}\n", .{ v[0], v[1], v[2], v[3] });
    for (m.redes.items) |r| {
        try out.print("rede \"{s}\"\n", .{r.nome});
        for (m.associacoes.items) |as| {
            if (!std.mem.eql(u8, &as.nid, &r.nid) or as.rid == m.eu_rid) continue;
            for (m.peers.items) |p| if (p.rid == as.rid) {
                const on = if (p.presenca) |pr| pr.discavel() else false;
                try out.print("  {s} {s:<24} {d}.{d}.{d}.{d}\n", .{ if (on) "●" else "○", p.nome, p.vip[0], p.vip[1], p.vip[2], p.vip[3] });
            };
        }
    }
    try out.flush();
}

// --- Comandos que falam com o daemon ---------------------------------------------------------

/// Manda um comando ao `larperd servico` pelo socket local. Sem comando, só imprime o estado.
fn comandoDaemon(ctx: *Ctx, cmd: ?larper.ipc.Comando) !void {
    var arena: std.heap.ArenaAllocator = .init(ctx.gpa);
    defer arena.deinit();
    const caminho = try larper.ipc.caminho(arena.allocator(), ctx.env);
    try larper.ipc.conferirPasta(caminho);
    const ua = try Io.net.UnixAddress.init(caminho);
    const st = ua.connect(ctx.io) catch return error.DaemonParado;
    defer st.close(ctx.io);
    // Uma linha é o estado inteiro: com muitas redes, passa de 64 KiB (o mesmo da janela).
    const rb = try arena.allocator().alloc(u8, 4 << 20);
    var sr = st.reader(ctx.io, rb);
    const primeira = try sr.interface.takeDelimiterExclusive('\n');
    sr.interface.toss(1);
    const antes = try std.json.parseFromSliceLeaky(larper.ipc.Estado, arena.allocator(), primeira, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
    if (cmd == null) return imprimirEstado(ctx.out, &antes);

    var wb: [4096]u8 = undefined;
    var sw = st.writer(ctx.io, &wb);
    const texto = try std.json.Stringify.valueAlloc(arena.allocator(), cmd.?, .{});
    try sw.interface.writeAll(texto);
    try sw.interface.writeAll("\n");
    try sw.interface.flush();
    while (true) {
        const linha = try sr.interface.takeDelimiterExclusive('\n');
        sr.interface.toss(1);
        const e = try std.json.parseFromSliceLeaky(larper.ipc.Estado, arena.allocator(), linha, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
        if (e.aviso_n == antes.aviso_n) continue;
        if (e.aviso.len > 0) try ctx.out.print("{s}\n", .{e.aviso});
        try ctx.out.flush();
        if (!e.aviso_ok) return error.Recusado;
        return;
    }
}

fn imprimirEstado(out: *Io.Writer, e: *const larper.ipc.Estado) !void {
    if (e.nome.len > 0)
        try out.print("{s}  {s}  ({s})\n", .{ e.nome, e.ip, e.conexao })
    else
        try out.print("larperd: {s}\n", .{e.conexao});
    if (e.servidor_ms > 0) try out.print("servidor: {d} ms\n", .{e.servidor_ms});
    for (e.redes) |r| {
        try out.print("rede \"{s}\"{s}{s}\n", .{ r.nome, if (r.privada) " (privada)" else "", if (std.mem.eql(u8, r.papel, "admin")) " (admin)" else "" });
        for (r.peers) |p| {
            const pendente = std.mem.eql(u8, p.papel, "pendente");
            const estado = if (pendente) "pendente" else if (p.conectado) p.rota else if (p.online) "online" else "offline";
            try out.print("  {s:<24} {s:<15} {s}{s}\n", .{ p.nome, p.ip, estado, if (pendente) "  (aguardando aprovação)" else "" });
        }
    }
    try out.flush();
}

fn listar(ctx: *Ctx) !void {
    return comandoDaemon(ctx, null);
}

fn sairPelaJanela(ctx: *Ctx) !void {
    return comandoDaemon(ctx, .{ .cmd = "sair", .rede = ctx.op.rede orelse return error.FaltaRede });
}

fn criarPelaJanela(ctx: *Ctx) !void {
    return comandoDaemon(ctx, .{ .cmd = "criar", .rede = ctx.op.rede orelse return error.FaltaRede, .senha = ctx.op.senha });
}

fn expulsarPelaJanela(ctx: *Ctx) !void {
    if (ctx.op.rid == 0) return error.FaltaRid;
    return comandoDaemon(ctx, .{ .cmd = "expulsar", .rede = ctx.op.rede orelse return error.FaltaRede, .rid = ctx.op.rid });
}

fn adminPelaJanela(ctx: *Ctx) !void {
    if (ctx.op.rid == 0) return error.FaltaRid;
    return comandoDaemon(ctx, .{ .cmd = "admin", .rede = ctx.op.rede orelse return error.FaltaRede, .rid = ctx.op.rid, .valor = true });
}

fn membroPelaJanela(ctx: *Ctx) !void {
    if (ctx.op.rid == 0) return error.FaltaRid;
    return comandoDaemon(ctx, .{ .cmd = "admin", .rede = ctx.op.rede orelse return error.FaltaRede, .rid = ctx.op.rid, .valor = false });
}

fn excluirPelaJanela(ctx: *Ctx) !void {
    return comandoDaemon(ctx, .{ .cmd = "excluir", .rede = ctx.op.rede orelse return error.FaltaRede });
}

fn permitirPelaJanela(ctx: *Ctx) !void {
    if (ctx.op.rid == 0 and ctx.op.nome == null) return error.FaltaNome;
    return comandoDaemon(ctx, .{
        .cmd = "permitir",
        .rede = ctx.op.rede orelse return error.FaltaRede,
        .rid = ctx.op.rid,
        .nome = ctx.op.nome orelse "",
        .segundos = ctx.op.segundos,
    });
}

fn proibirPelaJanela(ctx: *Ctx) !void {
    if (ctx.op.rid == 0 and ctx.op.nome == null) return error.FaltaNome;
    return comandoDaemon(ctx, .{
        .cmd = "proibir",
        .rede = ctx.op.rede orelse return error.FaltaRede,
        .rid = ctx.op.rid,
        .nome = ctx.op.nome orelse "",
    });
}

fn liberarPelaJanela(ctx: *Ctx) !void {
    return comandoDaemon(ctx, .{ .cmd = "liberar", .rede = ctx.op.rede orelse return error.FaltaRede });
}

/// Pergunta ao GitHub qual é a última tag. Devolve o texto `vX.Y.Z` (quem chama libera).
fn consultarVersao(io: Io, gpa: std.mem.Allocator) ![]u8 {
    const corpo = consultarHttp(io, gpa) catch |e| switch (e) {
        error.SemRelease => return error.SemRelease,
        else => consultarCurl(io, gpa) catch return error.Http,
    };
    defer gpa.free(corpo);
    const chave = "\"tag_name\":\"";
    const i = std.mem.find(u8, corpo, chave) orelse return error.Formato;
    const resto = corpo[i + chave.len ..];
    const fim = std.mem.findScalar(u8, resto, '"') orelse return error.Formato;
    return gpa.dupe(u8, resto[0..fim]);
}

fn consultarHttp(io: Io, gpa: std.mem.Allocator) ![]u8 {
    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const r = try client.fetch(.{
        .location = .{ .url = url_ultima_versao },
        .response_writer = &aw.writer,
        .extra_headers = &.{.{ .name = "User-Agent", .value = "larperRadmin" }},
    });
    if (r.status == .not_found) return error.SemRelease;
    if (r.status != .ok) return error.Http;
    return gpa.dupe(u8, aw.writer.buffered());
}

/// Reserva: o `std.http` depende do `resolv.conf`, que em alguns sistemas não segue o
/// formato esperado. O curl (ou o PowerShell, no Windows) faz a mesma pergunta.
fn consultarCurl(io: Io, gpa: std.mem.Allocator) ![]u8 {
    const argv: []const []const u8 = if (builtin.os.tag == .windows)
        &.{ "curl.exe", "-fsSL", "--max-time", "12", "-H", "User-Agent: larperRadmin", url_ultima_versao }
    else
        &.{ "curl", "-fsSL", "--max-time", "12", "-H", "User-Agent: larperRadmin", url_ultima_versao };
    const r = try std.process.run(gpa, io, .{ .argv = argv, .create_no_window = true });
    defer gpa.free(r.stderr);
    if (r.term != .exited or r.term.exited != 0) {
        const sem_release = std.mem.find(u8, r.stderr, "404") != null;
        gpa.free(r.stdout);
        return if (sem_release) error.SemRelease else error.Http;
    }
    return r.stdout;
}

fn verificarEmSegundoPlano(d: *Daemon) Io.Cancelable!void {
    const tag = consultarVersao(d.io, d.gpa) catch |e| {
        if (e == error.SemRelease)
            d.avisar(false, "Ainda não há release publicado no GitHub", "There's no release on GitHub yet", .{})
        else
            d.avisar(false, "Não deu para verificar a atualização: {s}", "Couldn't check for updates: {s}", .{d.textoErro(e)});
        return;
    };
    defer d.gpa.free(tag);
    const remoto = if (std.mem.startsWith(u8, tag, "v")) tag[1..] else tag;
    if (std.mem.eql(u8, remoto, versao_local))
        d.avisar(true, "Você está na última versão ({s})", "You're on the latest version ({s})", .{versao_local})
    else
        d.avisar(true, "Nova versão disponível: {s} (você tem {s})", "New version available: {s} (you have {s})", .{ tag, versao_local });
}

/// Cifra a identidade guardada com uma senha. O arquivo exportado pode ir por pendrive ou
/// e-mail, mas continua sendo um segredo: quem abrir com a senha vira este computador.
fn exportarIdentidade(ctx: *Ctx) !void {
    var arena: std.heap.ArenaAllocator = .init(ctx.gpa);
    defer arena.deinit();
    const arq = ctx.op.arquivo orelse return error.FaltaArquivo;
    const senha = ctx.op.senha orelse return error.FaltaSenha;
    if (senha.len < 8) return error.SenhaCurta;
    const idpath = try std.fs.path.join(arena.allocator(), &.{ ctx.dados, "identidade.txt" });
    var buf: [larper.cofre.max_plano]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const plano = Io.Dir.cwd().readFile(ctx.io, idpath, &buf) catch |e| switch (e) {
        error.FileNotFound => return error.SemIdentidade,
        else => return e,
    };
    const cofre = try larper.cofre.cifrar(ctx.io, ctx.gpa, plano, senha);
    defer ctx.gpa.free(cofre);
    try gravarAtomico(ctx.io, arq, cofre, permissaoPrivada());
    try ctx.out.print("identidade exportada para {s}\n", .{arq});
    try ctx.out.flush();
}

/// Diz se há versão nova publicada.
fn verificarAtualizacao(ctx: *Ctx) !void {
    const tag = try consultarVersao(ctx.io, ctx.gpa);
    defer ctx.gpa.free(tag);
    const remoto = if (std.mem.startsWith(u8, tag, "v")) tag[1..] else tag;
    if (std.mem.eql(u8, remoto, versao_local))
        try ctx.out.print("última versão: {s}\n", .{versao_local})
    else
        try ctx.out.print("nova versão: {s} (esta: {s})\n", .{ tag, versao_local });
    try ctx.out.flush();
}

/// Abre o arquivo do `exportar-identidade` e troca a identidade local. As duas (a importada e
/// a anterior) ficam nos perfis de `identidades/`, e a anterior também em
/// `identidade.txt.antes`; o serviço precisa ser reiniciado para usar a nova.
fn importarIdentidade(ctx: *Ctx) !void {
    var arena: std.heap.ArenaAllocator = .init(ctx.gpa);
    defer arena.deinit();
    const arq = ctx.op.arquivo orelse return error.FaltaArquivo;
    const senha = ctx.op.senha orelse return error.FaltaSenha;
    var buf: [larper.cofre.max_plano + 4096]u8 = undefined;
    const cofre = Io.Dir.cwd().readFile(ctx.io, arq, &buf) catch |e| switch (e) {
        error.FileNotFound => return error.ArquivoNaoExiste,
        else => return e,
    };
    const plano = try larper.cofre.decifrar(ctx.io, ctx.gpa, cofre, senha);
    defer {
        std.crypto.secureZero(u8, plano);
        ctx.gpa.free(plano);
    }
    var nova = try cliente.Identidade.ler(plano);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&nova));
    var pb: [larper.ipc.max_perfil]u8 = undefined;
    _ = try guardarPerfil(ctx.io, ctx.dados, nova.rid, nova.nome(), plano, true, &pb);
    const idpath = try std.fs.path.join(arena.allocator(), &.{ ctx.dados, "identidade.txt" });
    const backup = try std.fs.path.join(arena.allocator(), &.{ ctx.dados, "identidade.txt.antes" });
    var velho: [larper.cofre.max_plano]u8 = undefined;
    defer std.crypto.secureZero(u8, &velho);
    if (Io.Dir.cwd().readFile(ctx.io, idpath, &velho)) |bytes| {
        // A anterior não se perde: vira perfil (pelo RID) e fica também no `.antes`.
        if (cliente.Identidade.ler(bytes)) |antiga| {
            _ = try guardarPerfil(ctx.io, ctx.dados, antiga.rid, antiga.nome(), bytes, false, &pb);
        } else |_| {}
        try gravarAtomico(ctx.io, backup, bytes, permissaoPrivada());
    } else |_| {}
    try gravarIdentidade(ctx.io, ctx.dados, plano);
    try ctx.out.print("identidade importada de {s}; reinicie o larperd (ou o serviço) para usar\n", .{arq});
    try ctx.out.flush();
}

// --- O daemon -------------------------------------------------------------------------------

/// Um nome de rede que este computador sabe que pede senha (ou está pausada).
const Privada = struct { buf: [96]u8 = undefined, len: u8 = 0 };
/// Um apelido local sincronizado pela janela para o DNS mágico `.larper`.
const ApelidoDns = struct { rid: u64 = 0, buf: [48]u8 = @splat(0), len: u8 = 0 };
/// Um resultado de busca já copiado para a janela.
const BuscaD = struct { nome: [96]u8 = undefined, len: u8 = 0, membros: u32 = 0 };

/// Alguém na lista de permitidos de uma rede, pelo RID (o nome fica só para mostrar). RID 0 é
/// uma entrada antiga, só com o nome: o primeiro peer com esse nome que aparecer numa rede que
/// este computador administra fica com ela (`Politica.vincularNome`).
const Permitido = struct {
    rid: u64 = 0,
    nome_buf: [64]u8 = undefined,
    nome_len: u8 = 0,
    /// Convidado: até quando vale, em ms do relógio de parede; 0 é para sempre.
    ate_ms: i64 = 0,

    fn nome(e: *const Permitido) []const u8 {
        return e.nome_buf[0..e.nome_len];
    }

    fn definirNome(e: *Permitido, s: []const u8) void {
        e.nome_len = @intCast(copiarLimpo(&e.nome_buf, s));
    }
};

/// A política de uma rede: com `ativa`, só os da lista entram (e, vazia, ninguém); os
/// convidados têm prazo.
const Politica = struct {
    rede: [96]u8 = undefined,
    rede_len: u8 = 0,
    itens: [32]Permitido = undefined,
    n: usize = 0,
    /// A lista está valendo. Sem ela, todos entram; depois que um convidado vence, ela fica
    /// valendo vazia (ninguém entra) em vez de abrir a rede para todo mundo.
    ativa: bool = false,

    fn permite(p: *const Politica, rid: u64, agora: i64) bool {
        if (!p.ativa) return true;
        for (p.itens[0..p.n]) |*e| {
            if (e.rid == rid and (e.ate_ms == 0 or agora < e.ate_ms)) return true;
        }
        return false;
    }

    /// Põe (ou atualiza) o peer `rid`; com RID 0, uma entrada só com o nome (arquivo antigo).
    /// Permanente vence convidado; um convidado de novo só estende o prazo.
    fn incluir(p: *Politica, rid: u64, nome: []const u8, ate_ms: i64) bool {
        for (p.itens[0..p.n]) |*e| {
            const mesmo = if (rid != 0) e.rid == rid else e.rid == 0 and std.mem.eql(u8, e.nome(), nome);
            if (!mesmo) continue;
            if (nome.len > 0) e.definirNome(nome);
            if (e.ate_ms != 0) e.ate_ms = if (ate_ms == 0) 0 else @max(e.ate_ms, ate_ms);
            return true;
        }
        if (p.n == p.itens.len) return false;
        p.itens[p.n] = .{ .rid = rid, .ate_ms = ate_ms };
        p.itens[p.n].definirNome(nome);
        p.n += 1;
        return true;
    }

    /// Tira o peer: pelo RID ou, sem ele, toda entrada com esse nome.
    fn remover(p: *Politica, rid: u64, nome: []const u8) void {
        var i: usize = 0;
        while (i < p.n) {
            const e = &p.itens[i];
            const sai = if (rid != 0) e.rid == rid else std.mem.eql(u8, e.nome(), nome);
            if (sai) {
                p.itens[i] = p.itens[p.n - 1];
                p.n -= 1;
            } else i += 1;
        }
    }

    /// Uma entrada antiga (sem RID) com este nome passa a ser do peer `rid`. Diz se mudou.
    fn vincularNome(p: *Politica, rid: u64, nome: []const u8) bool {
        for (p.itens[0..p.n]) |*e| if (e.rid == rid) return false;
        for (p.itens[0..p.n]) |*e| {
            if (e.rid == 0 and std.mem.eql(u8, e.nome(), nome)) {
                e.rid = rid;
                return true;
            }
        }
        return false;
    }

    /// Tira os convidados vencidos. Diz se mudou.
    fn limparVencidos(p: *Politica, agora: i64) bool {
        var mudou = false;
        var i: usize = 0;
        while (i < p.n) {
            if (p.itens[i].ate_ms != 0 and agora >= p.itens[i].ate_ms) {
                p.itens[i] = p.itens[p.n - 1];
                p.n -= 1;
                mudou = true;
            } else i += 1;
        }
        return mudou;
    }
};

/// Copia `s` para `dst` (o quanto couber, sem cortar um caractere UTF-8) trocando bytes de
/// controle por espaço. Os arquivos de estado guardam um registro por linha, com campos
/// separados por tab: um nome vindo do servidor não pode criar linhas nem campos ali.
fn copiarLimpo(dst: []u8, s: []const u8) usize {
    const t = textoValido(s[0..@min(s.len, dst.len)]);
    for (t, 0..) |ch, i| dst[i] = if (ch < 0x20 or ch == 0x7f) ' ' else ch;
    return t.len;
}

/// Um peer expulso há pouco, para a política não repetir o pedido a cada segundo.
const Expulso = struct { rid: u64 = 0, ms: i64 = 0 };
/// Um membro aprovado, para descobrir quem entrou e quem saiu entre dois snapshots.
const MembroD = struct { rid: u64 = 0, nid: [16]u8 = @splat(0) };

const max_perfis = 32;

/// O relógio de parede, para o que vai para o disco (eventos, prazos de convidados): o
/// monotônico recomeça a cada boot.
fn agoraReal(io: Io) i64 {
    return Io.Timestamp.now(io, .real).toMilliseconds();
}

/// O relógio monotônico, para intervalos dentro desta execução.
fn agoraMono(io: Io) i64 {
    return Io.Timestamp.now(io, .awake).toMilliseconds();
}

/// 2020-01-01 em ms. Um carimbo guardado antes disso veio do relógio monotônico (versões
/// antigas contavam desde o boot) e não quer dizer nada depois de um reinício.
const ms_2020: i64 = 1_577_836_800_000;
const ms_dia: i64 = 86_400_000;

fn msPlausivel(ms: i64, agora: i64, folga: i64) bool {
    return ms >= ms_2020 and ms <= agora + folga;
}

/// O estado que o daemon serve: protegido por `trava`; cada mudança aumenta `versao` e acorda
/// quem espera em `mudou`.
const Daemon = struct {
    io: Io,
    gpa: std.mem.Allocator,
    trava: Io.Mutex = .init,
    mudou: Io.Condition = .init,
    versao: u64 = 0,
    conexao: []const u8 = "conectando",
    /// O nome desta identidade, sob `trava`.
    nome: []const u8 = "",
    modelo: larper.anexacao.Modelo,
    /// A sessão online (para os comandos), sob `trava`. Quem a usa fora da trava pega emprestada
    /// com `usarSessao` (conta em `anexacao_usos`) e devolve com `soltarSessao`; a sessão que cai
    /// espera os empréstimos acabarem (`anexacao_livre`) antes de o quadro dela sumir.
    anexacao: ?*larper.anexacao.Anexacao = null,
    anexacao_usos: u32 = 0,
    anexacao_livre: Io.Condition = .init,
    aviso_buf: [256]u8 = undefined,
    aviso: []const u8 = "",
    aviso_n: u64 = 0,
    aviso_ok: bool = false,
    /// O comando a que o aviso responde (vazio num aviso espontâneo) e a rede de que ele fala,
    /// para a janela saber se é a resposta do diálogo que está esperando.
    aviso_cmd_buf: [32]u8 = undefined,
    aviso_cmd_len: usize = 0,
    aviso_rede_buf: [96]u8 = undefined,
    aviso_rede_len: usize = 0,
    /// Os canais com os peers (null sem identidade). Muda uma vez (ao ligar a identidade) e é
    /// lida por várias tarefas, por isso atômica: veja `malhaAtual`.
    malha: std.atomic.Value(?*larper.malha.Malha) = .init(null),
    /// A malha já sabe da sessão online atual.
    malha_online: bool = false,
    /// A interface virtual, depois de aberta, e como ela está para a janela: "", "ligada",
    /// "sem_permissao" ou "indisponivel".
    tap: ?larper.tap.Tap = null,
    rede_virtual: []const u8 = "",
    /// Desligado pela janela: a conexão com o servidor fica parada até o "ligar".
    desligado: bool = false,
    /// O socket da anexação atual, para o "desligar" derrubar.
    conexao_stream: ?Io.net.Stream = null,
    /// As opções guardadas em `<dados>/opcoes.txt`.
    dados: []const u8 = "",
    /// A pasta do usuário (HOME, USERPROFILE): o limite dos caminhos que a janela manda.
    pasta_usuario: []const u8 = "",
    pasta_recebidos: []const u8 = "",
    lan: bool = true,
    dscp: bool = true,
    /// Serializa ligar e desligar o DNS mágico e o painel web (sockets, tarefas e a
    /// configuração do sistema). Pega antes de `trava`, nunca com ela presa.
    config_trava: Io.Mutex = .init,
    /// O DNS mágico: a opção (`dns_magico`), o que a janela vê (`dns_ativo`, `dns_erro` e o
    /// endereço) e, sob `config_trava`, o socket, a tarefa e se o sistema foi configurado
    /// (`dns_sistema`, para desfazer).
    dns_magico: bool = false,
    dns_ativo: bool = false,
    dns_erro: []const u8 = "",
    /// Os avisos para a janela em inglês (a janela manda o idioma dela ao conectar e ao trocar).
    ingles: std.atomic.Value(bool) = .init(false),
    dns_end_buf: [48]u8 = @splat(0),
    dns_end_len: usize = 0,
    dns_sistema: bool = false,
    dns_sock: ?Io.net.Socket = null,
    dns_end: larper.dns.EnderecoAtivo = .{},
    dns_tarefa: ?Io.Future(Io.Cancelable!void) = null,
    /// O painel web: a opção guardada (`web_quer`), se está no ar (`web_ativo`), a chave de
    /// acesso (guardada com as opções, para o favorito do celular continuar valendo) e, sob
    /// `config_trava`, o painel e a tarefa.
    web_quer: bool = false,
    web_ativo: bool = false,
    web_porta: u16 = larper.web.porta_padrao,
    web_token: [larper.web.tam_token]u8 = @splat('0'),
    web_token_ok: bool = false,
    web_url_buf: [128]u8 = @splat(0),
    web_url_len: usize = 0,
    web_painel: larper.web.Painel = undefined,
    web_tarefa: ?Io.Future(Io.Cancelable!void) = null,
    escudo: bool = false,
    escudo_portas_buf: [128]u8 = blk: {
        var b: [128]u8 = @splat(0);
        @memcpy(b[0..5], "25565");
        break :blk b;
    },
    escudo_portas_len: usize = 5,
    /// Redes pausadas localmente, guardadas em `<dados>/pausadas.txt`.
    pausadas: [32]Privada = undefined,
    n_pausadas: usize = 0,
    /// Apelidos sincronizados pela janela para o DNS mágico `.larper`.
    apelidos: [128]ApelidoDns = @splat(.{}),
    n_apelidos: usize = 0,
    /// Perfis de identidade em `<dados>/identidades/<nome>-<rid>.txt` e o da identidade ativa,
    /// sob `trava`.
    perfis: [max_perfis][larper.ipc.max_perfil]u8 = undefined,
    perfis_len: [max_perfis]u8 = @splat(0),
    n_perfis: usize = 0,
    perfil_ativo_buf: [larper.ipc.max_perfil]u8 = undefined,
    perfil_ativo_len: usize = 0,
    testando_relay: bool = false,
    /// Para ligar uma identidade registrada pela janela: o contexto, a identidade, a malha (o
    /// espaço dela) e o grupo das tarefas do serviço.
    ctx: *Ctx = undefined,
    id: *cliente.Identidade = undefined,
    malha_buf: *larper.malha.Malha = undefined,
    grupo: *Io.Group = undefined,
    registrando: bool = false,
    /// Os últimos eventos, num anel (o mais novo em `ev_n - 1`), persistidos em
    /// `<dados>/eventos.txt` para a atividade sobreviver a um reinício.
    eventos: [256]EventoD = undefined,
    ev_n: usize = 0,
    /// Há eventos só na memória (a `vigiar` grava, no máximo a cada 5 s).
    eventos_sujos: bool = false,
    /// As redes que este computador sabe que pedem senha, guardadas em `<dados>/privadas.txt`.
    /// O protocolo não manda isso no snapshot: quem entrou com senha (ou criou assim) anota.
    privadas: [64]Privada = undefined,
    n_privadas: usize = 0,
    /// O resultado da última busca de redes públicas, para a janela.
    busca_itens: [256]BuscaD = undefined,
    busca_n: usize = 0,
    busca_cursor: u64 = 0,
    busca_ok: bool = false,
    busca_erro: []const u8 = "",
    busca_versao: u64 = 0,
    busca_anexar: bool = false,
    /// As listas de permitidos por rede, guardadas em `<dados>/politica.txt`.
    politicas: [16]Politica = undefined,
    n_politicas: usize = 0,
    /// Um pedido para a `vigiarPoliticas` olhar as listas agora. Os callbacks da sessão só
    /// pedem: expulsar de dentro de um deles travaria a sessão.
    politica_pedida: bool = false,
    politica_cond: Io.Condition = .init,
    expulsos: [32]Expulso = @splat(.{}),
    expulsos_n: usize = 0,
    /// Os membros aprovados no snapshot anterior (só de redes privadas), para `entrou`/`saiu`.
    membros: std.ArrayList(MembroD) = .empty,
    membros_pronto: bool = false,
    /// Redes já conhecidas, para não anunciar os membros antigos ao entrar numa rede nova.
    redes_vistas: std.AutoHashMapUnmanaged([16]u8, void) = .empty,
    /// Última gravação de `eventos.txt` (relógio monotônico), para não travar o disco em
    /// rajadas de canais.
    ultimo_gravar_ev_ms: i64 = 0,
    /// A limpeza da saída roda uma vez só; depois dela, o DNS e o painel não voltam a subir.
    limpeza_trava: Io.Mutex = .init,
    limpo: bool = false,
    saindo: std.atomic.Value(bool) = .init(false),

    const EventoD = struct {
        tipo_buf: [12]u8 = undefined,
        tipo_len: u8 = 0,
        quem_buf: [96]u8 = undefined,
        quem_len: usize = 0,
        rede_buf: [96]u8 = undefined,
        rede_len: usize = 0,
        /// Quando, em ms do relógio de parede.
        ms: i64 = 0,

        fn tipo(e: *const EventoD) []const u8 {
            return e.tipo_buf[0..e.tipo_len];
        }
    };

    fn malhaAtual(d: *Daemon) ?*larper.malha.Malha {
        return d.malha.load(.acquire);
    }

    fn evento(d: *Daemon, tipo: []const u8, quem: []const u8, rede: []const u8) void {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        d.eventoInserir(tipo, quem, rede, agoraReal(d.io));
        d.gravarEventos();
    }

    fn eventoInserir(d: *Daemon, tipo: []const u8, quem: []const u8, rede: []const u8, ms: i64) void {
        var e: EventoD = .{ .ms = ms };
        e.tipo_len = @intCast(copiarLimpo(&e.tipo_buf, tipo));
        e.quem_len = copiarLimpo(&e.quem_buf, quem);
        e.rede_len = copiarLimpo(&e.rede_buf, rede);
        d.eventos[d.ev_n % d.eventos.len] = e;
        d.ev_n += 1;
    }

    fn redeVista(d: *const Daemon, nid: [16]u8) bool {
        return d.redes_vistas.contains(nid);
    }

    fn marcarRedesVistas(d: *Daemon) void {
        for (d.modelo.redes.items) |r| d.redes_vistas.put(d.gpa, r.nid, {}) catch return;
    }

    const EventoNovo = struct {
        tipo: []const u8,
        quem: [96]u8 = undefined,
        quem_len: usize = 0,
        rede: [96]u8 = undefined,
        rede_len: usize = 0,
    };

    /// Um evento de membro com os nomes de agora (com a trava presa).
    fn eventoDeMembro(d: *Daemon, tipo: []const u8, m: MembroD) EventoNovo {
        var ev: EventoNovo = .{ .tipo = tipo };
        for (d.modelo.peers.items) |pe| if (pe.rid == m.rid) {
            ev.quem_len = @min(pe.nome.len, ev.quem.len);
            @memcpy(ev.quem[0..ev.quem_len], pe.nome[0..ev.quem_len]);
            break;
        };
        for (d.modelo.redes.items) |r| if (std.mem.eql(u8, &r.nid, &m.nid)) {
            ev.rede_len = @min(r.nome.len, ev.rede.len);
            @memcpy(ev.rede[0..ev.rede_len], r.nome[0..ev.rede_len]);
            break;
        };
        return ev;
    }

    /// Compara os membros aprovados das redes privadas (`redesPrivadas`) já conhecidas e gera
    /// `entrou`/`saiu`. Lobbies públicos e redes recém-entradas não geram enxurrada de eventos.
    /// Os conjuntos não têm limite fixo: cortar a lista faria membros "saírem" e "entrarem" à toa.
    fn registrarMembros(d: *Daemon) void {
        var eventos: [32]EventoNovo = undefined;
        var eventos_n: usize = 0;
        var novos: std.AutoHashMapUnmanaged(MembroD, void) = .empty;
        defer novos.deinit(d.gpa);
        var privadas_nids: std.AutoHashMapUnmanaged([16]u8, void) = .empty;
        defer privadas_nids.deinit(d.gpa);
        var antigos: std.AutoHashMapUnmanaged(MembroD, void) = .empty;
        defer antigos.deinit(d.gpa);
        {
            d.trava.lockUncancelable(d.io);
            defer d.trava.unlock(d.io);
            privadas_nids = d.redesPrivadas(d.gpa);
            for (d.modelo.associacoes.items) |as| {
                if (as.rid == d.modelo.eu_rid or as.papel == .pendente or !privadas_nids.contains(as.nid)) continue;
                novos.put(d.gpa, .{ .rid = as.rid, .nid = as.nid }, {}) catch return;
            }
            if (d.membros_pronto) {
                for (d.membros.items) |v| antigos.put(d.gpa, v, {}) catch return;
                var it = novos.keyIterator();
                while (it.next()) |m| {
                    // Rede em que você acabou de entrar: não anuncia quem já estava lá.
                    if (!d.redeVista(m.nid) or antigos.contains(m.*) or eventos_n == eventos.len) continue;
                    eventos[eventos_n] = d.eventoDeMembro("entrou", m.*);
                    eventos_n += 1;
                }
                for (d.membros.items) |v| {
                    if (!privadas_nids.contains(v.nid) or novos.contains(v) or eventos_n == eventos.len) continue;
                    eventos[eventos_n] = d.eventoDeMembro("saiu", v);
                    eventos_n += 1;
                }
            }
            d.marcarRedesVistas();
            d.membros.clearRetainingCapacity();
            var it = novos.keyIterator();
            while (it.next()) |m| d.membros.append(d.gpa, m.*) catch break;
            d.membros_pronto = true;
        }
        if (eventos_n > 0) {
            d.trava.lockUncancelable(d.io);
            defer d.trava.unlock(d.io);
            const agora = agoraReal(d.io);
            for (eventos[0..eventos_n]) |ev| d.eventoInserir(ev.tipo, ev.quem[0..ev.quem_len], ev.rede[0..ev.rede_len], agora);
            d.gravarEventos();
        }
    }

    /// Lê `<dados>/eventos.txt` (um por linha: ms, tipo, quem, rede, separados por tab).
    fn lerEventos(d: *Daemon) void {
        var caminho_buf: [1024]u8 = undefined;
        const caminho = std.fmt.bufPrint(&caminho_buf, "{s}/eventos.txt", .{d.dados}) catch return;
        var buf: [65536]u8 = undefined;
        const texto = Io.Dir.cwd().readFile(d.io, caminho, &buf) catch return;
        const agora = agoraReal(d.io);
        var it = std.mem.tokenizeAny(u8, texto, "\r\n");
        while (it.next()) |linha| {
            var campos = std.mem.splitScalar(u8, linha, '\t');
            const ms_txt = campos.next() orelse continue;
            const tipo = campos.next() orelse continue;
            const quem = campos.next() orelse "";
            const rede = campos.next() orelse "";
            const ms = std.fmt.parseInt(i64, ms_txt, 10) catch continue;
            // De uma versão que gravava o relógio monotônico: sem como datar, fica de fora.
            if (!msPlausivel(ms, agora, ms_dia)) continue;
            d.eventoInserir(tipo, quem, rede, ms);
        }
    }

    /// Marca os eventos para gravar, e grava já se a última gravação foi há mais de 5 s (senão,
    /// a `vigiar` grava depois). Chamado com a trava presa.
    fn gravarEventos(d: *Daemon) void {
        d.eventos_sujos = true;
        if (agoraMono(d.io) - d.ultimo_gravar_ev_ms < 5000) return;
        d.gravarEventosAgora();
    }

    /// Regrava o anel inteiro; a atividade cabe em poucos KiB. Chamado com a trava presa.
    fn gravarEventosAgora(d: *Daemon) void {
        d.ultimo_gravar_ev_ms = agoraMono(d.io);
        var buf: [65536]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        const n = @min(d.ev_n, d.eventos.len);
        for (0..n) |i| {
            const e = &d.eventos[(d.ev_n - n + i) % d.eventos.len];
            w.print("{d}\t{s}\t{s}\t{s}\n", .{ e.ms, e.tipo(), e.quem_buf[0..e.quem_len], e.rede_buf[0..e.rede_len] }) catch break;
        }
        d.gravarEstado("eventos.txt", w.buffered()) catch |e| {
            std.log.warn("não deu para gravar eventos.txt: {s}", .{@errorName(e)});
            return;
        };
        d.eventos_sujos = false;
    }

    /// Os eventos para a janela, do mais novo para o mais velho. Com a trava.
    /// Copia os textos para `arena` para permitir serializar o JSON fora da trava.
    fn eventosIpc(d: *Daemon, arena: std.mem.Allocator, agora_ms: i64) ![]larper.ipc.Evento {
        const n = @min(d.ev_n, d.eventos.len);
        const out = try arena.alloc(larper.ipc.Evento, n);
        for (out, 0..) |*o, i| {
            const e = &d.eventos[(d.ev_n - 1 - i) % d.eventos.len];
            o.* = .{
                .tipo = try arena.dupe(u8, e.tipo()),
                .quem = try arena.dupe(u8, e.quem_buf[0..e.quem_len]),
                .rede = try arena.dupe(u8, e.rede_buf[0..e.rede_len]),
                .segundos = @intCast(std.math.clamp(@divTrunc(agora_ms - e.ms, 1000), 0, std.math.maxInt(u32))),
            };
        }
        return out;
    }

    /// Grava `<dados>/<nome>` por inteiro (temporário + rename), só para o dono.
    fn gravarEstado(d: *Daemon, nome: []const u8, dados: []const u8) !void {
        var cb: [1100]u8 = undefined;
        const caminho = try std.fmt.bufPrint(&cb, "{s}/{s}", .{ d.dados, nome });
        try gravarAtomico(d.io, caminho, dados, permissaoPrivada());
    }

    /// Com a identidade em `id`: cria a malha e sobe a anexação, a malha e a interface virtual.
    fn ligarIdentidade(d: *Daemon) !void {
        d.malha_buf.* = .{
            .io = d.io,
            .gpa = d.gpa,
            .rid = d.id.rid,
            .nome = d.id.nome(),
            .credencial = d.id.credencial(),
            .chave = rsa.PublicKey.official(),
            .modelo = &d.modelo,
            .modelo_trava = &d.trava,
            .ao_mudar = aoMalha,
            .ao_evento = aoEvento,
            .ao_transferencia = aoTransferencia,
            // No Windows, a std do Zig 0.17 ainda falha no UDP (envio e connect) e num `accept`
            // fechado por fora: os caminhos diretos ficam desligados e tudo vai pelo relay, que
            // passa nos testes lá.
            .so_relay = builtin.os.tag == .windows,
            .pasta_recebidos = d.pasta_recebidos,
            .ctx = d,
        };
        d.malha.store(d.malha_buf, .release);
        {
            d.trava.lockUncancelable(d.io);
            defer d.trava.unlock(d.io);
            d.nome = d.id.nome();
            d.aplicarEscudoNaMalha();
            d.malha_buf.definirDscp(d.dscp);
        }
        d.sincronizarPausadasNaMalha();
        d.sincronizarPrivadasNaMalha();
        try d.grupo.concurrent(d.io, manterAnexacao, .{ d, d.ctx, d.id });
        try d.grupo.concurrent(d.io, larper.malha.Malha.rodar, .{d.malha_buf});
        try d.grupo.concurrent(d.io, redeVirtual, .{d});
        try d.grupo.concurrent(d.io, vigiarPoliticas, .{d});
    }

    /// Pega a sessão online emprestada (ou null, sem sessão). Quem pega devolve com
    /// `soltarSessao`; até lá, a sessão que cai espera.
    fn usarSessao(d: *Daemon) ?*larper.anexacao.Anexacao {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        const a = d.anexacao orelse return null;
        d.anexacao_usos += 1;
        return a;
    }

    fn soltarSessao(d: *Daemon) void {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        d.anexacao_usos -= 1;
        if (d.anexacao_usos == 0) d.anexacao_livre.broadcast(d.io);
    }

    fn escudoPortas(d: *const Daemon) []const u8 {
        return d.escudo_portas_buf[0..d.escudo_portas_len];
    }

    fn parsePortas(texto: []const u8, out: *[16]u16) []const u16 {
        var n: usize = 0;
        var it = std.mem.tokenizeAny(u8, texto, ", ;|\t\r\n");
        while (it.next()) |tok| {
            if (n == out.len) break;
            const p = std.fmt.parseInt(u16, tok, 10) catch continue;
            if (p == 0) continue;
            out[n] = p;
            n += 1;
        }
        return out[0..n];
    }

    fn aplicarEscudoNaMalha(d: *Daemon) void {
        const m = d.malhaAtual() orelse return;
        var pbuf: [16]u16 = undefined;
        const ps = parsePortas(d.escudoPortas(), &pbuf);
        m.configurarEscudo(d.escudo, ps);
    }

    fn lerOpcoes(d: *Daemon) void {
        var caminho_buf: [1024]u8 = undefined;
        const caminho = std.fmt.bufPrint(&caminho_buf, "{s}/opcoes.txt", .{d.dados}) catch return;
        var buf: [4096]u8 = undefined;
        const texto = Io.Dir.cwd().readFile(d.io, caminho, &buf) catch return;
        var it = std.mem.tokenizeAny(u8, texto, "\r\n");
        while (it.next()) |linha| {
            const eq = std.mem.findScalar(u8, linha, '=') orelse continue;
            const k = std.mem.trim(u8, linha[0..eq], " ");
            const v = std.mem.trim(u8, linha[eq + 1 ..], " ");
            if (std.mem.eql(u8, k, "lan")) {
                d.lan = !std.mem.eql(u8, v, "0");
            } else if (std.mem.eql(u8, k, "dscp")) {
                d.dscp = !std.mem.eql(u8, v, "0");
            } else if (std.mem.eql(u8, k, "dns")) {
                d.dns_magico = std.mem.eql(u8, v, "1");
            } else if (std.mem.eql(u8, k, "web")) {
                d.web_quer = std.mem.eql(u8, v, "1");
            } else if (std.mem.eql(u8, k, "web_token")) {
                if (larper.web.tokenValido(v)) {
                    @memcpy(&d.web_token, v[0..larper.web.tam_token]);
                    d.web_token_ok = true;
                }
            } else if (std.mem.eql(u8, k, "escudo")) {
                d.escudo = std.mem.eql(u8, v, "1");
            } else if (std.mem.eql(u8, k, "escudo_portas")) {
                if (!larper.ipc.portasValidas(v)) continue;
                @memcpy(d.escudo_portas_buf[0..v.len], v);
                d.escudo_portas_len = v.len;
            }
        }
    }

    fn gravarOpcoes(d: *Daemon) !void {
        var buf: [512]u8 = undefined;
        const texto = blk: {
            d.trava.lockUncancelable(d.io);
            defer d.trava.unlock(d.io);
            const token: []const u8 = if (d.web_token_ok) &d.web_token else "";
            break :blk try std.fmt.bufPrint(&buf, "lan={d}\ndscp={d}\ndns={d}\nweb={d}\nweb_token={s}\nescudo={d}\nescudo_portas={s}\n", .{ @intFromBool(d.lan), @intFromBool(d.dscp), @intFromBool(d.dns_magico), @intFromBool(d.web_quer), token, @intFromBool(d.escudo), d.escudoPortas() });
        };
        try d.gravarEstado("opcoes.txt", texto);
    }

    fn lerPausadas(d: *Daemon) void {
        var caminho_buf: [1024]u8 = undefined;
        const caminho = std.fmt.bufPrint(&caminho_buf, "{s}/pausadas.txt", .{d.dados}) catch return;
        var buf: [4096]u8 = undefined;
        const texto = Io.Dir.cwd().readFile(d.io, caminho, &buf) catch return;
        var it = std.mem.tokenizeAny(u8, texto, "\r\n");
        while (it.next()) |linha| d.definirPausadaInterno(std.mem.trim(u8, linha, " \t"), true, false);
    }

    fn gravarPausadas(d: *Daemon) void {
        var buf: [4096]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        for (d.pausadas[0..d.n_pausadas]) |p| w.print("{s}\n", .{p.buf[0..p.len]}) catch return;
        d.gravarEstado("pausadas.txt", w.buffered()) catch |e| std.log.warn("não deu para gravar pausadas.txt: {s}", .{@errorName(e)});
    }

    fn definirPausadaInterno(d: *Daemon, nome: []const u8, pausar: bool, gravar: bool) void {
        if (!larper.ipc.textoSeguro(nome, 96)) return;
        if (pausar) {
            for (d.pausadas[0..d.n_pausadas]) |p| if (std.mem.eql(u8, p.buf[0..p.len], nome)) return;
            if (d.n_pausadas == d.pausadas.len) return;
            var p: Privada = .{ .len = @intCast(nome.len) };
            @memcpy(p.buf[0..nome.len], nome);
            d.pausadas[d.n_pausadas] = p;
            d.n_pausadas += 1;
        } else {
            var i: usize = 0;
            while (i < d.n_pausadas) : (i += 1) {
                const p = d.pausadas[i];
                if (std.mem.eql(u8, p.buf[0..p.len], nome)) {
                    d.pausadas[i] = d.pausadas[d.n_pausadas - 1];
                    d.n_pausadas -= 1;
                    break;
                }
            }
        }
        if (gravar) d.gravarPausadas();
    }

    fn pausadasSlice(d: *Daemon, out: *[32][]const u8) []const []const u8 {
        // Pelo endereço: com `|p|` seria a cópia do laço, e o texto apontaria para ela.
        for (d.pausadas[0..d.n_pausadas], 0..) |*p, i| out[i] = p.buf[0..p.len];
        return out[0..d.n_pausadas];
    }

    fn sincronizarPausadasNaMalha(d: *Daemon) void {
        const m = d.malhaAtual() orelse return;
        var nids: [32][16]u8 = undefined;
        var n: usize = 0;
        {
            d.trava.lockUncancelable(d.io);
            defer d.trava.unlock(d.io);
            for (d.modelo.redes.items) |r| {
                if (n == nids.len) break;
                for (d.pausadas[0..d.n_pausadas]) |p| {
                    if (std.mem.eql(u8, p.buf[0..p.len], r.nome)) {
                        nids[n] = r.nid;
                        n += 1;
                        break;
                    }
                }
            }
        }
        m.definirPausadas(nids[0..n]);
    }

    fn atualizarApelidoDns(d: *Daemon, rid: u64, nome: []const u8) void {
        if (rid == 0) return;
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        const limpo = std.mem.trim(u8, nome, " \t\r\n");
        for (d.apelidos[0..d.n_apelidos]) |*a| if (a.rid == rid) {
            const n = @min(limpo.len, a.buf.len);
            @memcpy(a.buf[0..n], limpo[0..n]);
            a.len = @intCast(n);
            return;
        };
        if (limpo.len == 0 or d.n_apelidos == d.apelidos.len) return;
        var novo: ApelidoDns = .{ .rid = rid };
        const n = @min(limpo.len, novo.buf.len);
        @memcpy(novo.buf[0..n], limpo[0..n]);
        novo.len = @intCast(n);
        d.apelidos[d.n_apelidos] = novo;
        d.n_apelidos += 1;
    }

    /// O nome da interface virtual (vazio sem ela), copiado em `buf`. Com a trava presa.
    fn nomeInterface(d: *Daemon, buf: *[64]u8) []const u8 {
        const t = if (d.tap) |*t| t.nome() else return "";
        const n = @min(t.len, buf.len);
        @memcpy(buf[0..n], t[0..n]);
        return buf[0..n];
    }

    /// Liga ou desliga o DNS mágico conforme `dns_magico`. Pode rodar de novo a qualquer momento
    /// (quando a interface virtual sobe, por exemplo): o que já está de pé fica. Devolve o
    /// motivo, se o sistema não aceitou.
    fn aplicarDns(d: *Daemon) ?larper.dns.Falha {
        d.config_trava.lockUncancelable(d.io);
        defer d.config_trava.unlock(d.io);
        if (d.saindo.load(.acquire)) return null;
        var nb: [64]u8 = undefined;
        d.trava.lockUncancelable(d.io);
        const quer = d.dns_magico;
        const iface = d.nomeInterface(&nb);
        d.trava.unlock(d.io);
        if (!quer) {
            d.desligarDns(iface);
            return null;
        }
        if (d.dns_sock == null) {
            const ab = larper.dns.abrirSocket(d.io) catch |e| {
                std.log.warn("DNS mágico não abriu: {s}", .{@errorName(e)});
                d.marcarDns(false, null, .porta);
                return .porta;
            };
            d.dns_sock = ab.sock;
            d.dns_end = ab.end;
            d.dns_tarefa = d.io.concurrent(larper.dns.servir, .{ d.io, &d.dns_sock.?, d, tabelaDns }) catch |e| {
                std.log.warn("DNS mágico sem tarefa: {s}", .{@errorName(e)});
                d.dns_sock.?.close(d.io);
                d.dns_sock = null;
                d.marcarDns(false, null, .porta);
                return .porta;
            };
        }
        const erro = larper.dns.configurarSistema(d.io, d.gpa, iface, d.dns_end);
        if (erro == null) d.dns_sistema = true;
        d.marcarDns(erro == null, d.dns_end, erro);
        return erro;
    }

    /// Com `config_trava` presa: para o servidor e desfaz a configuração do sistema (no
    /// Windows, sempre: pode ter sobrado uma regra NRPT de uma execução que não saiu direito).
    fn desligarDns(d: *Daemon, iface: []const u8) void {
        if (d.dns_tarefa) |*t| {
            t.cancel(d.io) catch {};
            d.dns_tarefa = null;
        }
        if (d.dns_sock) |s| {
            s.close(d.io);
            d.dns_sock = null;
        }
        if (d.dns_sistema or builtin.os.tag == .windows) larper.dns.limparSistema(d.io, d.gpa, iface);
        d.dns_sistema = false;
        d.marcarDns(false, null, null);
    }

    /// O que a janela vê do DNS; `erro` vai como o nome do código (`dns.Falha`), que ela traduz.
    fn marcarDns(d: *Daemon, ativo: bool, end: ?larper.dns.EnderecoAtivo, erro: ?larper.dns.Falha) void {
        d.trava.lockUncancelable(d.io);
        d.dns_ativo = ativo;
        d.dns_erro = if (erro) |f| @tagName(f) else "";
        d.dns_end_len = 0;
        if (end) |e| {
            const txt = std.fmt.bufPrint(&d.dns_end_buf, "{d}.{d}.{d}.{d}:{d}", .{ e.ip[0], e.ip[1], e.ip[2], e.ip[3], e.porta }) catch "";
            d.dns_end_len = txt.len;
        }
        d.versao += 1;
        d.trava.unlock(d.io);
        d.mudou.broadcast(d.io);
    }

    /// Liga ou desliga o painel web conforme `web_quer`. Devolve o erro, se não subiu.
    fn aplicarWeb(d: *Daemon) ?anyerror {
        d.config_trava.lockUncancelable(d.io);
        defer d.config_trava.unlock(d.io);
        if (d.saindo.load(.acquire)) return null;
        d.trava.lockUncancelable(d.io);
        const quer = d.web_quer;
        const vip = d.modelo.vip;
        const tem_token = d.web_token_ok;
        d.trava.unlock(d.io);
        if (!quer) {
            d.desligarWeb();
            return null;
        }
        if (d.web_tarefa != null) return null;
        if (!tem_token) {
            // A chave nasce quando o painel liga pela primeira vez e fica nas opções: o favorito
            // do celular continua valendo depois de um reinício.
            d.trava.lockUncancelable(d.io);
            d.web_token = larper.web.gerarToken(d.io);
            d.web_token_ok = true;
            d.trava.unlock(d.io);
            d.gravarOpcoes() catch |e| std.log.warn("não deu para guardar a chave do painel: {s}", .{@errorName(e)});
        }
        const ip = larper.web.escolherIp(d.io, vip);
        const server = larper.web.abrir(d.io, ip, d.web_porta) catch |e| {
            std.log.warn("painel web não abriu em {d}.{d}.{d}.{d}:{d}: {s}", .{ ip[0], ip[1], ip[2], ip[3], d.web_porta, @errorName(e) });
            d.marcarWeb(false, ip);
            return e;
        };
        d.web_painel = .{
            .io = d.io,
            .gpa = d.gpa,
            .server = server,
            .ip = ip,
            .porta = d.web_porta,
            .token = d.web_token,
            .fonte = .{ .ctx = d, .estadoJson = webEstadoJson, .pingar = webPingar, .alternarConexao = webAlternar },
        };
        d.web_tarefa = d.io.concurrent(larper.web.Painel.servir, .{&d.web_painel}) catch |e| {
            d.web_painel.server.deinit(d.io);
            d.marcarWeb(false, ip);
            return e;
        };
        d.marcarWeb(true, ip);
        return null;
    }

    /// Com `config_trava` presa. A tarefa fecha a escuta ao sair.
    fn desligarWeb(d: *Daemon) void {
        if (d.web_tarefa) |*t| {
            t.cancel(d.io) catch {};
            d.web_tarefa = null;
        }
        d.marcarWeb(false, .{ 0, 0, 0, 0 });
    }

    fn marcarWeb(d: *Daemon, ativo: bool, ip: [4]u8) void {
        d.trava.lockUncancelable(d.io);
        d.web_ativo = ativo;
        d.web_url_len = 0;
        if (ativo) {
            const u = std.fmt.bufPrint(&d.web_url_buf, "http://{d}.{d}.{d}.{d}:{d}/?t={s}", .{ ip[0], ip[1], ip[2], ip[3], d.web_porta, &d.web_token }) catch "";
            d.web_url_len = u.len;
        }
        d.versao += 1;
        d.trava.unlock(d.io);
        d.mudou.broadcast(d.io);
    }

    /// Lê os perfis de `identidades/`. Um arquivo do formato antigo (`<nome>.txt`, sem o RID)
    /// é regravado como `<nome>-<rid>.txt` e só então apagado.
    fn lerPerfis(d: *Daemon) void {
        var db: [1100]u8 = undefined;
        const dir_path = std.fmt.bufPrint(&db, "{s}/identidades", .{d.dados}) catch return;
        var dir = Io.Dir.cwd().openDir(d.io, dir_path, .{ .iterate = true }) catch return;
        defer dir.close(d.io);
        // Os nomes primeiro: a migração mexe na pasta, e mexer nela durante a leitura confunde.
        var nomes: [max_perfis * 2][96]u8 = undefined;
        var tams: [max_perfis * 2]u8 = undefined;
        var n: usize = 0;
        var it = dir.iterate();
        while (it.next(d.io) catch null) |ent| {
            if (n == nomes.len) break;
            if ((ent.kind != .file and ent.kind != .unknown) or ent.name.len > 96 or !std.mem.endsWith(u8, ent.name, ".txt")) continue;
            @memcpy(nomes[n][0..ent.name.len], ent.name);
            tams[n] = @intCast(ent.name.len);
            n += 1;
        }
        var raw_buf: [16384]u8 = undefined;
        defer std.crypto.secureZero(u8, &raw_buf);
        for (nomes[0..n], tams[0..n]) |*nb, t| {
            const arq = nb[0..t];
            const raw = dir.readFile(d.io, arq, &raw_buf) catch continue;
            var id = cliente.Identidade.ler(raw) catch {
                std.log.warn("perfil ilegível em identidades/{s}", .{arq});
                continue;
            };
            defer std.crypto.secureZero(u8, std.mem.asBytes(&id));
            var pb: [larper.ipc.max_perfil]u8 = undefined;
            const perfil = larper.ipc.nomePerfil(id.nome(), id.rid, &pb);
            if (std.mem.eql(u8, arq[0 .. arq.len - 4], perfil)) {
                d.adicionarPerfilLista(perfil);
                continue;
            }
            // Formato antigo: regrava pelo RID (sem apagar um perfil desse RID que já exista) e
            // só então apaga o arquivo antigo.
            var gb: [larper.ipc.max_perfil]u8 = undefined;
            const novo = guardarPerfil(d.io, d.dados, id.rid, id.nome(), raw, false, &gb) catch |e| {
                std.log.warn("não deu para migrar o perfil identidades/{s}: {s}", .{ arq, @errorName(e) });
                continue;
            };
            dir.deleteFile(d.io, arq) catch {};
            std.log.info("perfil identidades/{s} agora é identidades/{s}.txt", .{ arq, novo });
            d.adicionarPerfilLista(novo);
        }
    }

    fn adicionarPerfilLista(d: *Daemon, perfil: []const u8) void {
        if (perfil.len == 0 or perfil.len > larper.ipc.max_perfil) return;
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        for (0..d.n_perfis) |i| if (std.mem.eql(u8, d.perfis[i][0..d.perfis_len[i]], perfil)) return;
        if (d.n_perfis == d.perfis.len) return;
        @memcpy(d.perfis[d.n_perfis][0..perfil.len], perfil);
        d.perfis_len[d.n_perfis] = @intCast(perfil.len);
        d.n_perfis += 1;
        d.versao += 1;
    }

    /// Guarda uma identidade como perfil (`guardarPerfil`) e a põe na lista.
    fn salvarPerfil(d: *Daemon, rid: u64, nome: []const u8, conteudo: []const u8) !void {
        var pb: [larper.ipc.max_perfil]u8 = undefined;
        const perfil = try guardarPerfil(d.io, d.dados, rid, nome, conteudo, true, &pb);
        d.adicionarPerfilLista(perfil);
    }

    /// Garante que a identidade ativa também exista em `identidades/` (pelo RID) antes de
    /// trocar. Sem identidade ativa, não há o que guardar.
    fn arquivarIdentidadeAtual(d: *Daemon) !void {
        var cb: [1100]u8 = undefined;
        const caminho = try std.fmt.bufPrint(&cb, "{s}/identidade.txt", .{d.dados});
        var raw_buf: [16384]u8 = undefined;
        defer std.crypto.secureZero(u8, &raw_buf);
        const raw = Io.Dir.cwd().readFile(d.io, caminho, &raw_buf) catch |e| switch (e) {
            error.FileNotFound => return,
            else => return e,
        };
        var id = try cliente.Identidade.ler(raw);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&id));
        var pb: [larper.ipc.max_perfil]u8 = undefined;
        // `identidade.txt` é a cópia que vale: regrava o perfil do mesmo RID, se diferir.
        const perfil = try guardarPerfil(d.io, d.dados, id.rid, id.nome(), raw, true, &pb);
        d.adicionarPerfilLista(perfil);
    }

    /// O perfil da identidade em `id`, para a janela marcar qual está ativa.
    fn definirPerfilAtivo(d: *Daemon) void {
        var pb: [larper.ipc.max_perfil]u8 = undefined;
        const perfil = larper.ipc.nomePerfil(d.id.nome(), d.id.rid, &pb);
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        @memcpy(d.perfil_ativo_buf[0..perfil.len], perfil);
        d.perfil_ativo_len = perfil.len;
    }

    /// Lê `<dados>/privadas.txt` (um nome de rede por linha). Sem o arquivo, fica vazio.
    fn lerPrivadas(d: *Daemon) void {
        var caminho_buf: [1024]u8 = undefined;
        const caminho = std.fmt.bufPrint(&caminho_buf, "{s}/privadas.txt", .{d.dados}) catch return;
        var buf: [8192]u8 = undefined;
        const texto = Io.Dir.cwd().readFile(d.io, caminho, &buf) catch return;
        var it = std.mem.tokenizeAny(u8, texto, "\r\n");
        while (it.next()) |linha| d.adicionarPrivada(std.mem.trim(u8, linha, " \t"), false);
    }

    fn adicionarPrivada(d: *Daemon, nome: []const u8, gravar: bool) void {
        if (!larper.ipc.textoSeguro(nome, 96) or d.n_privadas == d.privadas.len) return;
        for (d.privadas[0..d.n_privadas]) |p| if (std.mem.eql(u8, p.buf[0..p.len], nome)) return;
        var p: Privada = .{ .len = @intCast(nome.len) };
        @memcpy(p.buf[0..nome.len], nome);
        d.privadas[d.n_privadas] = p;
        d.n_privadas += 1;
        if (gravar) d.gravarPrivadas();
    }

    fn removerPrivada(d: *Daemon, nome: []const u8) void {
        var i: usize = 0;
        while (i < d.n_privadas) {
            const p = d.privadas[i];
            if (std.mem.eql(u8, p.buf[0..p.len], nome)) {
                d.privadas[i] = d.privadas[d.n_privadas - 1];
                d.n_privadas -= 1;
                d.gravarPrivadas();
                return;
            }
            i += 1;
        }
    }

    fn marcarPrivada(d: *Daemon, nome: []const u8) void {
        d.trava.lockUncancelable(d.io);
        d.adicionarPrivada(nome, true);
        d.trava.unlock(d.io);
        d.sincronizarPrivadasNaMalha();
    }

    fn desmarcarPrivada(d: *Daemon, nome: []const u8) void {
        d.trava.lockUncancelable(d.io);
        d.removerPrivada(nome);
        d.trava.unlock(d.io);
        d.sincronizarPrivadasNaMalha();
    }

    /// Passa à malha as redes que este computador sabe privadas (pelo nid de agora).
    fn sincronizarPrivadasNaMalha(d: *Daemon) void {
        const m = d.malhaAtual() orelse return;
        var nids: [64][16]u8 = undefined;
        var n: usize = 0;
        {
            d.trava.lockUncancelable(d.io);
            defer d.trava.unlock(d.io);
            for (d.modelo.redes.items) |r| {
                if (n == nids.len) break;
                for (d.privadas[0..d.n_privadas]) |p| {
                    if (std.mem.eql(u8, p.buf[0..p.len], r.nome)) {
                        nids[n] = r.nid;
                        n += 1;
                        break;
                    }
                }
            }
        }
        m.definirPrivadas(nids[0..n]);
    }

    /// As redes privadas, na mesma noção da malha: a que este computador sabe que pede senha
    /// (`privadas`) ou a que tem algum administrador (este nó ou um membro; um lobby público
    /// não tem). Com a trava presa.
    fn redesPrivadas(d: *Daemon, gpa: std.mem.Allocator) std.AutoHashMapUnmanaged([16]u8, void) {
        var out: std.AutoHashMapUnmanaged([16]u8, void) = .empty;
        for (d.modelo.redes.items) |r| {
            const sabida = for (d.privadas[0..d.n_privadas]) |p| {
                if (std.mem.eql(u8, p.buf[0..p.len], r.nome)) break true;
            } else false;
            if (sabida or r.papel == .administrador) out.put(gpa, r.nid, {}) catch return out;
        }
        for (d.modelo.associacoes.items) |as| {
            if (as.papel == .administrador) out.put(gpa, as.nid, {}) catch return out;
        }
        return out;
    }

    fn gravarPrivadas(d: *Daemon) void {
        var buf: [8192]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        for (d.privadas[0..d.n_privadas]) |p| w.print("{s}\n", .{p.buf[0..p.len]}) catch return;
        d.gravarEstado("privadas.txt", w.buffered()) catch |e| std.log.warn("não deu para gravar privadas.txt: {s}", .{@errorName(e)});
    }

    /// Os nomes para o `ipc.deModelo`, com a trava do daemon presa pelo chamador.
    fn privadasSlice(d: *Daemon, out: *[64][]const u8) []const []const u8 {
        for (d.privadas[0..d.n_privadas], 0..) |*p, i| out[i] = p.buf[0..p.len];
        return out[0..d.n_privadas];
    }

    fn politicaDe(d: *Daemon, rede: []const u8, criar: bool) ?*Politica {
        for (d.politicas[0..d.n_politicas]) |*p| if (std.mem.eql(u8, p.rede[0..p.rede_len], rede)) return p;
        if (!criar or d.n_politicas == d.politicas.len or !larper.ipc.textoSeguro(rede, 96)) return null;
        var p: Politica = .{ .rede_len = @intCast(rede.len) };
        @memcpy(p.rede[0..rede.len], rede);
        d.politicas[d.n_politicas] = p;
        d.n_politicas += 1;
        return &d.politicas[d.n_politicas - 1];
    }

    /// O nome de um peer no modelo, com a trava presa.
    fn nomeDoPeer(d: *Daemon, rid: u64) ?[]const u8 {
        for (d.modelo.peers.items) |pe| if (pe.rid == rid) return pe.nome;
        return null;
    }

    /// Põe na lista de `rede` o peer `rid` ou, sem RID, quem tem `nome` nessa rede agora (pelos
    /// RIDs: um nome qualquer pode ser registrado por outra pessoa). Devolve quantos entraram.
    fn permitir(d: *Daemon, rede: []const u8, rid: u64, nome: []const u8, segundos: u32) usize {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        var rids: [16]u64 = undefined;
        var nomes: [16][]const u8 = undefined;
        var n: usize = 0;
        if (rid != 0) {
            rids[0] = rid;
            nomes[0] = d.nomeDoPeer(rid) orelse nome;
            n = 1;
        } else {
            const nid = for (d.modelo.redes.items) |r| {
                if (std.mem.eql(u8, r.nome, rede)) break r.nid;
            } else return 0;
            for (d.modelo.associacoes.items) |as| {
                if (n == rids.len) break;
                if (as.rid == d.modelo.eu_rid or !std.mem.eql(u8, &as.nid, &nid)) continue;
                const pn = d.nomeDoPeer(as.rid) orelse continue;
                if (!std.mem.eql(u8, pn, nome)) continue;
                if (std.mem.findScalar(u64, rids[0..n], as.rid) != null) continue;
                rids[n] = as.rid;
                nomes[n] = pn;
                n += 1;
            }
        }
        if (n == 0) return 0;
        const p = d.politicaDe(rede, true) orelse return 0;
        p.ativa = true;
        const ate: i64 = if (segundos > 0) agoraReal(d.io) + @as(i64, segundos) * 1000 else 0;
        var feitos: usize = 0;
        for (rids[0..n], nomes[0..n]) |r, nm| {
            if (p.incluir(r, nm, ate)) feitos += 1;
        }
        d.gravarPoliticas();
        return feitos;
    }

    fn proibir(d: *Daemon, rede: []const u8, rid: u64, nome: []const u8) void {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        const p = d.politicaDe(rede, false) orelse return;
        p.remover(rid, nome);
        d.gravarPoliticas();
    }

    fn liberar(d: *Daemon, rede: []const u8) void {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        const p = d.politicaDe(rede, false) orelse return;
        p.ativa = false;
        p.n = 0;
        d.gravarPoliticas();
    }

    /// Lê `<dados>/politica.txt`. No formato de agora (`#politica 2`), uma linha
    /// `r<tab>rede<tab>ativa` por rede, seguida de `p<tab>rid<tab>até<tab>nome` por permitido.
    /// No antigo (`rede<tab>nomes<tab>convidado<tab>até<tab>ativa`), os nomes viram entradas
    /// sem RID e o convidado só fica se o prazo for do relógio de parede e ainda valer.
    fn lerPoliticas(d: *Daemon) void {
        var caminho_buf: [1024]u8 = undefined;
        const caminho = std.fmt.bufPrint(&caminho_buf, "{s}/politica.txt", .{d.dados}) catch return;
        var buf: [65536]u8 = undefined;
        const texto = Io.Dir.cwd().readFile(d.io, caminho, &buf) catch return;
        const agora = agoraReal(d.io);
        const v2 = std.mem.startsWith(u8, texto, "#politica 2");
        var atual: ?*Politica = null;
        var it = std.mem.tokenizeAny(u8, texto, "\r\n");
        while (it.next()) |linha| {
            if (linha[0] == '#') continue;
            var campos = std.mem.splitScalar(u8, linha, '\t');
            if (v2) {
                const tipo = campos.next() orelse continue;
                if (std.mem.eql(u8, tipo, "r")) {
                    const rede = campos.next() orelse continue;
                    const ativa = campos.next() orelse "0";
                    atual = d.politicaDe(rede, true);
                    if (atual) |p| p.ativa = std.mem.eql(u8, ativa, "1");
                } else if (std.mem.eql(u8, tipo, "p")) {
                    const p = atual orelse continue;
                    const rid = std.fmt.parseInt(u64, campos.next() orelse continue, 10) catch continue;
                    const ate = std.fmt.parseInt(i64, campos.next() orelse continue, 10) catch continue;
                    const nome = campos.rest();
                    if (ate != 0 and (!msPlausivel(ate, agora, 400 * ms_dia) or ate <= agora)) continue;
                    if (rid == 0 and nome.len == 0) continue;
                    _ = p.incluir(rid, nome, ate);
                }
                continue;
            }
            const rede = campos.next() orelse continue;
            const nomes = campos.next() orelse "";
            const convidado = campos.next() orelse "";
            const ate_txt = campos.next() orelse "0";
            const ativa_txt = campos.next() orelse "";
            const p = d.politicaDe(rede, true) orelse continue;
            var ns = std.mem.splitScalar(u8, nomes, ',');
            while (ns.next()) |nm| {
                const t = std.mem.trim(u8, nm, " ");
                if (t.len > 0) _ = p.incluir(0, t, 0);
            }
            const ate = std.fmt.parseInt(i64, ate_txt, 10) catch 0;
            if (convidado.len > 0 and msPlausivel(ate, agora, 400 * ms_dia) and ate > agora) _ = p.incluir(0, convidado, ate);
            // Arquivo antigo sem a coluna: uma lista com nomes já valia.
            p.ativa = if (ativa_txt.len > 0) std.mem.eql(u8, ativa_txt, "1") else (nomes.len > 0 or convidado.len > 0);
        }
    }

    /// Com a trava presa.
    fn gravarPoliticas(d: *Daemon) void {
        var buf: [65536]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        w.writeAll("#politica 2\n") catch return;
        for (d.politicas[0..d.n_politicas]) |*p| {
            w.print("r\t{s}\t{d}\n", .{ p.rede[0..p.rede_len], @intFromBool(p.ativa) }) catch return;
            for (p.itens[0..p.n]) |*e| w.print("p\t{d}\t{d}\t{s}\n", .{ e.rid, e.ate_ms, e.nome() }) catch return;
        }
        d.gravarEstado("politica.txt", w.buffered()) catch |e| std.log.warn("não deu para gravar politica.txt: {s}", .{@errorName(e)});
    }

    fn expulsoRecentemente(d: *Daemon, rid: u64, agora: i64) bool {
        for (d.expulsos[0..@min(d.expulsos_n, d.expulsos.len)]) |e| if (e.rid == rid and agora - e.ms < 10_000) return true;
        d.expulsos[d.expulsos_n % d.expulsos.len] = .{ .rid = rid, .ms = agora };
        d.expulsos_n += 1;
        return false;
    }

    /// Pede à `vigiarPoliticas` que olhe as listas agora. Os callbacks da sessão chamam isto em
    /// vez de `aplicarPoliticas`: expulsar de dentro deles travaria a sessão.
    fn pedirPoliticas(d: *Daemon) void {
        d.trava.lockUncancelable(d.io);
        d.politica_pedida = true;
        d.trava.unlock(d.io);
        d.politica_cond.signal(d.io);
    }

    /// Olha o modelo e expulsa (um por vez) quem não está na lista de permitidos de uma rede
    /// que este computador administra. Sem a lista ativa, todos entram. Só a `vigiarPoliticas`
    /// chama, fora de qualquer callback da sessão.
    fn aplicarPoliticas(d: *Daemon) void {
        var alvo_rid: u64 = 0;
        var alvo_rede: [96]u8 = undefined;
        var alvo_rede_len: usize = 0;
        {
            d.trava.lockUncancelable(d.io);
            defer d.trava.unlock(d.io);
            const agora = agoraReal(d.io);
            var gravar = false;
            defer if (gravar) d.gravarPoliticas();
            // Convidados vencidos saem; se não estão na lista permanente, perdem a permissão e
            // o laço abaixo os expulsa.
            for (d.politicas[0..d.n_politicas]) |*p| {
                if (p.limparVencidos(agora)) gravar = true;
            }
            if (d.anexacao == null) return;
            for (d.modelo.redes.items) |r| {
                if (r.papel != .administrador) continue;
                const p = d.politicaDe(r.nome, false) orelse continue;
                if (!p.ativa) continue;
                for (d.modelo.associacoes.items) |as| {
                    if (!std.mem.eql(u8, &as.nid, &r.nid) or as.rid == d.modelo.eu_rid or as.papel == .pendente) continue;
                    // Sem nome ainda, o snapshot pode estar incompleto: não expulsa às cegas.
                    const nome = d.nomeDoPeer(as.rid) orelse continue;
                    if (nome.len == 0) continue;
                    if (p.vincularNome(as.rid, nome)) {
                        std.log.info("lista de {s}: a entrada antiga \"{s}\" agora vale para o RID {d}", .{ r.nome, nome, as.rid });
                        gravar = true;
                    }
                    if (p.permite(as.rid, agora)) continue;
                    if (d.expulsoRecentemente(as.rid, agoraMono(d.io))) continue;
                    alvo_rid = as.rid;
                    alvo_rede_len = @min(r.nome.len, alvo_rede.len);
                    @memcpy(alvo_rede[0..alvo_rede_len], r.nome[0..alvo_rede_len]);
                    break;
                }
                if (alvo_rid != 0) break;
            }
        }
        if (alvo_rid == 0) return;
        const a = d.usarSessao() orelse return;
        defer d.soltarSessao();
        a.gerirRede(alvo_rede[0..alvo_rede_len], .{ .expulsar = alvo_rid }) catch |e|
            std.log.warn("não deu para expulsar {d} de {s}: {s}", .{ alvo_rid, alvo_rede[0..alvo_rede_len], @errorName(e) });
    }

    /// Um pedaço de aviso no idioma da janela.
    fn traduz(d: *Daemon, comptime pt: []const u8, comptime en: []const u8) []const u8 {
        return if (d.ingles.load(.monotonic)) en else pt;
    }

    /// Um erro em palavras, no idioma da janela (os que a pessoa vê com frequência; o resto
    /// fica com o nome).
    fn textoErro(d: *Daemon, e: anyerror) []const u8 {
        return switch (e) {
            error.SemResposta => d.traduz("o servidor não respondeu", "the server didn't answer"),
            error.SessaoEncerrada => d.traduz("a sessão com o servidor caiu", "the session with the server dropped"),
            error.Offline => d.traduz("sem conexão com o servidor", "no connection to the server"),
            error.EntradaEmAndamento => d.traduz("já tem uma entrada em andamento", "another join is in progress"),
            error.CriacaoEmAndamento => d.traduz("já tem uma criação em andamento", "another create is in progress"),
            error.RedeDesconhecida => d.traduz("rede desconhecida", "unknown network"),
            error.FileNotFound => d.traduz("arquivo não encontrado", "file not found"),
            error.AccessDenied, error.PermissionDenied => d.traduz("sem permissão", "permission denied"),
            error.NoSpaceLeft => d.traduz("disco cheio", "disk full"),
            error.OutOfMemory => d.traduz("sem memória", "out of memory"),
            error.Timeout => d.traduz("tempo esgotado", "timed out"),
            error.ConnectionRefused => d.traduz("conexão recusada", "connection refused"),
            error.NetworkUnreachable => d.traduz("rede inalcançável", "network unreachable"),
            else => @errorName(e),
        };
    }

    /// O motivo do DNS não pegar, curto, para o aviso (a tela de Configurações explica mais).
    fn textoFalhaDns(d: *Daemon, f: larper.dns.Falha) []const u8 {
        return switch (f) {
            .sem_permissao => d.traduz("o sistema pede permissão (veja Configurações)", "the system needs permission (see Settings)"),
            .sem_resolvectl => d.traduz("o sistema não usa o systemd-resolved", "the system doesn't use systemd-resolved"),
            .recusou => d.traduz("o resolvectl recusou (veja o log)", "resolvectl refused (see the log)"),
            .sem_interface => d.traduz("a interface virtual ainda não subiu", "the virtual interface isn't up yet"),
            .porta_53 => d.traduz("o Windows precisa da porta 53 (rode o serviço como administrador)", "Windows needs port 53 (run the service as administrator)"),
            .nrpt => d.traduz("o Windows recusou a regra NRPT", "Windows refused the NRPT rule"),
            .porta => d.traduz("as portas 53 e 15353 estão ocupadas", "ports 53 and 15353 are taken"),
            .sem_suporte => d.traduz("sistema sem suporte", "unsupported system"),
        };
    }

    /// Um aviso espontâneo (arquivo recebido, teste de relay, atualização): sem comando.
    fn avisar(d: *Daemon, ok: bool, comptime pt: []const u8, comptime en: []const u8, args: anytype) void {
        d.responder("", "", ok, pt, en, args);
    }

    /// O aviso que responde ao comando `cmd` (sobre a rede `rede`, se houver), no idioma da
    /// janela.
    fn responder(d: *Daemon, cmd: []const u8, rede: []const u8, ok: bool, comptime pt: []const u8, comptime en: []const u8, args: anytype) void {
        const ingles = d.ingles.load(.monotonic);
        d.trava.lockUncancelable(d.io);
        d.aviso = (if (ingles) std.fmt.bufPrint(&d.aviso_buf, en, args) else std.fmt.bufPrint(&d.aviso_buf, pt, args)) catch "?";
        d.aviso_ok = ok;
        d.aviso_cmd_len = copiarLimpo(&d.aviso_cmd_buf, cmd);
        d.aviso_rede_len = copiarLimpo(&d.aviso_rede_buf, rede);
        d.aviso_n += 1;
        d.versao += 1;
        d.trava.unlock(d.io);
        d.mudou.broadcast(d.io);
    }

    fn publicar(d: *Daemon, conexao: ?[]const u8) void {
        d.trava.lockUncancelable(d.io);
        if (conexao) |c| d.conexao = c;
        d.versao += 1;
        d.trava.unlock(d.io);
        d.mudou.broadcast(d.io);
    }

    /// O que tem de acontecer antes de o daemon sair, por qualquer caminho: tira a configuração
    /// de DNS do sistema (no Windows, a regra NRPT ficaria para sempre), fecha o painel web e
    /// grava os eventos que ainda estão só na memória. A interface virtual não é fechada aqui:
    /// a malha e a leitura dela podem estar no meio de uma chamada (no Windows, o `fechar` do
    /// Wintun descarrega a DLL), e a saída do processo a solta de uma vez. A malha só para de
    /// escrever nela.
    fn limpar(d: *Daemon) void {
        d.limpeza_trava.lockUncancelable(d.io);
        defer d.limpeza_trava.unlock(d.io);
        if (d.limpo) return;
        d.limpo = true;
        d.saindo.store(true, .release);
        if (d.malhaAtual()) |m| m.definirLocal(null);
        {
            d.config_trava.lockUncancelable(d.io);
            defer d.config_trava.unlock(d.io);
            var nb: [64]u8 = undefined;
            d.trava.lockUncancelable(d.io);
            const iface = d.nomeInterface(&nb);
            d.trava.unlock(d.io);
            if (d.dns_tarefa != null or d.dns_sistema) d.desligarDns(iface);
            d.desligarWeb();
        }
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        if (d.eventos_sujos) d.gravarEventosAgora();
    }

    /// A saída do daemon: limpa e sai com `codigo`.
    fn encerrar(d: *Daemon, codigo: u8) noreturn {
        d.limpar();
        std.process.exit(codigo);
    }
};

/// Pedido de saída por sinal (SIGTERM, SIGINT; no Windows, o fechar do console, o logoff e o
/// desligar). O tratador só marca; a `vigiar` limpa e sai.
var sinal_saida: std.atomic.Value(bool) = .init(false);

fn aoSinal(_: std.posix.SIG) callconv(.c) void {
    sinal_saida.store(true, .release);
}

const win32 = struct {
    extern "kernel32" fn SetConsoleCtrlHandler(rotina: ?*const fn (u32) callconv(.winapi) c_int, adicionar: c_int) callconv(.winapi) c_int;
    extern "kernel32" fn Sleep(ms: u32) callconv(.winapi) void;
};

fn aoConsole(_: u32) callconv(.winapi) c_int {
    sinal_saida.store(true, .release);
    // No fechar do console, no logoff e no desligar, o Windows encerra o processo quando esta
    // função volta: dá à `vigiar` uns segundos para limpar (ela sai antes, se der tempo).
    win32.Sleep(5000);
    return 1;
}

fn instalarSinais() void {
    switch (builtin.os.tag) {
        .linux => {
            const act: std.posix.Sigaction = .{
                .handler = .{ .handler = aoSinal },
                .mask = std.posix.sigemptyset(),
                .flags = std.posix.SA.RESTART,
            };
            std.posix.sigaction(.TERM, &act, null);
            std.posix.sigaction(.INT, &act, null);
        },
        .windows => _ = win32.SetConsoleCtrlHandler(aoConsole, 1),
        else => {},
    }
}

/// A cada 250 ms: um pedido de saída por sinal vira a saída limpa, e os eventos que ficaram só
/// na memória vão para o disco (no máximo a cada 5 s).
fn vigiar(d: *Daemon) Io.Cancelable!void {
    while (true) {
        try d.io.sleep(.fromMilliseconds(250), .awake);
        if (sinal_saida.load(.acquire)) {
            std.log.info("pedido de saída: limpando e saindo", .{});
            d.encerrar(0);
        }
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        if (d.eventos_sujos and agoraMono(d.io) - d.ultimo_gravar_ev_ms >= 5000) d.gravarEventosAgora();
    }
}

/// Windows: com o DNS mágico desligado, tira a regra NRPT que uma execução anterior (morta sem
/// limpar) possa ter deixado.
fn limparNrptAntigo(d: *Daemon) Io.Cancelable!void {
    d.config_trava.lockUncancelable(d.io);
    defer d.config_trava.unlock(d.io);
    d.trava.lockUncancelable(d.io);
    const quer = d.dns_magico;
    d.trava.unlock(d.io);
    if (!quer and !d.dns_sistema) larper.dns.limparSistema(d.io, d.gpa, "");
}

/// Pega a trava de instância única em `caminho`, esperando até 3 s (numa troca de identidade,
/// a instância anterior pode estar saindo). O arquivo fica aberto até o processo acabar.
fn travarInstancia(io: Io, caminho: []const u8) !Io.File {
    var i: u32 = 0;
    while (true) : (i += 1) {
        if (Io.Dir.cwd().createFile(io, caminho, .{ .truncate = false, .lock = .exclusive, .lock_nonblocking = true, .permissions = permissaoPrivada() })) |f| {
            return f;
        } else |e| {
            if (e != error.WouldBlock or i == 15) return e;
        }
        try io.sleep(.fromMilliseconds(200), .awake);
    }
}

fn pastaUsuario(env: *const std.process.Environ.Map) []const u8 {
    return env.get(if (builtin.os.tag == .windows) "USERPROFILE" else "HOME") orelse "";
}

fn servico(ctx: *Ctx) anyerror!void {
    const io = ctx.io;
    const out = ctx.out;
    var arena: std.heap.ArenaAllocator = .init(ctx.gpa);
    defer arena.deinit();
    const caminho = try larper.ipc.caminho(arena.allocator(), ctx.env);
    larper.ipc.prepararPasta(io, caminho) catch |e| {
        try out.print("a pasta do socket ({s}) não serve: {s}\n", .{ std.fs.path.dirname(caminho) orelse caminho, @errorName(e) });
        try out.flush();
        return error.PastaInsegura;
    };
    // Uma instância só: dois daemons com a mesma identidade derrubariam um ao outro no servidor.
    // A trava some sozinha quando o processo acaba, mesmo morto.
    _ = travarInstancia(io, try larper.ipc.caminhoTrava(arena.allocator(), caminho)) catch |e| {
        if (e != error.WouldBlock) return e;
        try out.print("já tem um larperd rodando (atende em {s})\n", .{caminho});
        try out.flush();
        return error.JaRodando;
    };
    const ua = try Io.net.UnixAddress.init(caminho);
    // Com a trava na mão, um socket que sobrou é de uma execução que já acabou.
    Io.Dir.cwd().deleteFile(io, caminho) catch {};
    var server = try ua.listen(io, .{});
    defer server.deinit(io);
    larper.ipc.restringirSocket(caminho);
    try out.print("daemon no ar; a janela fala com ele por {s}\n", .{caminho});
    try out.flush();

    const pasta_rec = blk: {
        if (builtin.os.tag == .windows) {
            if (ctx.env.get("USERPROFILE")) |h| break :blk std.fs.path.join(arena.allocator(), &.{ h, "Downloads", "larperRadmin" }) catch ctx.dados;
        } else {
            if (ctx.env.get("HOME")) |h| break :blk std.fs.path.join(arena.allocator(), &.{ h, "Downloads", "larperRadmin" }) catch ctx.dados;
        }
        break :blk std.fs.path.join(arena.allocator(), &.{ ctx.dados, "recebidos" }) catch ctx.dados;
    };
    var d: Daemon = .{ .io = io, .gpa = ctx.gpa, .modelo = .init(ctx.gpa), .dados = ctx.dados, .pasta_recebidos = pasta_rec, .pasta_usuario = pastaUsuario(ctx.env) };
    defer d.modelo.deinit();
    defer d.membros.deinit(d.gpa);
    defer d.redes_vistas.deinit(d.gpa);
    d.lerOpcoes();
    d.lerPerfis();
    d.arquivarIdentidadeAtual() catch |e| std.log.warn("não deu para guardar a identidade atual em identidades/: {s}", .{@errorName(e)});
    d.lerPrivadas();
    d.lerPausadas();
    d.lerPoliticas();
    d.lerEventos();
    const id = try ctx.gpa.create(cliente.Identidade);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(id));
        ctx.gpa.destroy(id);
    }
    var malha: larper.malha.Malha = undefined;
    var grupo: Io.Group = .init;
    d.ctx = ctx;
    d.id = id;
    d.malha_buf = &malha;
    d.grupo = &grupo;
    defer if (d.malhaAtual()) |m| m.deinit();
    defer if (d.tap) |*t| t.fechar();
    defer d.limpar();
    defer grupo.cancel(io);
    // Os sinais só passam a ser tratados com a vigia de pé: sem ela, o SIGTERM segue matando
    // na hora (melhor que um daemon que não para).
    if (grupo.concurrent(io, vigiar, .{&d})) |_| {
        instalarSinais();
    } else |e| std.log.warn("sem a vigia (sinais e eventos): {s}", .{@errorName(e)});
    if (d.dns_magico) {
        _ = d.aplicarDns();
    } else if (builtin.os.tag == .windows) {
        grupo.concurrent(io, limparNrptAntigo, .{&d}) catch {};
    }
    if (d.web_quer) if (d.aplicarWeb()) |e| std.log.warn("o painel web não subiu: {s}", .{@errorName(e)});
    if (lerIdentidade(ctx, id)) |_| {
        d.definirPerfilAtivo();
        try d.ligarIdentidade();
    } else |_| d.publicar("sem_identidade");
    while (true) {
        const st = try server.accept(io);
        grupo.concurrent(io, janela, .{ &d, st }) catch {
            st.close(io);
            continue;
        };
    }
}

/// Uma conexão da janela: uma tarefa manda o estado, outra lê os comandos. A primeira que
/// acabar (a janela fechou, ou um erro) cancela a outra, e só então o socket fecha: nenhuma
/// das duas usa o socket depois de fechado.
fn janela(d: *Daemon, st: Io.net.Stream) Io.Cancelable!void {
    defer st.close(d.io);
    const U = union(enum) { escrita: Io.Cancelable!void, leitura: Io.Cancelable!void };
    var fila: [2]U = undefined;
    var sel: Io.Select(U) = .init(d.io, &fila);
    defer sel.cancelDiscard();
    sel.concurrent(.escrita, atenderJanela, .{ d, st }) catch return;
    sel.concurrent(.leitura, ouvirJanela, .{ d, st }) catch return;
    _ = try sel.await();
}

/// Manda o estado à janela agora e a cada mudança, até ela fechar a conexão.
/// Agrupa rajadas de mudanças rotineiras (ex.: presença/canais numa rede grande) para não
/// saturar o socket e a janela, mantendo imediatas respostas de comandos, avisos e buscas.
fn atenderJanela(d: *Daemon, st: Io.net.Stream) Io.Cancelable!void {
    var wb: [16384]u8 = undefined;
    var sw = st.writer(d.io, &wb);
    const w = &sw.interface;
    var visto: u64 = std.math.maxInt(u64);
    var aviso_visto: u64 = std.math.maxInt(u64);
    var busca_vista: u64 = std.math.maxInt(u64);
    var ultimo_envio_ms: i64 = 0;
    while (true) {
        var urgente = false;
        try d.trava.lock(d.io);
        while (d.versao == visto) d.mudou.wait(d.io, &d.trava) catch |e| {
            d.trava.unlock(d.io);
            return e;
        };
        urgente = visto == std.math.maxInt(u64) or d.aviso_n != aviso_visto or d.busca_versao != busca_vista;
        d.trava.unlock(d.io);

        if (!urgente) {
            const faltam = 500 - (agoraMono(d.io) - ultimo_envio_ms);
            if (faltam > 0) try d.io.sleep(.fromMilliseconds(faltam), .awake);
        }

        // Os canais e os inalcançáveis primeiro, fora da trava do daemon (a malha tem a dela).
        const m = d.malhaAtual();
        var vb: [256]larper.malha.Vinculo = undefined;
        const vinculos = if (m) |x| x.vinculos(&vb) else vb[0..0];
        var ib: [1024]u64 = undefined;
        const inalc = if (m) |x| x.inalcancaveis(&ib) else ib[0..0];
        var tv: [larper.transferencia.max_itens]larper.transferencia.Vista = undefined;
        const vistas = if (m) |x| x.transferencias(&tv) else tv[0..0];
        var arena: std.heap.ArenaAllocator = .init(d.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        try d.trava.lock(d.io);
        const estado: larper.ipc.Estado = blk: {
            defer d.trava.unlock(d.io);
            visto = d.versao;
            aviso_visto = d.aviso_n;
            busca_vista = d.busca_versao;
            var pv_buf: [64][]const u8 = undefined;
            const pv = d.privadasSlice(&pv_buf);
            var pa_buf: [32][]const u8 = undefined;
            const pa = d.pausadasSlice(&pa_buf);
            const srv = if (d.anexacao) |ax| ax.servidorRtt() else 0;
            var e = larper.ipc.deModelo(a, d.conexao, d.nome, &d.modelo, vinculos, inalc, agoraMono(d.io), srv, pv, pa) catch return;
            e.eventos = d.eventosIpc(a, agoraReal(d.io)) catch &.{};
            e.rede_virtual = d.rede_virtual;
            e.lan = d.lan;
            e.dscp = d.dscp;
            e.dns_magico = d.dns_magico;
            e.dns_ativo = d.dns_ativo;
            e.dns_endereco = a.dupe(u8, d.dns_end_buf[0..d.dns_end_len]) catch "";
            e.dns_erro = d.dns_erro;
            e.web_ativo = d.web_ativo;
            e.web_url = a.dupe(u8, d.web_url_buf[0..d.web_url_len]) catch "";
            if (a.alloc(larper.ipc.Transferencia, vistas.len)) |arr| {
                for (vistas, arr) |*v, *t| t.* = .{
                    .id = v.id,
                    .rid = v.rid,
                    .peer = a.dupe(u8, d.nomeDoPeer(v.rid) orelse "") catch "",
                    .recebendo = v.recebendo,
                    .estado = @tagName(v.estado),
                    .motivo = v.motivo.nome(),
                    .nome = a.dupe(u8, v.nome()) catch "",
                    .total = v.total,
                    .feitos = v.feitos,
                    .bps = v.bps,
                };
                e.transferencias = arr;
            } else |_| {}
            e.pasta_recebidos = d.pasta_recebidos;
            e.escudo = d.escudo;
            e.escudo_portas = a.dupe(u8, d.escudoPortas()) catch "";
            e.escudo_bloqueados = if (m) |x| x.bloqueadosEscudo() else 0;
            e.identidade_ativa = a.dupe(u8, d.perfil_ativo_buf[0..d.perfil_ativo_len]) catch "";
            if (a.alloc([]const u8, d.n_perfis)) |arr| {
                for (0..arr.len) |i| arr[i] = a.dupe(u8, d.perfis[i][0..d.perfis_len[i]]) catch "";
                e.identidades = arr;
            } else |_| {}
            e.aviso = a.dupe(u8, d.aviso) catch return;
            e.aviso_n = d.aviso_n;
            e.aviso_ok = d.aviso_ok;
            e.aviso_cmd = a.dupe(u8, d.aviso_cmd_buf[0..d.aviso_cmd_len]) catch "";
            e.aviso_rede = a.dupe(u8, d.aviso_rede_buf[0..d.aviso_rede_len]) catch "";
            const busca = a.alloc(larper.ipc.Busca, d.busca_n) catch return;
            for (d.busca_itens[0..d.busca_n], 0..) |b, i| {
                const nm = nomeBusca(a, b.nome[0..b.len]) catch "";
                busca[i] = .{
                    .nome = a.dupe(u8, nm) catch "",
                    .membros = b.membros,
                };
            }

            e.busca = busca;
            e.busca_cursor = d.busca_cursor;
            e.busca_ok = d.busca_ok;
            e.busca_erro = d.busca_erro;
            e.busca_versao = d.busca_versao;
            break :blk e;
        };
        // Serializa o JSON já fora da trava para não segurar o daemon em redes grandes.
        const linha = std.json.Stringify.valueAlloc(a, estado, .{}) catch return;
        w.writeAll(linha) catch return;
        w.writeAll("\n") catch return;
        w.flush() catch return;
        ultimo_envio_ms = agoraMono(d.io);
    }
}

/// Mantém a anexação de pé: conecta, fica online e, quando cai, espera e tenta de novo
/// (spec 02 §9.4). Substituída por outra instância, para.
fn manterAnexacao(d: *Daemon, ctx: *Ctx, identidade: ?*const cliente.Identidade) Io.Cancelable!void {
    const id = identidade orelse {
        d.publicar("sem_identidade");
        return;
    };
    var tentativa: u32 = 0;
    while (true) {
        // Desligado pela janela: espera o "ligar".
        {
            try d.trava.lock(d.io);
            defer d.trava.unlock(d.io);
            if (d.desligado) {
                d.conexao = "desligado";
                d.versao += 1;
                d.mudou.broadcast(d.io);
            }
            while (d.desligado) try d.mudou.wait(d.io, &d.trava);
        }
        d.publicar("conectando");
        const fim = umaSessao(d, ctx, id) catch |e| larper.anexacao.Fim{ .caiu = e };
        if (fim == .substituida) {
            d.publicar("parado");
            return;
        }
        d.trava.lockUncancelable(d.io);
        const desligado = d.desligado;
        d.trava.unlock(d.io);
        if (desligado) {
            tentativa = 0;
            continue;
        }
        if (fim == .caiu) std.log.warn("a sessão caiu: {s}", .{@errorName(fim.caiu)});
        d.publicar("espera");
        const s = larper.anexacao.espera(tentativa);
        tentativa += 1;
        try d.io.sleep(.fromSeconds(s), .awake);
    }
}

fn umaSessao(d: *Daemon, ctx: *Ctx, id: *const cliente.Identidade) !larper.anexacao.Fim {
    const host: Io.net.IpAddress = .{ .ip4 = .{ .bytes = id.servidor, .port = porta_padrao } };
    var c: Conexao = .{ .stream = undefined };
    try c.abrir(d.io, host);
    defer c.fechar(d.io);
    // O endereço local desta conexão: é dele que saem a escuta TCP e os candidatos UDP do
    // aceitante (spec 03 §4.1). O `connect` deixa o endereço local no socket.
    if (d.malhaAtual()) |m| m.definirRota(c.stream.socket.address);
    {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        d.conexao_stream = c.stream;
        // Um "desligar" que chegou enquanto conectava.
        if (d.desligado) c.stream.shutdown(d.io, .both) catch {};
    }
    defer {
        d.trava.lockUncancelable(d.io);
        d.conexao_stream = null;
        d.trava.unlock(d.io);
    }
    const chave = rsa.PublicKey.official();
    const sorteio = sessao.Sorteio.novo(d.io, &chave);
    var s = try sessao.abrirCliente(&c.sr.interface, &c.sw.interface, ctx.rx, ctx.tx, &chave, .attach, id.rid, id.credencial(), &sorteio);
    try cliente.entrar(&s, id.nome(), 0);
    var a: larper.anexacao.Anexacao = .{ .io = d.io, .s = &s, .modelo = &d.modelo, .trava = &d.trava, .ao_mudar = aoMudar, .ao_presenca = aoPresenca, .ao_entrar = aoEntrar, .ao_gerir = aoGerir, .ao_criar = aoCriar, .ao_broker = aoBroker, .ao_busca = aoBusca, .ctx = d };
    d.trava.lockUncancelable(d.io);
    d.modelo.eu_rid = id.rid;
    d.anexacao = &a;
    d.trava.unlock(d.io);
    defer {
        // A anexação caiu: os canais com os peers caem junto (spec 03 §7.7).
        if (d.malhaAtual()) |m| m.offline();
        // Quem ainda está mandando algo por ela erra logo, em vez de esperar o TCP desistir.
        c.stream.shutdown(d.io, .both) catch {};
        d.trava.lockUncancelable(d.io);
        d.anexacao = null;
        d.malha_online = false;
        // `a` mora neste quadro: quem a pegou emprestada termina antes de ele sumir.
        while (d.anexacao_usos > 0) d.anexacao_livre.waitUncancelable(d.io, &d.trava);
        d.trava.unlock(d.io);
    }
    return a.rodar();
}

/// Lê os comandos da janela (uma linha JSON cada) e os executa na sessão online.
fn ouvirJanela(d: *Daemon, st: Io.net.Stream) Io.Cancelable!void {
    var rb: [16384]u8 = undefined;
    var sr = st.reader(d.io, &rb);
    while (true) {
        const linha = sr.interface.takeDelimiterExclusive('\n') catch {
            if (sr.err) |e| if (e == error.Canceled) return error.Canceled;
            return;
        };
        sr.interface.toss(1);
        var arena: std.heap.ArenaAllocator = .init(d.gpa);
        defer arena.deinit();
        const cmd = std.json.parseFromSliceLeaky(larper.ipc.Comando, arena.allocator(), linha, .{ .ignore_unknown_fields = true }) catch continue;
        executar(d, cmd);
    }
}

fn executar(d: *Daemon, cmd: larper.ipc.Comando) void {
    const eh = struct {
        fn f(a: []const u8, b: []const u8) bool {
            return std.mem.eql(u8, a, b);
        }
    }.f;
    if (eh(cmd.cmd, "entrar") or eh(cmd.cmd, "sair") or eh(cmd.cmd, "criar") or eh(cmd.cmd, "expulsar") or eh(cmd.cmd, "admin") or eh(cmd.cmd, "excluir") or eh(cmd.cmd, "buscar")) {
        const a = d.usarSessao() orelse return d.responder(cmd.cmd, cmd.rede, false, "Sem conexão com o servidor agora", "No connection to the server right now", .{});
        defer d.soltarSessao();
        if (eh(cmd.cmd, "buscar")) {
            // A janela usa a mudança de `busca_versao` para tirar o giro do botão.
            d.trava.lockUncancelable(d.io);
            d.busca_anexar = cmd.cursor != 0;
            if (cmd.cursor == 0) {
                // Nova busca: a lista antiga não pode aparecer como se fosse o resultado desta.
                d.busca_n = 0;
                d.busca_cursor = 0;
            }
            d.busca_ok = false;
            d.busca_erro = "";
            d.busca_versao += 1;
            d.versao += 1;
            d.trava.unlock(d.io);
            d.mudou.broadcast(d.io);
            a.buscarRedes(cmd.busca, cmd.cursor) catch |e| d.responder(cmd.cmd, cmd.rede, false, "Não deu para buscar redes: {s}", "Couldn't search networks: {s}", .{switch (e) {
                error.BuscaEmAndamento => "já tem uma busca em andamento",
                error.TextoLongo => "texto longo demais",
                else => d.textoErro(e),
            }});
            return;
        }
        if (eh(cmd.cmd, "entrar")) {
            // Quem entra com senha já sabe que a rede é privada; o snapshot do servidor não
            // manda essa informação, então anotamos para o cadeado da janela.
            if (cmd.senha != null) d.marcarPrivada(cmd.rede);
            a.entrarEmRede(cmd.rede, cmd.senha) catch |e| d.responder(cmd.cmd, cmd.rede, false, "Não deu para entrar em {s}: {s}", "Couldn't join {s}: {s}", .{ textoValido(cmd.rede), switch (e) {
                error.Utf8Invalido, error.NomeInvalido, error.Controle => d.traduz("nome com caractere inválido", "the name has an invalid character"),
                else => d.textoErro(e),
            } });
        } else if (eh(cmd.cmd, "sair")) {
            a.sairDeRede(cmd.rede) catch |e| d.responder(cmd.cmd, cmd.rede, false, "Não deu para sair de {s}: {s}", "Couldn't leave {s}: {s}", .{ textoValido(cmd.rede), d.textoErro(e) });
        } else if (eh(cmd.cmd, "expulsar") or eh(cmd.cmd, "admin") or eh(cmd.cmd, "excluir")) {
            const op: larper.controle.Gestao.Operacao = if (eh(cmd.cmd, "excluir"))
                .excluir
            else if (eh(cmd.cmd, "expulsar"))
                .{ .expulsar = cmd.rid }
            else if (cmd.valor orelse true)
                .{ .conceder_admin = cmd.rid }
            else
                .{ .revogar_admin = cmd.rid };
            if (op.alvo()) |rid| if (rid == 0) return d.responder(cmd.cmd, cmd.rede, false, "Falta o peer", "Missing peer", .{});
            a.gerirRede(cmd.rede, op) catch |e| d.responder(cmd.cmd, cmd.rede, false, "Não deu: {s}", "Didn't work: {s}", .{d.textoErro(e)});
        } else {
            if (cmd.senha != null) d.marcarPrivada(cmd.rede) else d.desmarcarPrivada(cmd.rede);
            a.criarRede(cmd.rede, cmd.senha) catch |e| d.responder(cmd.cmd, cmd.rede, false, "Não deu para criar {s}: {s}", "Couldn't create {s}: {s}", .{ textoValido(cmd.rede), switch (e) {
                error.SenhaCurta => d.traduz("a senha precisa de pelo menos 6 caracteres", "the password needs at least 6 characters"),
                error.NomeInvalido, error.Utf8Invalido, error.Controle => d.traduz("nome inválido", "invalid name"),
                else => d.textoErro(e),
            } });
        }
    } else if (eh(cmd.cmd, "ping")) {
        // Sem aviso: o RTT chega pelo estado. O `ping -t` da janela manda um por segundo, e um
        // aviso a cada um seria tomado pela resposta de um diálogo aberto.
        if (d.malhaAtual()) |m| _ = m.pingar(cmd.rid);
    } else if (eh(cmd.cmd, "reconectar")) {
        // A janela já mostra o andamento; um aviso de sucesso aqui fecharia diálogos à toa.
        if (d.malhaAtual()) |m| {
            _ = m.reconectar(cmd.rid);
        } else d.responder(cmd.cmd, cmd.rede, false, "Sem rede virtual agora", "No virtual network right now", .{});
    } else if (eh(cmd.cmd, "permitir") or eh(cmd.cmd, "proibir")) {
        if (cmd.rede.len == 0 or (cmd.rid == 0 and cmd.nome.len == 0)) return d.responder(cmd.cmd, cmd.rede, false, "Falta o peer ou a rede", "Missing peer or network", .{});
        if (!larper.ipc.textoSeguro(cmd.rede, 96) or (cmd.nome.len > 0 and !larper.ipc.textoSeguro(cmd.nome, 96)))
            return d.responder(cmd.cmd, cmd.rede, false, "Nome com caractere inválido", "The name has an invalid character", .{});
        const quem = if (cmd.nome.len > 0) cmd.nome else "o peer";
        if (eh(cmd.cmd, "permitir")) {
            const n = d.permitir(cmd.rede, cmd.rid, cmd.nome, cmd.segundos);
            if (n == 0) return d.responder(cmd.cmd, cmd.rede, false, "Ninguém chamado {s} está em {s} agora: a lista vale pelo RID, então o peer precisa estar na rede", "Nobody called {s} is in {s} right now: the list works by RID, so the peer has to be in the network", .{ quem, cmd.rede });
            if (cmd.segundos > 0)
                d.responder(cmd.cmd, cmd.rede, true, "{s} liberado por {d} min em {s}", "{s} allowed for {d} min in {s}", .{ quem, cmd.segundos / 60, cmd.rede })
            else
                d.responder(cmd.cmd, cmd.rede, true, "{s} entrou na lista de permitidos de {s}", "{s} was added to the allowlist of {s}", .{ quem, cmd.rede });
        } else {
            d.proibir(cmd.rede, cmd.rid, cmd.nome);
            d.responder(cmd.cmd, cmd.rede, true, "{s} saiu da lista de permitidos de {s}", "{s} was removed from the allowlist of {s}", .{ quem, cmd.rede });
        }
        d.pedirPoliticas();
    } else if (eh(cmd.cmd, "liberar")) {
        if (!larper.ipc.textoSeguro(cmd.rede, 96)) return d.responder(cmd.cmd, cmd.rede, false, "Falta a rede", "Missing network", .{});
        d.liberar(cmd.rede);
        d.responder(cmd.cmd, cmd.rede, true, "{s} está aberta para todos de novo", "{s} is open to everyone again", .{cmd.rede});
    } else if (eh(cmd.cmd, "verificar")) {
        d.grupo.concurrent(d.io, verificarEmSegundoPlano, .{d}) catch |e| d.responder(cmd.cmd, cmd.rede, false, "Não deu para verificar: {s}", "Couldn't check: {s}", .{d.textoErro(e)});
    } else if (eh(cmd.cmd, "registrar")) {
        iniciarRegistro(d, cmd.nome, false);
    } else if (eh(cmd.cmd, "desligar")) {
        d.trava.lockUncancelable(d.io);
        d.desligado = true;
        if (d.conexao_stream) |st| st.shutdown(d.io, .both) catch {};
        d.trava.unlock(d.io);
        d.publicar(null);
    } else if (eh(cmd.cmd, "ligar")) {
        d.trava.lockUncancelable(d.io);
        d.desligado = false;
        d.trava.unlock(d.io);
        d.publicar(null);
    } else if (eh(cmd.cmd, "encerrar")) {
        std.log.info("encerrado pela janela", .{});
        d.encerrar(0);
    } else if (eh(cmd.cmd, "lan")) {
        d.trava.lockUncancelable(d.io);
        d.lan = cmd.valor orelse d.lan;
        const ativo = d.lan;
        d.trava.unlock(d.io);
        d.gravarOpcoes() catch |e| return d.responder(cmd.cmd, cmd.rede, false, "Não deu para guardar a opção: {s}", "Couldn't save the option: {s}", .{d.textoErro(e)});
        d.responder(cmd.cmd, cmd.rede, true, "Descoberta de jogos na LAN {s}: vale ao reiniciar o serviço", "LAN game discovery {s}: takes effect when the service restarts", .{if (ativo) d.traduz("ligada", "on") else d.traduz("desligada", "off")});
    } else if (eh(cmd.cmd, "escudo")) {
        if (cmd.nome.len > 0 and !larper.ipc.portasValidas(cmd.nome))
            return d.responder(cmd.cmd, cmd.rede, false, "Portas inválidas: use números de 1 a 65535 separados por vírgula (até 16)", "Invalid ports: use numbers from 1 to 65535 separated by commas (up to 16)", .{});
        d.trava.lockUncancelable(d.io);
        if (cmd.valor) |v| d.escudo = v;
        if (cmd.nome.len > 0) {
            @memcpy(d.escudo_portas_buf[0..cmd.nome.len], cmd.nome);
            d.escudo_portas_len = cmd.nome.len;
        }
        d.aplicarEscudoNaMalha();
        const ativo = d.escudo;
        d.trava.unlock(d.io);
        d.gravarOpcoes() catch |e| return d.responder(cmd.cmd, cmd.rede, false, "Não deu para guardar o escudo: {s}", "Couldn't save the shield: {s}", .{d.textoErro(e)});
        d.responder(cmd.cmd, cmd.rede, true, "Escudo de redes públicas {s}", "Public network shield {s}", .{if (ativo) d.traduz("ligado", "on") else d.traduz("desligado", "off")});
    } else if (eh(cmd.cmd, "trocar_identidade")) {
        trocarIdentidadePelaJanela(d, cmd.nome);
    } else if (eh(cmd.cmd, "nova_identidade")) {
        iniciarRegistro(d, cmd.nome, true);
    } else if (eh(cmd.cmd, "exportar_identidade")) {
        exportarIdentidadePelaJanela(d, cmd.arquivo, cmd.senha);
    } else if (eh(cmd.cmd, "importar_identidade")) {
        importarIdentidadePelaJanela(d, cmd.arquivo, cmd.senha);
    } else if (eh(cmd.cmd, "dscp")) {
        d.trava.lockUncancelable(d.io);
        d.dscp = cmd.valor orelse d.dscp;
        const ativo = d.dscp;
        d.trava.unlock(d.io);
        if (d.malhaAtual()) |m| m.definirDscp(ativo);
        d.gravarOpcoes() catch |e| return d.responder(cmd.cmd, cmd.rede, false, "Não deu para guardar a opção: {s}", "Couldn't save the option: {s}", .{d.textoErro(e)});
        d.responder(cmd.cmd, cmd.rede, true, "Prioridade no roteador (DSCP) {s}", "Router priority (DSCP) {s}", .{if (ativo) d.traduz("ligada", "on") else d.traduz("desligada", "off")});
    } else if (eh(cmd.cmd, "dns")) {
        d.trava.lockUncancelable(d.io);
        d.dns_magico = cmd.valor orelse d.dns_magico;
        const ativo = d.dns_magico;
        d.trava.unlock(d.io);
        const erro = d.aplicarDns();
        d.gravarOpcoes() catch |e| return d.responder(cmd.cmd, cmd.rede, false, "Não deu para guardar a opção: {s}", "Couldn't save the option: {s}", .{d.textoErro(e)});
        if (!ativo)
            d.responder(cmd.cmd, cmd.rede, true, "DNS mágico (.larper) desligado", "Magic DNS (.larper) off", .{})
        else if (erro) |t|
            d.responder(cmd.cmd, cmd.rede, false, "DNS mágico ligado, mas o sistema ainda não usa: {s}", "Magic DNS is on, but the system isn't using it yet: {s}", .{d.textoFalhaDns(t)})
        else
            d.responder(cmd.cmd, cmd.rede, true, "DNS mágico (.larper) ligado", "Magic DNS (.larper) on", .{});
    } else if (eh(cmd.cmd, "web")) {
        d.trava.lockUncancelable(d.io);
        d.web_quer = cmd.valor orelse d.web_quer;
        const ativo = d.web_quer;
        d.trava.unlock(d.io);
        const erro = d.aplicarWeb();
        d.gravarOpcoes() catch |e| return d.responder(cmd.cmd, cmd.rede, false, "Não deu para guardar a opção: {s}", "Couldn't save the option: {s}", .{d.textoErro(e)});
        if (!ativo)
            d.responder(cmd.cmd, cmd.rede, true, "Painel Web local desligado", "Local web panel off", .{})
        else if (erro) |e|
            d.responder(cmd.cmd, cmd.rede, false, "O painel web não abriu na porta {d}: {s}", "The web panel didn't open on port {d}: {s}", .{ d.web_porta, d.textoErro(e) })
        else
            d.responder(cmd.cmd, cmd.rede, true, "Painel Web local ligado", "Local web panel on", .{});
    } else if (eh(cmd.cmd, "pausar")) {
        if (!larper.ipc.textoSeguro(cmd.rede, 96)) return d.responder(cmd.cmd, cmd.rede, false, "Falta a rede (ou o nome tem caractere inválido)", "Missing network (or the name has an invalid character)", .{});
        const pausar = cmd.valor orelse true;
        d.trava.lockUncancelable(d.io);
        d.definirPausadaInterno(cmd.rede, pausar, true);
        d.trava.unlock(d.io);
        d.sincronizarPausadasNaMalha();
        if (pausar)
            d.responder(cmd.cmd, cmd.rede, true, "Rede {s} pausada (sem sair)", "Network {s} paused (still a member)", .{cmd.rede})
        else
            d.responder(cmd.cmd, cmd.rede, true, "Rede {s} retomada", "Network {s} resumed", .{cmd.rede});
    } else if (eh(cmd.cmd, "idioma")) {
        d.ingles.store(eh(cmd.nome, "en"), .monotonic);
    } else if (eh(cmd.cmd, "apelido")) {
        d.atualizarApelidoDns(cmd.rid, cmd.nome);
    } else if (eh(cmd.cmd, "enviar_arquivo")) {
        if (cmd.rid == 0 or cmd.arquivo.len == 0) return d.responder(cmd.cmd, cmd.rede, false, "Informe o peer e o arquivo", "Pick the peer and the file", .{});
        // No Windows o daemon roda elevado: só lê para a janela o que está na pasta do usuário.
        // No Linux ele é o próprio usuário (só com cap_net_admin), e o arquivo pode estar em
        // qualquer disco dele.
        var cb: [larper.ipc.max_caminho]u8 = undefined;
        const caminho = if (builtin.os.tag == .windows)
            larper.ipc.confinarCaminho(d.io, d.pasta_usuario, cmd.arquivo, &cb) catch |e|
                return d.responder(cmd.cmd, cmd.rede, false, "Arquivo recusado ({s}): escolha um arquivo dentro da sua pasta de usuário", "File refused ({s}): pick a file inside your user folder", .{d.textoErro(e)})
        else
            cmd.arquivo;
        const arq_dup = d.gpa.dupe(u8, caminho) catch return d.responder(cmd.cmd, cmd.rede, false, "Sem memória", "Out of memory", .{});
        d.grupo.concurrent(d.io, tarefaEnviarArquivo, .{ d, cmd.rid, arq_dup }) catch {
            d.gpa.free(arq_dup);
            return d.responder(cmd.cmd, cmd.rede, false, "Não deu para iniciar o envio", "Couldn't start sending", .{});
        };
    } else if (eh(cmd.cmd, "aceitar_arquivo")) {
        const m = d.malhaAtual() orelse return d.responder(cmd.cmd, "", false, "O motor ainda não está no ar", "The engine isn't up yet", .{});
        m.aceitarArquivo(cmd.rid, cmd.id) catch |e| {
            const msg = switch (e) {
                error.Desconhecida, error.ForaDeHora => "a oferta já não está mais de pé",
                else => @errorName(e),
            };
            return d.responder(cmd.cmd, "", false, "Não deu para aceitar o arquivo: {s}", "Couldn't accept the file: {s}", .{msg});
        };
    } else if (eh(cmd.cmd, "cancelar_arquivo")) {
        if (d.malhaAtual()) |m| _ = m.cancelarArquivo(cmd.rid, cmd.id, cmd.recebendo);
    } else if (eh(cmd.cmd, "dispensar_arquivo")) {
        if (d.malhaAtual()) |m| m.dispensarArquivo(cmd.rid, cmd.id, cmd.recebendo);
    } else if (eh(cmd.cmd, "testar_relay")) {
        d.trava.lockUncancelable(d.io);
        const ja = d.testando_relay;
        if (!ja) d.testando_relay = true;
        d.trava.unlock(d.io);
        if (ja) return d.responder(cmd.cmd, cmd.rede, false, "Já existe um teste de relay em andamento", "A relay test is already running", .{});
        d.responder(cmd.cmd, cmd.rede, true, "Iniciando teste de self-ping pelo relay oficial…", "Starting the self-ping test through the official relay…", .{});
        d.grupo.concurrent(d.io, tarefaTestarRelay, .{d}) catch {
            d.trava.lockUncancelable(d.io);
            d.testando_relay = false;
            d.trava.unlock(d.io);
            return d.responder(cmd.cmd, cmd.rede, false, "Não deu para iniciar o teste de relay", "Couldn't start the relay test", .{});
        };
    }
}

/// A tabela do DNS mágico. Os nomes que vêm do servidor só valem para peers de redes que este
/// computador sabe que pedem senha: num lobby público, qualquer um poderia se registrar como
/// "amigo" e capturar `amigo.larper`. Os apelidos que você deu (por RID) valem em qualquer rede
/// e vêm antes.
fn tabelaDns(p: *anyopaque, out: []larper.dns.Entrada) []larper.dns.Entrada {
    const d: *Daemon = @ptrCast(@alignCast(p));
    d.trava.lockUncancelable(d.io);
    defer d.trava.unlock(d.io);
    var n: usize = 0;
    if (d.modelo.vip) |vip| {
        if (n < out.len) if (larper.dns.Entrada.init("eu", vip)) |e| {
            out[n] = e;
            n += 1;
        };
        if (n < out.len and d.nome.len > 0) if (larper.dns.Entrada.init(d.nome, vip)) |e| {
            out[n] = e;
            n += 1;
        };
    }
    for (d.apelidos[0..d.n_apelidos]) |ap| {
        if (n >= out.len or ap.len == 0) continue;
        for (d.modelo.peers.items) |pe| if (pe.rid == ap.rid) {
            if (larper.dns.Entrada.init(ap.buf[0..ap.len], pe.vip)) |e| {
                out[n] = e;
                n += 1;
            }
            break;
        };
    }
    // Só os nomes de redes privadas: num lobby público, um estranho pegaria o nome do amigo.
    // Privada é a que este computador sabe (entrou ou criou com senha) ou a que tem admin.
    var privadas: [64][16]u8 = undefined;
    var np: usize = 0;
    for (d.modelo.redes.items) |r| {
        if (np == privadas.len) break;
        const sabida = for (d.privadas[0..d.n_privadas]) |*pv| {
            if (std.mem.eql(u8, pv.buf[0..pv.len], r.nome)) break true;
        } else false;
        if (sabida or d.modelo.temAdmin(r.nid)) {
            privadas[np] = r.nid;
            np += 1;
        }
    }
    for (d.modelo.associacoes.items) |as| {
        if (n >= out.len) break;
        if (as.rid == d.modelo.eu_rid or as.papel == .pendente) continue;
        const privada = for (privadas[0..np]) |nid| {
            if (std.mem.eql(u8, &nid, &as.nid)) break true;
        } else false;
        if (!privada) continue;
        for (d.modelo.peers.items) |pe| if (pe.rid == as.rid) {
            if (larper.dns.Entrada.init(pe.nome, pe.vip)) |e| {
                out[n] = e;
                n += 1;
            }
            break;
        };
    }
    return out[0..n];
}

fn webEstadoJson(p: *anyopaque, a: std.mem.Allocator) ?[]u8 {
    const d: *Daemon = @ptrCast(@alignCast(p));
    const m = d.malhaAtual();
    var vb: [256]larper.malha.Vinculo = undefined;
    const vinculos = if (m) |x| x.vinculos(&vb) else vb[0..0];
    var ib: [1024]u64 = undefined;
    const inalc = if (m) |x| x.inalcancaveis(&ib) else ib[0..0];
    const estado: larper.ipc.Estado = blk: {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        var pv_buf: [64][]const u8 = undefined;
        const pv = d.privadasSlice(&pv_buf);
        var pa_buf: [32][]const u8 = undefined;
        const pa = d.pausadasSlice(&pa_buf);
        const srv = if (d.anexacao) |ax| ax.servidorRtt() else 0;
        var e = larper.ipc.deModelo(a, d.conexao, d.nome, &d.modelo, vinculos, inalc, agoraMono(d.io), srv, pv, pa) catch return null;
        e.rede_virtual = d.rede_virtual;
        e.escudo = d.escudo;
        e.escudo_bloqueados = if (m) |x| x.bloqueadosEscudo() else 0;
        e.dns_ativo = d.dns_ativo;
        break :blk e;
    };
    return std.json.Stringify.valueAlloc(a, estado, .{}) catch null;
}

fn webPingar(p: *anyopaque, rid: u64) bool {
    const d: *Daemon = @ptrCast(@alignCast(p));
    // Só peers do modelo: um RID qualquer abriria uma demanda de canal na malha.
    const conhecido = blk: {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        if (rid == d.modelo.eu_rid) break :blk false;
        break :blk d.nomeDoPeer(rid) != null;
    };
    if (!conhecido) return false;
    const m = d.malhaAtual() orelse return false;
    return m.pingar(rid);
}

fn webAlternar(p: *anyopaque) void {
    const d: *Daemon = @ptrCast(@alignCast(p));
    d.trava.lockUncancelable(d.io);
    d.desligado = !d.desligado;
    if (d.desligado) if (d.conexao_stream) |st| st.shutdown(d.io, .both) catch {};
    d.trava.unlock(d.io);
    d.publicar(null);
}

fn tarefaEnviarArquivo(d: *Daemon, rid: u64, caminho: []u8) Io.Cancelable!void {
    defer d.gpa.free(caminho);
    const m = d.malhaAtual() orelse {
        d.avisar(false, "Sem malha ativa para enviar arquivo", "The engine isn't up yet to send the file", .{});
        return;
    };
    // Como a transferência terminou fica na lista (e nos avisos de `aoTransferencia`); aqui
    // só o que impediu até de oferecer.
    m.enviarArquivo(rid, caminho) catch |e| {
        if (e == error.Canceled) return;
        const msg = switch (e) {
            error.SemCanal => "ainda sem túnel com esse peer (abrindo agora: tente de novo em instantes)",
            error.FileNotFound => "arquivo não encontrado",
            error.NaoEhArquivo, error.IsDir => "isso não é um arquivo",
            error.AccessDenied, error.PermissionDenied => "sem permissão para ler o arquivo",
            error.NomeInvalido => "nome de arquivo longo demais",
            error.Grande => "arquivo grande demais",
            error.Cheia => "transferências demais ao mesmo tempo: dispense as que terminaram",
            else => @errorName(e),
        };
        d.avisar(false, "Não deu para enviar o arquivo: {s}", "Couldn't send the file: {s}", .{msg});
    };
}

/// O que vira aviso numa transferência. A oferta que chega não: a janela mostra o cartão com
/// aceitar e recusar, e a notificação do sistema.
fn aoTransferencia(p: ?*anyopaque, av: larper.transferencia.Aviso) void {
    const d: *Daemon = @ptrCast(@alignCast(p.?));
    const nome = av.vista.nome();
    switch (av.tipo) {
        .oferta => d.publicar(null),
        .recebido => d.avisar(true, "Arquivo recebido: {s} (em {s})", "File received: {s} (in {s})", .{ nome, d.pasta_recebidos }),
        .entregue => d.avisar(true, "Arquivo entregue: {s}", "File delivered: {s}", .{nome}),
        .recusado => d.avisar(false, "O outro lado recusou {s}", "The other side declined {s}", .{nome}),
        .falhou => d.avisar(false, "A transferência de {s} não terminou", "The transfer of {s} didn't finish", .{nome}),
    }
}

fn tarefaTestarRelay(d: *Daemon) Io.Cancelable!void {
    defer {
        d.trava.lockUncancelable(d.io);
        d.testando_relay = false;
        d.trava.unlock(d.io);
    }
    var resumo_buf: [220]u8 = undefined;
    const res = executarTesteRelay(d.io, d.gpa, d.dados, host_oficial, &resumo_buf, null) catch |e| {
        const motivo = explicar(e);
        d.avisar(false, "Teste de relay falhou: {s}", "Relay test failed: {s}", .{if (motivo.len > 0) motivo else d.textoErro(e)});
        return;
    };
    d.avisar(true, "{s}", "{s}", .{res});
}

fn testarRelayCli(ctx: *Ctx) anyerror!void {
    var resumo_buf: [220]u8 = undefined;
    const res = try executarTesteRelay(ctx.io, ctx.gpa, ctx.dados, ctx.op.host, &resumo_buf, ctx.out);
    try ctx.out.print("\nResultado: {s}\n", .{res});
    try ctx.out.flush();
}

/// Garante uma identidade de sonda em `<dir>/<arq>`: registra uma vez (em `host`) e reaproveita
/// depois.
fn obterIdentidadeSonda(io: Io, gpa: std.mem.Allocator, dir: []const u8, arq: []const u8, nome: []const u8, host: Io.net.IpAddress, id: *cliente.Identidade, relato: ?*Io.Writer) !void {
    var path_buf: [1100]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ dir, arq });
    if (Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 * 1024))) |txt| {
        defer {
            std.crypto.secureZero(u8, txt);
            gpa.free(txt);
        }
        if (cliente.Identidade.ler(txt)) |parsed| {
            id.* = parsed;
            return;
        } else |_| {}
    } else |_| {}
    const rx = try gpa.alloc(u8, larper.channel.max_frame);
    defer gpa.free(rx);
    const tx = try gpa.alloc(u8, larper.channel.max_frame);
    defer gpa.free(tx);
    try fazerRegistro(io, rx, tx, nome, host, id, relato);
    var wbuf: [16384]u8 = undefined;
    defer std.crypto.secureZero(u8, &wbuf);
    var w: Io.Writer = .fixed(&wbuf);
    try id.escrever(&w);
    try gravarAtomico(io, path, w.buffered(), permissaoPrivada());
}

/// O que chega às sondas do teste: o broker vai para a malha de cada uma, e os resultados de
/// criar, entrar e gerir acordam quem espera por eles.
const Sonda = struct {
    malha: *larper.malha.Malha,
    criar: ResultadoAvulso,
    entrar: ResultadoAvulso,
    gerir: ResultadoAvulso,

    fn de(p: ?*anyopaque) *Sonda {
        return @ptrCast(@alignCast(p.?));
    }

    fn aoBroker(p: ?*anyopaque, msg: *const controle.DoServidor) void {
        de(p).malha.aoBroker(msg);
    }

    fn aoCriar(p: ?*anyopaque, nome: []const u8, r: larper.anexacao.Resultado) void {
        ResultadoAvulso.ao(&de(p).criar, nome, r);
    }

    fn aoEntrar(p: ?*anyopaque, nome: []const u8, r: larper.anexacao.Resultado) void {
        ResultadoAvulso.ao(&de(p).entrar, nome, r);
    }

    fn aoGerir(p: ?*anyopaque, nome: []const u8, _: controle.Acao, r: larper.anexacao.Resultado) void {
        ResultadoAvulso.ao(&de(p).gerir, nome, r);
    }
};

/// Exclui a sala do teste e espera o servidor confirmar (até 10 s).
fn excluirSala(io: Io, ax: *larper.anexacao.Anexacao, res: *ResultadoAvulso, sala: []const u8, relato: ?*Io.Writer) void {
    ax.gerirRede(sala, .excluir) catch |e| {
        std.log.warn("não deu para excluir a sala de teste {s}: {s}", .{ sala, @errorName(e) });
        return;
    };
    const veio = res.esperar(io, 10) catch false;
    if (!veio or !res.ok) std.log.warn("a sala de teste {s} pode ter ficado no servidor: {s}", .{ sala, if (veio) res.texto() else "sem resposta" });
    if (relato) |o| {
        o.print("sala \"{s}\" {s}\n", .{ sala, if (veio and res.ok) "excluída" else "talvez não excluída" }) catch {};
        o.flush() catch {};
    }
}

/// Teste automático de self-ping passando pelo Relay oficial (TCP 17302):
/// sobe 2 identidades de sonda independentes (não derruba o daemon principal), cria uma sala
/// privada temporária, conecta A → B em modo `so_relay = true`, dispara pings reais e sai.
/// `host_txt` é o servidor onde as sondas se registram na primeira vez.
fn executarTesteRelay(io: Io, gpa: std.mem.Allocator, dados: []const u8, host_txt: []const u8, out_resumo: *[220]u8, relato: ?*Io.Writer) ![]const u8 {
    const host = try Io.net.IpAddress.parse(host_txt, porta_padrao);
    var dir_buf: [1024]u8 = undefined;
    const dir = try std.fmt.bufPrint(&dir_buf, "{s}/teste-relay", .{dados});
    Io.Dir.cwd().createDirPath(io, dir) catch {};
    // Um teste por vez: a janela e a linha de comando usam as mesmas sondas, e duas sessões
    // com a mesma identidade derrubam uma à outra no servidor.
    var tb: [1100]u8 = undefined;
    const trava_path = try std.fmt.bufPrint(&tb, "{s}/.trava", .{dir});
    const trava = Io.Dir.cwd().createFile(io, trava_path, .{ .truncate = false, .lock = .exclusive, .lock_nonblocking = true, .permissions = permissaoPrivada() }) catch |e|
        return if (e == error.WouldBlock) error.TesteEmAndamento else e;
    defer trava.close(io);

    const id_a = try gpa.create(cliente.Identidade);
    defer gpa.destroy(id_a);
    const id_b = try gpa.create(cliente.Identidade);
    defer gpa.destroy(id_b);

    var rbytes: [4]u8 = undefined;
    io.random(&rbytes);
    const rnd = std.mem.readInt(u32, &rbytes, .little);
    var na_buf: [32]u8 = undefined;
    var nb_buf: [32]u8 = undefined;
    const na = try std.fmt.bufPrint(&na_buf, "larper-probeA-{x:0>4}", .{rnd & 0xffff});
    const nb = try std.fmt.bufPrint(&nb_buf, "larper-probeB-{x:0>4}", .{(rnd >> 16) & 0xffff});

    if (relato) |o| {
        try o.writeAll("preparando 2 identidades de teste (sem desconectar o daemon principal)...\n");
        try o.flush();
    }
    try obterIdentidadeSonda(io, gpa, dir, "probe_a.txt", na, host, id_a, relato);
    try obterIdentidadeSonda(io, gpa, dir, "probe_b.txt", nb, host, id_b, relato);

    // Conecta A e B ao servidor de cada uma.
    const rx_a = try gpa.alloc(u8, larper.channel.max_frame);
    defer gpa.free(rx_a);
    const tx_a = try gpa.alloc(u8, larper.channel.max_frame);
    defer gpa.free(tx_a);
    const rx_b = try gpa.alloc(u8, larper.channel.max_frame);
    defer gpa.free(rx_b);
    const tx_b = try gpa.alloc(u8, larper.channel.max_frame);
    defer gpa.free(tx_b);

    var ca: Conexao = .{ .stream = undefined };
    try ca.abrir(io, .{ .ip4 = .{ .bytes = id_a.servidor, .port = porta_padrao } });
    defer ca.fechar(io);
    var cb: Conexao = .{ .stream = undefined };
    try cb.abrir(io, .{ .ip4 = .{ .bytes = id_b.servidor, .port = porta_padrao } });
    defer cb.fechar(io);

    const chave = rsa.PublicKey.official();
    const sra = sessao.Sorteio.novo(io, &chave);
    var sa = try sessao.abrirCliente(&ca.sr.interface, &ca.sw.interface, rx_a, tx_a, &chave, .attach, id_a.rid, id_a.credencial(), &sra);
    try cliente.entrar(&sa, id_a.nome(), 0);

    const srb = sessao.Sorteio.novo(io, &chave);
    var sb = try sessao.abrirCliente(&cb.sr.interface, &cb.sw.interface, rx_b, tx_b, &chave, .attach, id_b.rid, id_b.credencial(), &srb);
    try cliente.entrar(&sb, id_b.nome(), 0);

    var mod_a: larper.anexacao.Modelo = .init(gpa);
    defer mod_a.deinit();
    mod_a.eu_rid = id_a.rid;
    var tr_a: Io.Mutex = .init;
    var mod_b: larper.anexacao.Modelo = .init(gpa);
    defer mod_b.deinit();
    mod_b.eu_rid = id_b.rid;
    var tr_b: Io.Mutex = .init;

    const malha_a = try gpa.create(larper.malha.Malha);
    defer gpa.destroy(malha_a);
    const malha_b = try gpa.create(larper.malha.Malha);
    defer gpa.destroy(malha_b);
    malha_a.* = .{ .io = io, .gpa = gpa, .rid = id_a.rid, .nome = id_a.nome(), .credencial = id_a.credencial(), .chave = chave, .modelo = &mod_a, .modelo_trava = &tr_a, .discar = true, .so_relay = true };
    defer malha_a.deinit();
    malha_b.* = .{ .io = io, .gpa = gpa, .rid = id_b.rid, .nome = id_b.nome(), .credencial = id_b.credencial(), .chave = chave, .modelo = &mod_b, .modelo_trava = &tr_b, .discar = false, .so_relay = true };
    defer malha_b.deinit();

    var sonda_a: Sonda = .{ .malha = malha_a, .criar = .{ .io = io }, .entrar = .{ .io = io }, .gerir = .{ .io = io } };
    var sonda_b: Sonda = .{ .malha = malha_b, .criar = .{ .io = io }, .entrar = .{ .io = io }, .gerir = .{ .io = io } };
    var ax_a: larper.anexacao.Anexacao = .{ .io = io, .s = &sa, .modelo = &mod_a, .trava = &tr_a, .ao_criar = Sonda.aoCriar, .ao_gerir = Sonda.aoGerir, .ao_broker = Sonda.aoBroker, .ctx = &sonda_a };
    var ax_b: larper.anexacao.Anexacao = .{ .io = io, .s = &sb, .modelo = &mod_b, .trava = &tr_b, .ao_entrar = Sonda.aoEntrar, .ao_gerir = Sonda.aoGerir, .ao_broker = Sonda.aoBroker, .ctx = &sonda_b };

    var fa = try io.concurrent(rodarSessao, .{&ax_a});
    defer _ = fa.cancel(io);
    var fb = try io.concurrent(rodarSessao, .{&ax_b});
    defer _ = fb.cancel(io);

    // Espera ambos ficarem online (até 15 s).
    for (0..300) |_| {
        if (ax_a.online.load(.acquire) and ax_b.online.load(.acquire)) break;
        try io.sleep(.fromMilliseconds(50), .awake);
    }
    if (!ax_a.online.load(.acquire) or !ax_b.online.load(.acquire)) return error.Timeout;

    const vip_a = blk: {
        tr_a.lockUncancelable(io);
        defer tr_a.unlock(io);
        break :blk mod_a.vip orelse return error.SemVip;
    };
    const vip_b = blk: {
        tr_b.lockUncancelable(io);
        defer tr_b.unlock(io);
        break :blk mod_b.vip orelse return error.SemVip;
    };
    malha_a.online(&ax_a, vip_a);
    malha_b.online(&ax_b, vip_b);

    // O nome da sala e a senha saem cada um do seu sorteio: a senha não se deduz do nome.
    io.random(&rbytes);
    var sala_buf: [48]u8 = undefined;
    const sala = try std.fmt.bufPrint(&sala_buf, "larper-test-{x:0>8}", .{std.mem.readInt(u32, &rbytes, .little)});
    var sorteio_senha: [12]u8 = undefined;
    io.random(&sorteio_senha);
    const senha = std.fmt.bytesToHex(sorteio_senha, .lower);
    if (relato) |o| {
        try o.print("A ({d}.{d}.{d}.{d}) e B ({d}.{d}.{d}.{d}) online; criando sala temporária \"{s}\"...\n", .{ vip_a[0], vip_a[1], vip_a[2], vip_a[3], vip_b[0], vip_b[1], vip_b[2], vip_b[3], sala });
        try o.flush();
    }
    try ax_a.criarRede(sala, &senha);
    if (!try sonda_a.criar.esperar(io, 15)) return error.SemResposta;
    if (!sonda_a.criar.ok) {
        if (relato) |o| o.print("  {s}\n", .{sonda_a.criar.texto()}) catch {};
        return error.CriacaoRecusada;
    }
    // A sala existe: daqui em diante, sai excluída por qualquer caminho.
    defer excluirSala(io, &ax_a, &sonda_a.gerir, sala, relato);
    try ax_b.entrarEmRede(sala, &senha);
    if (!try sonda_b.entrar.esperar(io, 15)) return error.SemResposta;
    if (!sonda_b.entrar.ok) {
        if (relato) |o| o.print("  {s}\n", .{sonda_b.entrar.texto()}) catch {};
        return error.EntradaRecusada;
    }

    var ma_task = try io.concurrent(larper.malha.Malha.rodar, .{malha_a});
    defer _ = ma_task.cancel(io) catch {};
    var mb_task = try io.concurrent(larper.malha.Malha.rodar, .{malha_b});
    defer _ = mb_task.cancel(io) catch {};

    if (relato) |o| {
        try o.writeAll("negociando canal pelo Relay oficial...\n");
        try o.flush();
    }
    var abriu = false;
    var vb: [8]larper.malha.Vinculo = undefined;
    for (0..120) |_| { // até 30 s
        const vs = malha_a.vinculos(&vb);
        for (vs) |v| if (v.rid == id_b.rid) {
            abriu = true;
            break;
        };
        if (abriu) break;
        try io.sleep(.fromMilliseconds(250), .awake);
    }
    if (!abriu) return error.SemCaminhoRelay;

    // Cinco medições novas pelo canal de relay. O RTT do vínculo guarda o último valor, então
    // só conta a resposta a um ping já disparado: o `pingar` só começa uma medição quando não
    // há outra pendente (e uma pendente só expira depois de 3 s). Quando ele volta a aceitar
    // antes disso, a medição anterior foi respondida, e o RTT do vínculo é o dela.
    var soma: u64 = 0;
    var ok_n: u32 = 0;
    var min_ms: u32 = std.math.maxInt(u32);
    var max_ms: u32 = 0;
    var desde: ?i64 = null;
    var voltas: u32 = 0;
    while (ok_n < 5 and voltas < 75) : (voltas += 1) { // até ~15 s
        const agora = agoraMono(io);
        if (malha_a.pingar(id_b.rid)) {
            if (desde) |t0| if (agora - t0 < 2900) {
                try io.sleep(.fromMilliseconds(20), .awake);
                const vs = malha_a.vinculos(&vb);
                for (vs) |v| if (v.rid == id_b.rid and v.rtt_ms > 0) {
                    soma += v.rtt_ms;
                    min_ms = @min(min_ms, v.rtt_ms);
                    max_ms = @max(max_ms, v.rtt_ms);
                    ok_n += 1;
                    if (relato) |o| {
                        try o.print("  ping relay: {d} ms\n", .{v.rtt_ms});
                        try o.flush();
                    }
                    break;
                };
            };
            desde = agora;
        }
        try io.sleep(.fromMilliseconds(200), .awake);
    }
    if (ok_n == 0) return error.SemRespostaPing;
    const med: u32 = @intCast(soma / ok_n);
    return try std.fmt.bufPrint(out_resumo, "Self-ping pelo Relay oficial OK: {d}/5 · mín {d} / méd {d} / máx {d} ms", .{ ok_n, min_ms, med, max_ms });
}

/// Os registros pedidos pela janela rodam numa tarefa do serviço: levam até 40 s, e a leitura
/// dos comandos (cancelada quando a janela fecha) não fica presa neles.
fn iniciarRegistro(d: *Daemon, nome: []const u8, nova: bool) void {
    if (nome.len == 0) return d.responder(if (nova) "nova_identidade" else "registrar", "", false, "Digite o nome {s}", "Enter the name {s}", .{if (nova) "da nova identidade" else "deste computador"});
    const copia = d.gpa.dupe(u8, nome) catch return d.responder(if (nova) "nova_identidade" else "registrar", "", false, "Sem memória", "Out of memory", .{});
    d.grupo.concurrent(d.io, tarefaRegistro, .{ d, copia, nova }) catch {
        d.gpa.free(copia);
        d.responder(if (nova) "nova_identidade" else "registrar", "", false, "Não deu para iniciar o registro", "Couldn't start the registration", .{});
    };
}

fn tarefaRegistro(d: *Daemon, nome: []u8, nova: bool) Io.Cancelable!void {
    defer d.gpa.free(nome);
    if (nova) novaIdentidadePelaJanela(d, nome) else registrarPelaJanela(d, nome);
}

/// Registra `nome` no servidor oficial com buffers próprios: os da sessão (`ctx.rx`/`ctx.tx`)
/// estão em uso pela anexação, e dividi-los estragaria a sessão viva.
fn registrarNovo(d: *Daemon, nome: []const u8, id: *cliente.Identidade) !void {
    const rx = try d.gpa.alloc(u8, larper.channel.max_frame);
    defer {
        std.crypto.secureZero(u8, rx);
        d.gpa.free(rx);
    }
    const tx = try d.gpa.alloc(u8, larper.channel.max_frame);
    defer {
        std.crypto.secureZero(u8, tx);
        d.gpa.free(tx);
    }
    const host = Io.net.IpAddress.parse(host_oficial, porta_padrao) catch unreachable;
    try relay.comPrazo(d.io, .fromSeconds(40), fazerRegistro, .{ d.io, rx, tx, nome, host, id, null });
}

fn motivoRegistro(e: anyerror) []const u8 {
    return switch (e) {
        error.Recusado => "o servidor recusou",
        error.Timeout => "o servidor não respondeu",
        error.NomeInvalido, error.Utf8Invalido, error.Controle => "nome inválido",
        else => @errorName(e),
    };
}

fn trocarIdentidadePelaJanela(d: *Daemon, perfil: []const u8) void {
    const rid = larper.ipc.ridDoPerfil(perfil) orelse return d.responder("trocar_identidade", "", false, "Escolha uma identidade", "Pick an identity", .{});
    var src_buf: [1200]u8 = undefined;
    const src_path = std.fmt.bufPrint(&src_buf, "{s}/identidades/{s}.txt", .{ d.dados, perfil }) catch return;
    var raw_buf: [16384]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw_buf);
    const raw = Io.Dir.cwd().readFile(d.io, src_path, &raw_buf) catch return d.responder("trocar_identidade", "", false, "Identidade {s} não encontrada", "Identity {s} not found", .{perfil});
    var parsed = cliente.Identidade.ler(raw) catch return d.responder("trocar_identidade", "", false, "Arquivo da identidade {s} inválido", "The identity file {s} is invalid", .{perfil});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&parsed));
    if (parsed.rid != rid) return d.responder("trocar_identidade", "", false, "O arquivo do perfil {s} é de outro RID ({d}); não troquei", "The profile file {s} belongs to another RID ({d}); not switching", .{ perfil, parsed.rid });
    // A atual vai para os perfis antes de sair de `identidade.txt`; sem isso, não troca.
    d.arquivarIdentidadeAtual() catch |e| return d.responder("trocar_identidade", "", false, "Não deu para guardar a identidade atual antes de trocar: {s}", "Couldn't save the current identity before switching: {s}", .{d.textoErro(e)});
    gravarIdentidade(d.io, d.dados, raw) catch |e| return d.responder("trocar_identidade", "", false, "Não deu para trocar a identidade: {s}", "Couldn't switch the identity: {s}", .{d.textoErro(e)});
    d.responder("trocar_identidade", "", true, "Identidade trocada para {s} — reiniciando…", "Identity switched to {s} — restarting…", .{parsed.nome()});
    d.io.sleep(.fromMilliseconds(150), .awake) catch {};
    d.encerrar(codigo_reiniciar);
}

fn novaIdentidadePelaJanela(d: *Daemon, nome: []const u8) void {
    d.trava.lockUncancelable(d.io);
    if (d.registrando) {
        d.trava.unlock(d.io);
        return d.responder("nova_identidade", "", false, "Já tem um registro em andamento", "A registration is already in progress", .{});
    }
    d.registrando = true;
    d.trava.unlock(d.io);
    defer {
        d.trava.lockUncancelable(d.io);
        d.registrando = false;
        d.trava.unlock(d.io);
    }
    const nova = d.gpa.create(cliente.Identidade) catch return d.responder("nova_identidade", "", false, "Sem memória", "Out of memory", .{});
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(nova));
        d.gpa.destroy(nova);
    }
    registrarNovo(d, nome, nova) catch |e| return d.responder("nova_identidade", "", false, "O registro falhou: {s}", "Registration failed: {s}", .{motivoRegistro(e)});
    var buf: [16384]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    var w: Io.Writer = .fixed(&buf);
    nova.escrever(&w) catch return d.responder("nova_identidade", "", false, "Erro ao serializar a nova identidade", "Couldn't serialize the new identity", .{});
    const txt = w.buffered();
    // A credencial nova vai para o disco antes de tudo: se algo falhar depois, ela não se perde.
    d.salvarPerfil(nova.rid, nova.nome(), txt) catch |e| return d.responder("nova_identidade", "", false, "Registrada (RID {d}), mas não deu para guardar o perfil: {s}", "Registered (RID {d}), but couldn't save the profile: {s}", .{ nova.rid, d.textoErro(e) });
    d.arquivarIdentidadeAtual() catch |e| return d.responder("nova_identidade", "", false, "Não deu para guardar a identidade atual: {s} (a nova ficou nos perfis)", "Couldn't save the current identity: {s} (the new one was kept in the profiles)", .{d.textoErro(e)});
    gravarIdentidade(d.io, d.dados, txt) catch |e| return d.responder("nova_identidade", "", false, "Não deu para ativar a nova identidade: {s} (ela ficou nos perfis)", "Couldn't activate the new identity: {s} (it was kept in the profiles)", .{d.textoErro(e)});
    d.responder("nova_identidade", "", true, "Nova identidade {s} ({d}.{d}.{d}.{d}) — reiniciando…", "New identity {s} ({d}.{d}.{d}.{d}) — restarting…", .{ nova.nome(), nova.vip[0], nova.vip[1], nova.vip[2], nova.vip[3] });
    d.io.sleep(.fromMilliseconds(150), .awake) catch {};
    d.encerrar(codigo_reiniciar);
}

fn exportarIdentidadePelaJanela(d: *Daemon, arquivo: []const u8, senha_opt: ?[]const u8) void {
    const senha = senha_opt orelse return d.responder("exportar_identidade", "", false, "Digite uma senha (mín. 8 caracteres)", "Enter a password (at least 8 characters)", .{});
    if (senha.len < 8) return d.responder("exportar_identidade", "", false, "A senha precisa de pelo menos 8 caracteres", "The password needs at least 8 characters", .{});
    var dest_buf: [larper.ipc.max_caminho]u8 = undefined;
    const destino = if (arquivo.len > 0)
        larper.ipc.confinarCaminho(d.io, d.pasta_usuario, arquivo, &dest_buf) catch |e|
            return d.responder("exportar_identidade", "", false, "Caminho recusado ({s}): escolha um arquivo dentro da sua pasta de usuário", "Path refused ({s}): pick a file inside your user folder", .{d.textoErro(e)})
    else blk: {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        const perfil = if (d.perfil_ativo_len > 0) d.perfil_ativo_buf[0..d.perfil_ativo_len] else "identidade";
        break :blk std.fmt.bufPrint(&dest_buf, "{s}/backup-{s}.larperid", .{ d.dados, perfil }) catch return;
    };
    var id_buf: [1024]u8 = undefined;
    const id_path = std.fmt.bufPrint(&id_buf, "{s}/identidade.txt", .{d.dados}) catch return;
    var plano_buf: [larper.cofre.max_plano]u8 = undefined;
    defer std.crypto.secureZero(u8, &plano_buf);
    const plano = Io.Dir.cwd().readFile(d.io, id_path, &plano_buf) catch return d.responder("exportar_identidade", "", false, "Nenhuma identidade ativa para exportar", "No active identity to export", .{});
    const cofre = larper.cofre.cifrar(d.io, d.gpa, plano, senha) catch |e| return d.responder("exportar_identidade", "", false, "Falha ao cifrar backup: {s}", "Couldn't encrypt the backup: {s}", .{d.textoErro(e)});
    defer d.gpa.free(cofre);
    gravarAtomico(d.io, destino, cofre, permissaoPrivada()) catch |e|
        return d.responder("exportar_identidade", "", false, "Não deu para gravar {s}: {s}", "Couldn't write {s}: {s}", .{ destino, d.textoErro(e) });
    d.responder("exportar_identidade", "", true, "Backup cifrado salvo em {s}", "Encrypted backup saved to {s}", .{destino});
}

fn importarIdentidadePelaJanela(d: *Daemon, arquivo: []const u8, senha_opt: ?[]const u8) void {
    if (arquivo.len == 0) return d.responder("importar_identidade", "", false, "Informe o caminho do arquivo de backup", "Enter the backup file path", .{});
    const senha = senha_opt orelse return d.responder("importar_identidade", "", false, "Digite a senha do backup", "Enter the backup password", .{});
    var orig_buf: [larper.ipc.max_caminho]u8 = undefined;
    const origem = larper.ipc.confinarCaminho(d.io, d.pasta_usuario, arquivo, &orig_buf) catch |e|
        return d.responder("importar_identidade", "", false, "Caminho recusado ({s}): escolha um arquivo dentro da sua pasta de usuário", "Path refused ({s}): pick a file inside your user folder", .{d.textoErro(e)});
    var cofre_buf: [larper.cofre.max_plano + 4096]u8 = undefined;
    const cofre = lerSemLink(d.io, origem, &cofre_buf) catch return d.responder("importar_identidade", "", false, "Arquivo não encontrado: {s}", "File not found: {s}", .{origem});
    const plano = larper.cofre.decifrar(d.io, d.gpa, cofre, senha) catch return d.responder("importar_identidade", "", false, "Senha errada ou arquivo de backup inválido", "Wrong password or invalid backup file", .{});
    defer {
        std.crypto.secureZero(u8, plano);
        d.gpa.free(plano);
    }
    var parsed = cliente.Identidade.ler(plano) catch return d.responder("importar_identidade", "", false, "Conteúdo do backup inválido", "Invalid backup contents", .{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&parsed));
    // A importada vai para os perfis antes de tudo, e a atual também, antes de ser trocada.
    d.salvarPerfil(parsed.rid, parsed.nome(), plano) catch |e| return d.responder("importar_identidade", "", false, "Não deu para guardar o perfil importado: {s}", "Couldn't save the imported profile: {s}", .{d.textoErro(e)});
    d.arquivarIdentidadeAtual() catch |e| return d.responder("importar_identidade", "", false, "Não deu para guardar a identidade atual: {s} (a importada ficou nos perfis)", "Couldn't save the current identity: {s} (the imported one was kept in the profiles)", .{d.textoErro(e)});
    gravarIdentidade(d.io, d.dados, plano) catch |e| return d.responder("importar_identidade", "", false, "Não deu para restaurar a identidade: {s}", "Couldn't restore the identity: {s}", .{d.textoErro(e)});
    d.responder("importar_identidade", "", true, "Identidade {s} restaurada — reiniciando…", "Identity {s} restored — restarting…", .{parsed.nome()});
    d.io.sleep(.fromMilliseconds(150), .awake) catch {};
    d.encerrar(codigo_reiniciar);
}

/// O registro pedido pela janela (sem identidade ainda): registra, guarda e liga tudo, sem
/// reiniciar o daemon.
fn registrarPelaJanela(d: *Daemon, nome: []const u8) void {
    d.trava.lockUncancelable(d.io);
    const pode = d.malhaAtual() == null and !d.registrando;
    if (pode) d.registrando = true;
    d.trava.unlock(d.io);
    if (!pode) return d.responder("registrar", "", false, "Este computador já está registrado", "This computer is already registered", .{});
    defer {
        d.trava.lockUncancelable(d.io);
        d.registrando = false;
        d.trava.unlock(d.io);
    }
    registrarNovo(d, nome, d.id) catch |e| return d.responder("registrar", "", false, "O registro falhou: {s}", "Registration failed: {s}", .{motivoRegistro(e)});
    var buf: [16384]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    var w: Io.Writer = .fixed(&buf);
    d.id.escrever(&w) catch return d.responder("registrar", "", false, "Erro ao serializar a identidade", "Couldn't serialize the identity", .{});
    gravarIdentidade(d.io, d.dados, w.buffered()) catch |e| return d.responder("registrar", "", false, "Registrado, mas não deu para guardar a identidade: {s}", "Registered, but couldn't save the identity: {s}", .{d.textoErro(e)});
    d.arquivarIdentidadeAtual() catch |e| std.log.warn("não deu para guardar a identidade em identidades/: {s}", .{@errorName(e)});
    d.definirPerfilAtivo();
    d.ligarIdentidade() catch |e| return d.responder("registrar", "", false, "Registrado, mas o serviço não subiu: {s}", "Registered, but the service didn't start: {s}", .{d.textoErro(e)});
    d.responder("registrar", "", true, "Registrado como {s} ({d}.{d}.{d}.{d})", "Registered as {s} ({d}.{d}.{d}.{d})", .{ d.id.nome(), d.id.vip[0], d.id.vip[1], d.id.vip[2], d.id.vip[3] });
}

fn aoCriar(p: ?*anyopaque, nome: []const u8, r: larper.anexacao.Resultado) void {
    const d: *Daemon = @ptrCast(@alignCast(p.?));
    switch (r) {
        .ok => d.responder("criar", nome, true, "Rede {s} criada", "Network {s} created", .{nome}),
        .recusada => |c| d.responder("criar", nome, false, "{s}: o servidor recusou ({s})", "{s}: the server refused ({s})", .{ nome, @tagName(c) }),
        .falhou => |e| d.responder("criar", nome, false, "{s}: a criação falhou ({s})", "{s}: creating failed ({s})", .{ nome, d.textoErro(e) }),
        .senha_errada, .status => {},
    }
}

fn aoEntrar(p: ?*anyopaque, nome: []const u8, r: larper.anexacao.Resultado) void {
    const d: *Daemon = @ptrCast(@alignCast(p.?));
    switch (r) {
        .ok => {
            d.evento("voce", "", nome);
            d.responder("entrar", nome, true, "Você entrou em {s}", "You joined {s}", .{nome});
        },
        .senha_errada => d.responder("entrar", nome, false, "Senha errada para {s}", "Wrong password for {s}", .{nome}),
        .status => |s| d.responder("entrar", nome, false, "{s}: {s}", "{s}: {s}", .{ nome, switch (s) {
            .rede_inexistente => d.traduz("essa rede não existe", "this network doesn't exist"),
            .exige_senha => d.traduz("essa rede pede senha", "this network needs a password"),
            .rede_publica => d.traduz("essa rede é pública (entre sem senha)", "this network is public (join without a password)"),
            .hello_invalido => d.traduz("pedido recusado", "request refused"),
            _ => d.traduz("recusada", "refused"),
        } }),
        .recusada => |c| d.responder("entrar", nome, false, "{s}: {s}", "{s}: {s}", .{ nome, switch (c) {
            .rede_cheia => d.traduz("a rede está cheia", "the network is full"),
            .nao_encontrado => d.traduz("a rede não existe mais", "the network no longer exists"),
            .sem_permissao => d.traduz("sem permissão para entrar", "not allowed to join"),
            .pedido_invalido => d.traduz("pedido inválido", "invalid request"),
            else => d.traduz("o servidor recusou", "the server refused"),
        } }),
        .falhou => |e| d.responder("entrar", nome, false, "{s}: falhou ({s})", "{s}: failed ({s})", .{ nome, d.textoErro(e) }),
    }
}

fn aoBusca(p: ?*anyopaque, itens: []const larper.anexacao.BuscaItem, cursor: u64, erro: ?anyerror) void {
    const d: *Daemon = @ptrCast(@alignCast(p.?));
    d.trava.lockUncancelable(d.io);
    if (!d.busca_anexar) d.busca_n = 0;
    d.busca_anexar = false;
    for (itens) |item| {
        if (d.busca_n >= d.busca_itens.len) break;
        const nome = item.nome();
        const n = @min(nome.len, d.busca_itens[d.busca_n].nome.len);
        // Evita duplicar a mesma rede ao carregar páginas adicionais pelo cursor.
        var dup = false;
        for (d.busca_itens[0..d.busca_n]) |*ex| {
            if (ex.len == n and std.mem.eql(u8, ex.nome[0..ex.len], nome[0..n])) {
                ex.membros = item.membros;
                dup = true;
                break;
            }
        }
        if (dup) continue;
        @memcpy(d.busca_itens[d.busca_n].nome[0..n], nome[0..n]);
        d.busca_itens[d.busca_n].len = @intCast(n);
        d.busca_itens[d.busca_n].membros = item.membros;
        d.busca_n += 1;
    }
    // As redes mais vazias primeiro: as cheias recusam a entrada.
    std.mem.sort(BuscaD, d.busca_itens[0..d.busca_n], {}, struct {
        fn lt(_: void, a: BuscaD, b: BuscaD) bool {
            return a.membros < b.membros;
        }
    }.lt);
    d.busca_cursor = cursor;
    d.busca_ok = erro == null;
    d.busca_erro = if (erro) |e| @errorName(e) else "";
    d.busca_versao += 1;
    d.versao += 1;
    const n = d.busca_n;
    d.trava.unlock(d.io);
    d.mudou.broadcast(d.io);
    if (erro) |e| {
        d.responder("buscar", "", false, "A busca falhou: {s}", "The search failed: {s}", .{d.textoErro(e)});
    } else if (n == 0) {
        d.responder("buscar", "", true, "Nenhuma rede pública encontrada", "No public network found", .{});
    } else {
        d.responder("buscar", "", true, "{d} rede(s) pública(s) encontrada(s)", "{d} public network(s) found", .{n});
    }
}

fn aoGerir(p: ?*anyopaque, nome: []const u8, acao: larper.controle.Acao, r: larper.anexacao.Resultado) void {
    const d: *Daemon = @ptrCast(@alignCast(p.?));
    // O comando da janela que pediu esta gestão.
    const cmd = switch (acao) {
        .sair => "sair",
        .excluir => "excluir",
        .expulsar => "expulsar",
        .conceder_admin, .revogar_admin => "admin",
        else => "",
    };
    const feito = switch (acao) {
        .sair => d.traduz("Você saiu de", "You left"),
        .excluir => d.traduz("Você excluiu", "You deleted"),
        .expulsar => d.traduz("Peer expulso de", "Peer kicked from"),
        .conceder_admin => d.traduz("Novo administrador em", "New admin in"),
        .revogar_admin => d.traduz("Administrador removido em", "Admin removed in"),
        else => d.traduz("Feito em", "Done in"),
    };
    switch (r) {
        .ok => {
            if (acao == .excluir) d.desmarcarPrivada(nome);
            d.responder(cmd, nome, true, "{s} {s}", "{s} {s}", .{ feito, nome });
            // O próximo da lista (se houver) sai pela `vigiarPoliticas`, não daqui.
            if (acao == .expulsar) d.pedirPoliticas();
        },
        .recusada => |c| d.responder(cmd, nome, false, "{s}: o servidor recusou ({s})", "{s}: the server refused ({s})", .{ nome, @tagName(c) }),
        .falhou => |e| d.responder(cmd, nome, false, "{s}: falhou ({s})", "{s}: failed ({s})", .{ nome, d.textoErro(e) }),
        .senha_errada, .status => {},
    }
}

fn aoMudar(p: ?*anyopaque) void {
    const d: *Daemon = @ptrCast(@alignCast(p.?));
    // A primeira mudança de uma sessão é ela ficando online: a malha passa a usá-la.
    d.trava.lockUncancelable(d.io);
    const a = d.anexacao;
    const vip = d.modelo.vip;
    const avisar_malha = !d.malha_online and a != null and vip != null and a.?.online.load(.acquire);
    if (avisar_malha) d.malha_online = true;
    d.trava.unlock(d.io);
    if (avisar_malha) if (d.malhaAtual()) |m| m.online(a.?, vip.?);
    d.sincronizarPausadasNaMalha();
    d.sincronizarPrivadasNaMalha();
    d.publicar("online");
    d.registrarMembros();
    // Só pede: quem expulsa é a `vigiarPoliticas`, fora deste callback da sessão.
    d.pedirPoliticas();
}

/// Um canal abriu ou fechou: vira evento, com o nome do peer de agora.
fn aoEvento(p: ?*anyopaque, rid: u64, aberto: bool, rota: larper.malha.Rota) void {
    const d: *Daemon = @ptrCast(@alignCast(p.?));
    var nome_buf: [96]u8 = undefined;
    var nome: []const u8 = "?";
    {
        d.trava.lockUncancelable(d.io);
        defer d.trava.unlock(d.io);
        for (d.modelo.peers.items) |pe| if (pe.rid == rid) {
            const n = @min(pe.nome.len, nome_buf.len);
            @memcpy(nome_buf[0..n], pe.nome[0..n]);
            nome = nome_buf[0..n];
        };
    }
    d.evento(if (!aberto) "caiu" else if (rota == .relay) "relay" else "direta", nome, "");
}

fn aoMalha(p: ?*anyopaque) void {
    const d: *Daemon = @ptrCast(@alignCast(p.?));
    d.publicar(null);
}

fn aoPresenca(p: ?*anyopaque, rid: u64, online: bool) void {
    const d: *Daemon = @ptrCast(@alignCast(p.?));
    if (d.malhaAtual()) |m| m.presencaAtualizada(rid, online);
}

fn aoBroker(p: ?*anyopaque, msg: *const larper.controle.DoServidor) void {
    const d: *Daemon = @ptrCast(@alignCast(p.?));
    if (d.malhaAtual()) |m| m.aoBroker(msg);
}

/// Aplica as listas de permitidos e os convidados vencidos: quando alguém pede
/// (`pedirPoliticas`: o modelo mudou, um peer foi expulso, a lista mudou) e, de qualquer forma,
/// a cada 10 s. A expulsão sai daqui, nunca de dentro de um callback da sessão.
fn vigiarPoliticas(d: *Daemon) Io.Cancelable!void {
    while (true) {
        {
            try d.trava.lock(d.io);
            defer d.trava.unlock(d.io);
            if (!d.politica_pedida) d.politica_cond.waitTimeout(d.io, &d.trava, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } }) catch |e| switch (e) {
                error.Timeout => {},
                error.Canceled => return error.Canceled,
            };
            d.politica_pedida = false;
        }
        d.aplicarPoliticas();
    }
}

/// A interface virtual: espera o VIP da primeira sessão online, abre a interface e leva o que
/// sai dela para a malha. Sem permissão (no Linux, falta CAP_NET_ADMIN), a malha segue sem
/// interface e responde sozinha ARP e ping pelo VIP (spec 03 §9.4).
fn redeVirtual(d: *Daemon) Io.Cancelable!void {
    const m = d.malhaAtual() orelse return;
    const vip, const companion, const lan = while (true) {
        d.trava.lockUncancelable(d.io);
        const v = d.modelo.vip;
        const c = d.modelo.companion;
        const l = d.lan;
        d.trava.unlock(d.io);
        if (v) |x| break .{ x, c, l };
        try d.io.sleep(.fromMilliseconds(500), .awake);
    };
    var t = larper.tap.Tap.abrir(.{ .nome = nome_interface, .vip = vip, .ipv6 = companion, .rotas_grupo = lan }) catch |e| {
        if (e == error.SemPermissao) {
            std.log.warn("sem permissão para criar a interface virtual; no Linux: sudo setcap cap_net_admin+ep larperd", .{});
        } else std.log.warn("a interface virtual não abriu: {s}", .{@errorName(e)});
        d.trava.lockUncancelable(d.io);
        d.rede_virtual = if (e == error.SemPermissao) "sem_permissao" else "indisponivel";
        d.trava.unlock(d.io);
        d.publicar(null);
        return;
    };
    t.configurar() catch |e| if (e != error.SemIpv6) {
        std.log.warn("a interface virtual não configurou: {s}", .{@errorName(e)});
        t.fechar();
        d.trava.lockUncancelable(d.io);
        d.rede_virtual = if (e == error.SemPermissao) "sem_permissao" else "indisponivel";
        d.trava.unlock(d.io);
        d.publicar(null);
        return;
    };
    d.trava.lockUncancelable(d.io);
    d.tap = t;
    d.rede_virtual = "ligada";
    const tap = &d.tap.?;
    const dns = d.dns_magico;
    d.trava.unlock(d.io);
    std.log.info("interface virtual {s} ligada", .{tap.nome()});
    m.definirLocal(.{ .ctx = d, .escrever = escreverTap });
    // Com a interface de pé, o split-DNS do Linux tem onde se apoiar.
    if (dns) _ = d.aplicarDns();
    d.publicar(null);
    var buf: [larper.ethernet.tam_max_quadro + 64]u8 = undefined;
    while (true) {
        const n = tap.ler(d.io, &buf) catch |e| {
            if (e == error.Canceled) return error.Canceled;
            std.log.warn("a interface virtual parou: {s}", .{@errorName(e)});
            return;
        };
        m.deLocal(buf[0..n]);
    }
}

fn escreverTap(p: *anyopaque, quadro: []const u8) void {
    const d: *Daemon = @ptrCast(@alignCast(p));
    if (d.tap) |*t| t.escrever(d.io, quadro) catch {};
}

fn lerIdentidade(ctx: *Ctx, id: *cliente.Identidade) !void {
    const caminho = try std.fs.path.join(ctx.gpa, &.{ ctx.dados, "identidade.txt" });
    defer ctx.gpa.free(caminho);
    const texto = try Io.Dir.cwd().readFileAlloc(ctx.io, caminho, ctx.gpa, .limited(64 * 1024));
    defer {
        std.crypto.secureZero(u8, texto);
        ctx.gpa.free(texto);
    }
    id.* = try cliente.Identidade.ler(texto);
}

/// O comando avulso: entra, fica online, pede a entrada na rede, mostra o resultado e sai.
fn entrar(ctx: *Ctx) anyerror!void {
    const out = ctx.out;
    const rede = ctx.op.rede orelse {
        try out.writeAll("falta --rede\n");
        return error.SemRede;
    };
    const id = try ctx.gpa.create(cliente.Identidade);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(id));
        ctx.gpa.destroy(id);
    }
    try lerIdentidade(ctx, id);
    const host: Io.net.IpAddress = .{ .ip4 = .{ .bytes = id.servidor, .port = porta_padrao } };
    var c: Conexao = .{ .stream = undefined };
    try c.abrir(ctx.io, host);
    defer c.fechar(ctx.io);
    const chave = rsa.PublicKey.official();
    const sorteio = sessao.Sorteio.novo(ctx.io, &chave);
    var s = try sessao.abrirCliente(&c.sr.interface, &c.sw.interface, ctx.rx, ctx.tx, &chave, .attach, id.rid, id.credencial(), &sorteio);
    try cliente.entrar(&s, id.nome(), 0);
    var modelo: larper.anexacao.Modelo = .init(ctx.gpa);
    defer modelo.deinit();
    modelo.eu_rid = id.rid;
    var trava: Io.Mutex = .init;
    var res: ResultadoAvulso = .{ .io = ctx.io };
    var a: larper.anexacao.Anexacao = .{ .io = ctx.io, .s = &s, .modelo = &modelo, .trava = &trava, .ao_entrar = ResultadoAvulso.ao, .ctx = &res };
    var sess = try ctx.io.concurrent(rodarSessao, .{&a});
    defer _ = sess.cancel(ctx.io);
    while (!a.online.load(.acquire)) try ctx.io.sleep(.fromMilliseconds(20), .awake);
    try out.print("online. pedindo a entrada em \"{s}\"{s}...\n", .{ rede, if (ctx.op.senha != null) " (privada)" else "" });
    try out.flush();
    try a.entrarEmRede(rede, ctx.op.senha);
    try res.pronto.wait(ctx.io);
    try out.print("{s}\n", .{res.texto()});
}

/// O resultado de um pedido avulso (entrar, criar, gerir), para quem espera por ele.
const ResultadoAvulso = struct {
    io: Io,
    pronto: Io.Event = .unset,
    ok: bool = false,
    buf: [256]u8 = undefined,
    len: usize = 0,

    fn texto(r: *const ResultadoAvulso) []const u8 {
        return r.buf[0..r.len];
    }

    fn ao(p: ?*anyopaque, nome: []const u8, res: larper.anexacao.Resultado) void {
        const r: *ResultadoAvulso = @ptrCast(@alignCast(p.?));
        const t = switch (res) {
            .ok => std.fmt.bufPrint(&r.buf, "entrou em \"{s}\"", .{nome}),
            .senha_errada => std.fmt.bufPrint(&r.buf, "senha errada", .{}),
            .status => |s| std.fmt.bufPrint(&r.buf, "recusada antes do SH: {s}", .{@tagName(s)}),
            .recusada => |c| std.fmt.bufPrint(&r.buf, "recusada: {s}", .{@tagName(c)}),
            .falhou => |e| std.fmt.bufPrint(&r.buf, "falhou: {s}", .{@errorName(e)}),
        } catch "?";
        r.len = t.len;
        r.ok = res == .ok;
        r.pronto.set(r.io);
    }

    /// Espera o resultado por até `segundos`; false se ele não veio.
    fn esperar(r: *ResultadoAvulso, io: Io, segundos: i64) Io.Cancelable!bool {
        const prazo: Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromSeconds(segundos), .clock = .awake });
        while (!r.pronto.isSet()) {
            r.pronto.waitTimeout(io, .{ .deadline = prazo }) catch |e| switch (e) {
                error.Canceled => return error.Canceled,
                // Um acordar espúrio também vem como Timeout: só desiste depois do prazo.
                error.Timeout => if (prazo.durationFromNow(io).raw.nanoseconds <= 0) return r.pronto.isSet(),
            };
        }
        return true;
    }
};

fn rodarSessao(a: *larper.anexacao.Anexacao) larper.anexacao.Fim {
    return a.rodar();
}
