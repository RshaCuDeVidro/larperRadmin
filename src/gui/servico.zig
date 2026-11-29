//! O daemon visto da janela: iniciar o `larperd servico` que fica ao lado do binário da janela,
//! dar a ele a permissão da interface virtual, e ligar ou desligar o início com o sistema.
//! Parar e reiniciar vão pelo socket (o comando "encerrar").
//!  - Linux: a permissão é a capability CAP_NET_ADMIN no binário, pelo `pkexec setcap` (a
//!    janela de senha do polkit); o início com o sistema é a unidade de usuário do systemd.
//!  - Windows: o Wintun exige administrador. O instalador cria a tarefa agendada
//!    "larperRadmin", que roda o serviço elevado sem perguntar de novo; sem ela, o serviço sobe
//!    pelo UAC ("executar como administrador").
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const lk = @import("larperkit");
const larper = @import("larper");
const c = lk.c;

const nome_binario = if (builtin.os.tag == .windows) "larperd.exe" else "larperd";
const unidade = "larperd.service";

/// O `larperd` da mesma pasta da janela.
fn caminhoBinario(buf: []u8) ?[]const u8 {
    const base = c.SDL_GetBasePath() orelse return null;
    return std.fmt.bufPrint(buf, "{s}{s}", .{ std.mem.span(base), nome_binario }) catch null;
}

pub fn existe() bool {
    var buf: [1024]u8 = undefined;
    const p = caminhoBinario(&buf) orelse return false;
    var z: [1025]u8 = undefined;
    const pz = std.fmt.bufPrintSentinel(&z, "{s}", .{p}, 0) catch return false;
    var info: c.SDL_PathInfo = undefined;
    return c.SDL_GetPathInfo(pz.ptr, &info);
}

/// O log do daemon: ao lado do socket, em $XDG_RUNTIME_DIR (o mesmo `%t/larperd.log` em que a
/// unidade do systemd escreve). Sem ele, o socket fica em /tmp, que é de todos os usuários:
/// o log ganha o UID no nome.
pub fn caminhoLog(buf: []u8, socket: []const u8) ?[]const u8 {
    const dir = std.fs.path.dirname(socket) orelse return null;
    if (pastaCompartilhada(dir)) {
        if (builtin.os.tag != .linux) return null;
        return std.fmt.bufPrint(buf, "/tmp/larperd-{d}.log", .{std.os.linux.getuid()}) catch null;
    }
    return std.fmt.bufPrint(buf, "{s}/larperd.log", .{dir}) catch null;
}

fn pastaCompartilhada(dir: []const u8) bool {
    return builtin.os.tag != .windows and std.mem.eql(u8, std.mem.trimEnd(u8, dir, "/"), "/tmp");
}

const permissao_privada: Io.File.Permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600);

/// Abre o log para o daemon escrever, só para o usuário. No /tmp, apaga o que houver e cria
/// de novo com exclusividade: um link deixado ali por outro usuário não é seguido.
fn abrirLog(io: Io, socket: []const u8) ?Io.File {
    var log_buf: [1024]u8 = undefined;
    const log_path = caminhoLog(&log_buf, socket) orelse return null;
    const dir = std.fs.path.dirname(socket) orelse ".";
    const compartilhada = pastaCompartilhada(dir);
    if (compartilhada) Io.Dir.cwd().deleteFile(io, log_path) catch {} else Io.Dir.cwd().createDirPath(io, dir) catch {};
    return Io.Dir.cwd().createFile(io, log_path, .{ .truncate = true, .exclusive = compartilhada, .permissions = permissao_privada }) catch |e| {
        std.log.warn("sem o log do daemon em {s}: {s}", .{ log_path, @errorName(e) });
        return null;
    };
}

/// Sobe o daemon desligado da janela: num grupo de processos próprio (o Ctrl+C no terminal da
/// janela não o derruba) e com a saída no `larperd.log` (`caminhoLog`).
pub fn iniciar(io: Io, socket: []const u8) !void {
    if (builtin.os.tag == .windows) return iniciarAdmin(io);
    var buf: [1024]u8 = undefined;
    const exe = caminhoBinario(&buf) orelse return error.SemBinario;
    // Sem log (o /tmp tomado por outro usuário, por exemplo), o daemon sobe assim mesmo.
    const log = abrirLog(io, socket);
    defer if (log) |l| l.close(io);
    const saida: std.process.SpawnOptions.StdIo = if (log) |l| .{ .file = l } else .ignore;
    var filho = try std.process.spawn(io, .{
        .argv = &.{ exe, "servico" },
        .stdin = .ignore,
        .stdout = saida,
        .stderr = saida,
        .pgid = if (builtin.os.tag == .windows) null else 0,
        .create_no_window = true,
    });
    // Quem espera o filho é uma tarefa solta: sem ela, ele vira zumbi quando sai. Se a janela
    // fechar antes, o daemon segue de pé (o init o adota).
    _ = io.concurrent(esperar, .{ io, filho }) catch {
        filho.kill(io);
        return error.SemTarefa;
    };
}

fn esperar(io: Io, filho: std.process.Child) void {
    var f = filho;
    _ = f.wait(io) catch {};
}

/// A permissão da interface virtual. No Linux, `pkexec setcap cap_net_admin+ep <larperd>`;
/// no Windows, subir o serviço como administrador.
pub fn darPermissao(io: Io, gpa: std.mem.Allocator) bool {
    if (builtin.os.tag == .windows) {
        iniciarAdmin(io) catch return false;
        return true;
    }
    var buf: [1024]u8 = undefined;
    const exe = caminhoBinario(&buf) orelse return false;
    const r = std.process.run(gpa, io, .{ .argv = &.{ "pkexec", "setcap", "cap_net_admin+ep", exe } }) catch return false;
    defer gpa.free(r.stdout);
    defer gpa.free(r.stderr);
    if (r.term != .exited or r.term.exited != 0) {
        std.log.warn("pkexec setcap falhou: {s}", .{r.stderr});
        return false;
    }
    return true;
}

/// Linux: instala, pelo pkexec (que pede a senha uma vez), a regra do polkit que deixa este
/// usuário configurar o DNS `.larper` das interfaces larperN (`larper.dns.regraPolkit`): o
/// systemd-resolved novo não aceita a capacidade do daemon. A regra vai pela entrada padrão.
pub fn permitirDns(io: Io, usuario: []const u8) bool {
    if (builtin.os.tag != .linux) return false;
    var rb: [1024]u8 = undefined;
    const regra = larper.dns.regraPolkit(&rb, usuario) orelse return false;
    const alvo = larper.dns.arquivo_polkit;
    var filho = std.process.spawn(io, .{
        .argv = &.{ "pkexec", "/bin/sh", "-c", "mkdir -p /etc/polkit-1/rules.d && cat > " ++ alvo ++ " && chmod 644 " ++ alvo },
        .stdin = .pipe,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return false;
    if (filho.stdin) |entrada| {
        entrada.writeStreamingAll(io, regra) catch {};
        entrada.close(io);
        filho.stdin = null;
    }
    const fim = filho.wait(io) catch return false;
    return fim == .exited and fim.exited == 0;
}

/// Windows: a tarefa agendada do instalador (elevada, sem perguntar), ou o UAC.
fn iniciarAdmin(io: Io) !void {
    if (builtin.os.tag != .windows) return error.NaoSuportado;
    if (std.process.run(std.heap.page_allocator, io, .{ .argv = &.{ "schtasks", "/Run", "/TN", "larperRadmin" }, .create_no_window = true })) |r| {
        defer std.heap.page_allocator.free(r.stdout);
        defer std.heap.page_allocator.free(r.stderr);
        if (r.term == .exited and r.term.exited == 0) return;
    } else |_| {}
    var buf: [1024]u8 = undefined;
    const exe = caminhoBinario(&buf) orelse return error.SemBinario;
    var exe16: [1025]u16 = undefined;
    const n = try std.unicode.utf8ToUtf16Le(&exe16, exe);
    exe16[n] = 0;
    const sw_hide = 0;
    const r = win.ShellExecuteW(null, std.unicode.utf8ToUtf16LeStringLiteral("runas"), exe16[0..n :0], std.unicode.utf8ToUtf16LeStringLiteral("servico"), null, sw_hide);
    // Acima de 32 deu certo; o resto é erro (o usuário recusou o UAC, por exemplo).
    if (@intFromPtr(r) <= 32) return error.UacRecusado;
}

const tarefa = "larperRadmin";

/// Roda um comando e devolve a saída, ou null se ele falhar (sem janela de console no Windows).
fn rodar(gpa: std.mem.Allocator, argv: []const []const u8) ?[]u8 {
    var threaded: Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    const r = std.process.run(gpa, io, .{ .argv = argv, .create_no_window = true }) catch return null;
    gpa.free(r.stderr);
    if (r.term != .exited or r.term.exited != 0) {
        gpa.free(r.stdout);
        return null;
    }
    return r.stdout;
}

const win = struct {
    extern "shell32" fn ShellExecuteW(hwnd: ?*anyopaque, op: [*:0]const u16, file: [*:0]const u16, params: ?[*:0]const u16, dir: ?[*:0]const u16, show: c_int) callconv(.winapi) ?*anyopaque;
};

/// Se há início com o sistema para ligar e desligar: no Linux, a unidade do systemd (o
/// `install.sh` a põe em ~/.config/systemd/user); no Windows, a tarefa agendada do
/// `install.ps1`.
pub fn temUnidade(env: *const std.process.Environ.Map) bool {
    if (builtin.os.tag == .windows) return rodar(std.heap.page_allocator, &.{ "schtasks", "/Query", "/TN", tarefa }) != null;
    if (builtin.os.tag != .linux) return false;
    var buf: [1024]u8 = undefined;
    const p = caminhoUnidade(env, &buf) orelse return false;
    var z: [1025]u8 = undefined;
    const pz = std.fmt.bufPrintSentinel(&z, "{s}", .{p}, 0) catch return false;
    var info: c.SDL_PathInfo = undefined;
    return c.SDL_GetPathInfo(pz.ptr, &info);
}

fn caminhoUnidade(env: *const std.process.Environ.Map, buf: []u8) ?[]const u8 {
    if (env.get("XDG_CONFIG_HOME")) |x| return std.fmt.bufPrint(buf, "{s}/systemd/user/{s}", .{ x, unidade }) catch null;
    const home = env.get("HOME") orelse return null;
    return std.fmt.bufPrint(buf, "{s}/.config/systemd/user/{s}", .{ home, unidade }) catch null;
}

/// Se o serviço sobe com a sessão: a unidade habilitada (`systemctl --user is-enabled`), ou a
/// tarefa agendada habilitada (o estado vem do PowerShell, que não traduz o nome).
pub fn comSistema(io: Io, gpa: std.mem.Allocator) bool {
    if (builtin.os.tag == .windows) {
        const saida = rodar(gpa, &.{ "powershell", "-NoProfile", "-Command", "(Get-ScheduledTask -TaskName " ++ tarefa ++ ").State" }) orelse return false;
        defer gpa.free(saida);
        return std.mem.find(u8, saida, "Disabled") == null;
    }
    const r = std.process.run(gpa, io, .{ .argv = &.{ "systemctl", "--user", "is-enabled", unidade } }) catch return false;
    defer gpa.free(r.stdout);
    defer gpa.free(r.stderr);
    return r.term == .exited and r.term.exited == 0;
}

/// Liga ou desliga o início com o sistema. Nenhum dos dois mexe no daemon de agora: no Linux,
/// quem liga passa o daemon para o systemd depois (`unidadeAtiva`, `iniciarUnidade`), sem
/// subir um segundo enquanto o da janela segura o socket.
pub fn definirComSistema(io: Io, gpa: std.mem.Allocator, ligar: bool) bool {
    if (builtin.os.tag == .windows) {
        // A tarefa foi criada como administrador: mudar pede o UAC, se a conta normal não puder.
        if (rodar(gpa, &.{ "schtasks", "/Change", "/TN", tarefa, if (ligar) "/ENABLE" else "/DISABLE" })) |s| {
            gpa.free(s);
            return true;
        }
        const args = if (ligar)
            std.unicode.utf8ToUtf16LeStringLiteral("/Change /TN " ++ tarefa ++ " /ENABLE")
        else
            std.unicode.utf8ToUtf16LeStringLiteral("/Change /TN " ++ tarefa ++ " /DISABLE");
        const r = win.ShellExecuteW(null, std.unicode.utf8ToUtf16LeStringLiteral("runas"), std.unicode.utf8ToUtf16LeStringLiteral("schtasks"), args, null, 0);
        return @intFromPtr(r) > 32;
    }
    const argv: []const []const u8 = if (ligar) &.{ "systemctl", "--user", "enable", unidade } else &.{ "systemctl", "--user", "disable", unidade };
    return systemctl(io, gpa, argv);
}

/// Roda o systemctl e diz se ele saiu com 0 (o erro dele vai para o log da janela).
fn systemctl(io: Io, gpa: std.mem.Allocator, argv: []const []const u8) bool {
    const r = std.process.run(gpa, io, .{ .argv = argv }) catch |e| {
        std.log.warn("{s} {s}: {s}", .{ argv[0], argv[@min(2, argv.len - 1)], @errorName(e) });
        return false;
    };
    defer gpa.free(r.stdout);
    defer gpa.free(r.stderr);
    const ok = r.term == .exited and r.term.exited == 0;
    if (!ok and r.stderr.len > 0) std.log.warn("{s} {s}: {s}", .{ argv[0], argv[@min(2, argv.len - 1)], std.mem.trimEnd(u8, r.stderr, "\n") });
    return ok;
}

/// A unidade do systemd está rodando o serviço agora (`is-active`).
pub fn unidadeAtiva(io: Io, gpa: std.mem.Allocator) bool {
    if (builtin.os.tag != .linux) return false;
    return systemctl(io, gpa, &.{ "systemctl", "--user", "is-active", "--quiet", unidade });
}

/// Pede ao systemd para subir o serviço (`start`): quem chama já tirou o daemon da janela.
pub fn iniciarUnidade(io: Io, gpa: std.mem.Allocator) bool {
    if (builtin.os.tag != .linux) return false;
    return systemctl(io, gpa, &.{ "systemctl", "--user", "start", unidade });
}

/// Reinicia o serviço que o systemd roda: o "encerrar" sai com 0, e o `Restart=on-failure`
/// não subiria outro.
pub fn reiniciarUnidade(io: Io, gpa: std.mem.Allocator) bool {
    if (builtin.os.tag != .linux) return false;
    return systemctl(io, gpa, &.{ "systemctl", "--user", "restart", unidade });
}

/// O caminho na linha `ExecStart`: entre aspas, com `\` e `"` escapados, `%` dobrado (senão é
/// especificador do systemd) e `$` dobrado (senão é variável). Controle não entra.
fn escreverCaminhoUnidade(w: *Io.Writer, p: []const u8) !void {
    try w.writeByte('"');
    for (p) |ch| switch (ch) {
        '\\' => try w.writeAll("\\\\"),
        '"' => try w.writeAll("\\\""),
        '%' => try w.writeAll("%%"),
        '$' => try w.writeAll("$$"),
        0...0x1f, 0x7f => return error.CaminhoInvalido,
        else => try w.writeByte(ch),
    };
    try w.writeByte('"');
}

/// Instala a unidade `systemd --user` no Linux e a habilita (sem subir: ver
/// `definirComSistema`). A saída do serviço vai para o mesmo larperd.log que a janela mostra.
pub fn instalarUnidade(io: Io, gpa: std.mem.Allocator, env: *const std.process.Environ.Map) !void {
    if (builtin.os.tag != .linux) return error.NaoSuportado;
    var exe_buf: [1024]u8 = undefined;
    const exe = caminhoBinario(&exe_buf) orelse return error.SemBinario;
    var unit_buf: [1024]u8 = undefined;
    const unit_path = caminhoUnidade(env, &unit_buf) orelse return error.SemPasta;
    if (std.fs.path.dirname(unit_path)) |dir| try Io.Dir.cwd().createDirPath(io, dir);
    var txt_buf: [4096]u8 = undefined;
    var w: Io.Writer = .fixed(&txt_buf);
    // `network-online.target` é do systemd do sistema: numa unidade de usuário não espera nada.
    try w.writeAll("[Unit]\nDescription=larperRadmin VPN daemon\n\n[Service]\nExecStart=");
    try escreverCaminhoUnidade(&w, exe);
    // O mesmo do install.sh: 75 é a troca de identidade (sobe de novo), 76 é "já tem um
    // rodando" (não insiste).
    try w.writeAll(" servico\nRestart=on-failure\nRestartSec=2\nSuccessExitStatus=75 76\nRestartForceExitStatus=75\nRestartPreventExitStatus=76\nTimeoutStopSec=20\nStandardOutput=append:%t/larperd.log\nStandardError=inherit\n\n[Install]\nWantedBy=default.target\n");
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = unit_path, .data = w.buffered() });
    if (!systemctl(io, gpa, &.{ "systemctl", "--user", "daemon-reload" })) return error.Systemctl;
    if (!systemctl(io, gpa, &.{ "systemctl", "--user", "enable", unidade })) return error.Systemctl;
}
