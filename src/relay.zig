//! O relay TCP (spec 03 §6, spec 05 §13 e spec 02 apêndice B). Cada lado conecta no host e na
//! porta do seu op 23, manda o hello com o ticket e espera o pareamento. Daí em diante, a
//! conexão é um tubo de bytes transparente até o outro lado, e por cima dele roda o handshake
//! do canal de peer (`peer.zig`), sem preâmbulo.
//!
//! O hello e a resposta são TLV em claro, cada um num frame `u32be ‖ corpo`, sem cifra.
//!
//! Também está aqui um servidor de relay mínimo (spec 03 §6.6 e spec 05 §13), para os testes.
const std = @import("std");
const Io = std.Io;
const channel = @import("channel.zig");
const tlv = @import("tlv.zig");
const controle = @import("controle.zig");

/// A porta do relay no serviço oficial e no servidor próprio (spec 03 §6.6).
pub const porta_padrao = 17302;
pub const tamanho_ticket = controle.tamanho_ticket;
/// O ticket é opaco para o cliente: 256 bytes copiados do op 23 para o hello (spec 03 §6.2).
pub const Ticket = [tamanho_ticket]u8;
/// O maior frame que o servidor aceita no hello (spec 05 §13.2).
pub const max_frame = 65536;
/// O maior frame de resposta que o cliente aceita. A resposta conhecida tem 12 bytes; o limite
/// é escolha nossa.
pub const max_resposta = 4096;

pub const tag = struct {
    /// Tipo ou estado do hello (u32).
    pub const tipo: u32 = 0x010001DF;
    /// Parâmetro do hello, valor fixo 2 [?].
    pub const parametro: u32 = 0x0100032B;
    pub const ticket: u32 = controle.tag.ticket;
};

/// O valor de 0x010001DF (spec 03 §6.3 e §6.4).
pub const Tipo = enum(u32) {
    /// O hello: a apresentação do ticket.
    apresentacao = 1,
    /// Os dois lados chegaram; a partir do próximo byte, o tubo.
    pareado = 2,
    /// Ticket recusado ou pareamento vencido, no servidor próprio [E].
    recusado = 3,
    _,
};

/// O valor fixo de 0x0100032B no hello [?].
pub const parametro_hello = 2;
/// O hello no fio: o comprimento e o corpo de 12 + 12 + 264 = 288 bytes.
pub const tamanho_hello = 4 + 12 + 12 + 8 + tamanho_ticket;

/// Prazos (ESCOLHA). O cliente espera o pareamento por até 33 s depois do hello e conecta em até
/// 8 s (spec 03 §6.4 e §7.2). O servidor espera o hello por 15 s, o ticket vale 120 s e o
/// primeiro lado espera o par por 75 s (spec 03 §6.6).
pub const prazo_pareamento: Io.Duration = .fromSeconds(33);
pub const prazo_conexao: Io.Duration = .fromSeconds(8);
pub const prazo_hello: Io.Duration = .fromSeconds(15);
pub const validade_ticket: Io.Duration = .fromSeconds(120);
pub const prazo_par: Io.Duration = .fromSeconds(75);

pub const Erro = error{
    /// O relay respondeu outro valor que não 2, ou fechou antes de responder: ticket recusado,
    /// usado ou vencido, ou o par não veio (spec 03 §6.4).
    Recusado,
    /// A resposta não é um frame com um TLV que traga 0x010001DF.
    RespostaInvalida,
} || Io.Reader.Error || Io.Writer.Error;

// --- Cliente ------------------------------------------------------------------------------

/// Monta o hello inteiro, com o comprimento: `{ 0x010001DF = 1, 0x0100032B = 2, 0x090001CA =
/// ticket }`, nessa ordem (spec 03 §6.3).
pub fn montarHello(ticket: *const Ticket, buf: *[tamanho_hello]u8) []u8 {
    var w: Io.Writer = .fixed(buf);
    escreverHello(&w, ticket) catch unreachable;
    return w.buffered();
}

pub fn escreverHello(w: *Io.Writer, ticket: *const Ticket) Io.Writer.Error!void {
    var corpo: [tamanho_hello - 4]u8 = undefined;
    var wc: Io.Writer = .fixed(&corpo);
    var e: tlv.Codificador = .init(&wc);
    e.int32(tag.tipo, @backingInt(Tipo.apresentacao)) catch unreachable;
    e.int32(tag.parametro, parametro_hello) catch unreachable;
    e.binario(tag.ticket, ticket) catch unreachable;
    try channel.writeFrame(w, wc.buffered());
}

/// Espera a resposta ao hello: um frame com 0x010001DF = 2. Outro valor, ou o fim da conexão
/// antes da resposta, é recusa (spec 03 §6.4).
pub fn esperarPareamento(r: *Io.Reader) Erro!void {
    var buf: [max_resposta]u8 = undefined;
    const corpo = channel.readFrame(r, &buf) catch |e| return switch (e) {
        error.EndOfStream => error.Recusado,
        error.BadFrame => error.RespostaInvalida,
        error.ReadFailed => error.ReadFailed,
    };
    const tipo = lerTipo(corpo) catch return error.RespostaInvalida;
    if (tipo != .pareado) return error.Recusado;
}

/// O lado do cliente: manda o hello e espera o par. Daí em diante, `r` e `w` são o tubo até o
/// outro lado. Não manda nada antes do pareamento.
pub fn apresentar(r: *Io.Reader, w: *Io.Writer, ticket: *const Ticket) Erro!void {
    try escreverHello(w, ticket);
    try w.flush();
    try esperarPareamento(r);
}

fn lerTipo(corpo: []const u8) tlv.ErroLeitura!Tipo {
    const c = try tlv.Conteiner.init(corpo);
    return @fromBackingInt(try (try c.obrigatorio(tag.tipo)).int32());
}

/// Uma conexão de relay por TCP: conecta, apresenta o ticket e espera o par, com prazos. Fica no
/// lugar, porque o leitor e o escritor apontam para os buffers dela.
pub const Conexao = struct {
    stream: Io.net.Stream,
    leitor: Io.net.Stream.Reader,
    escritor: Io.net.Stream.Writer,
    buf_leitura: [8192]u8,
    buf_escrita: [8192]u8,

    pub const ErroAbrir = Erro || Io.net.IpAddress.ConnectError || Io.ConcurrentError || error{Timeout};

    /// `destino` é o host e a porta do op 23 (`OfertaRelay.destino`). Depois de voltar, o
    /// handshake de peer roda sobre `reader()` e `writer()`; feche com `fechar`.
    pub fn abrir(c: *Conexao, io: Io, destino: Io.net.IpAddress, ticket: *const Ticket, prazo: Io.Duration) ErroAbrir!void {
        c.stream = try conectar(io, destino, prazo_conexao);
        errdefer c.stream.close(io);
        c.leitor = c.stream.reader(io, &c.buf_leitura);
        c.escritor = c.stream.writer(io, &c.buf_escrita);
        try escreverHello(&c.escritor.interface, ticket);
        try c.escritor.interface.flush();
        try comPrazo(io, prazo, esperarPareamento, .{&c.leitor.interface});
    }

    pub fn reader(c: *Conexao) *Io.Reader {
        return &c.leitor.interface;
    }

    pub fn writer(c: *Conexao) *Io.Writer {
        return &c.escritor.interface;
    }

    /// Fecha o socket. O relay fecha o outro lado em seguida (spec 03 §6.5): é o encerramento do
    /// canal de peer (§8.5).
    pub fn fechar(c: *Conexao, io: Io) void {
        c.stream.close(io);
    }
};

/// Conecta por TCP com prazo. O `Io` não implementa o prazo do `connect`: a conexão roda numa
/// tarefa, e uma que complete depois do prazo é fechada.
pub fn conectar(io: Io, destino: Io.net.IpAddress, prazo: Io.Duration) (Io.net.IpAddress.ConnectError || Io.ConcurrentError || error{Timeout})!Io.net.Stream {
    const U = union(enum) { feito: Io.net.IpAddress.ConnectError!Io.net.Stream, prazo: Io.Cancelable!void };
    var buf: [2]U = undefined;
    var sel: Io.Select(U) = .init(io, &buf);
    defer while (sel.cancel()) |u| switch (u) {
        .feito => |r| if (r) |st| st.close(io) else |_| {},
        .prazo => {},
    };
    try sel.concurrent(.feito, Io.net.IpAddress.connect, .{ &destino, io, .{ .mode = .stream } });
    try sel.concurrent(.prazo, Io.sleep, .{ io, prazo, .awake });
    return switch (try sel.await()) {
        .feito => |r| r,
        .prazo => error.Timeout,
    };
}

fn Resultado(comptime F: type) type {
    const info = @typeInfo(@typeInfo(F).@"fn".return_type.?).error_union;
    return (info.error_set || Io.Cancelable || Io.ConcurrentError || error{Timeout})!info.payload;
}

/// Roda `f(args)` numa tarefa com prazo. Estourou: a tarefa é cancelada (o que estiver lendo
/// volta com erro e é descartado) e sai `error.Timeout`.
pub fn comPrazo(io: Io, prazo: Io.Duration, f: anytype, args: std.meta.ArgsTuple(@TypeOf(f))) Resultado(@TypeOf(f)) {
    const U = union(enum) { feito: @typeInfo(@TypeOf(f)).@"fn".return_type.?, prazo: Io.Cancelable!void };
    var buf: [2]U = undefined;
    var sel: Io.Select(U) = .init(io, &buf);
    defer sel.cancelDiscard();
    try sel.concurrent(.feito, f, args);
    try sel.concurrent(.prazo, Io.sleep, .{ io, prazo, .awake });
    return switch (try sel.await()) {
        .feito => |r| r,
        .prazo => error.Timeout,
    };
}

// --- Servidor -----------------------------------------------------------------------------

/// O hello que o servidor lê (spec 03 §6.6): exige 0x010001DF = 1 e o ticket de 256 bytes, e
/// ignora 0x0100032B.
pub fn lerHello(corpo: []const u8) tlv.ErroLeitura!Ticket {
    const c = try tlv.Conteiner.init(corpo);
    if (@as(Tipo, @fromBackingInt(try (try c.obrigatorio(tag.tipo)).int32())) != .apresentacao) return error.TipoErrado;
    return (try c.obrigatorio(tag.ticket)).binario(tamanho_ticket);
}

/// Um servidor de relay mínimo (spec 03 §6.6 e spec 05 §13). Emite pares de tickets, recebe o
/// hello, pareia os dois lados e emenda os sockets. Serve aos testes: a tabela de pares é fixa e
/// os prazos podem ser encurtados.
pub const Servidor = struct {
    io: Io,
    escuta: Io.net.Server,
    trava: Io.Mutex = .init,
    pares: [max_pares]Par = @splat(.{}),
    grupo: Io.Group = .init,
    prazo_hello: Io.Duration = prazo_hello,
    validade_ticket: Io.Duration = validade_ticket,
    prazo_par: Io.Duration = prazo_par,

    pub const max_pares = 16;

    /// Um par de tickets de uma conexão intermediada: o lado 0 e o lado 1.
    const Par = struct {
        em_uso: bool = false,
        tickets: [2]Ticket = undefined,
        usado: [2]bool = .{ false, false },
        emitido: Io.Timestamp = .zero,
        /// O lado que chegou primeiro e espera o outro.
        espera: ?*Espera = null,
    };

    /// O que o lado que espera deixa para o que chega: o escritor dele e os sinais. Fica na pilha
    /// de quem espera, que só sai depois que o outro terminou.
    const Espera = struct {
        stream: Io.net.Stream,
        escritor: *Io.Writer,
        /// Preenchidos por quem chega, antes de `pareado`.
        outro_stream: Io.net.Stream = undefined,
        outro_escritor: *Io.Writer = undefined,
        pareado: Io.Event = .unset,
        fim_espera: Io.Event = .unset,
        fim_chegada: Io.Event = .unset,
    };

    /// Escuta em `endereco` (porta 0: uma livre, ver `endereco()`).
    pub fn iniciar(s: *Servidor, io: Io, onde: Io.net.IpAddress) Io.net.IpAddress.ListenError!void {
        s.* = .{ .io = io, .escuta = try onde.listen(io, .{ .reuse_address = true }) };
    }

    pub fn endereco(s: *const Servidor) Io.net.IpAddress {
        return s.escuta.socket.address;
    }

    /// O laço de aceitação; cada conexão é atendida numa tarefa do grupo. Saia com `parar`.
    pub fn rodar(s: *Servidor) Io.Cancelable!void {
        while (true) {
            const stream = s.escuta.accept(s.io) catch |e| switch (e) {
                error.Canceled => return error.Canceled,
                else => continue,
            };
            s.grupo.concurrent(s.io, atender, .{ s, stream }) catch stream.close(s.io);
        }
    }

    /// Cancela as conexões em andamento e fecha a escuta. O laço de `rodar` tem de ter sido
    /// cancelado antes.
    pub fn parar(s: *Servidor) void {
        s.grupo.cancel(s.io);
        s.escuta.deinit(s.io);
    }

    /// Um par novo de tickets, de 256 bytes aleatórios cada (spec 05 §13.1).
    pub fn emitir(s: *Servidor) (Io.Cancelable || error{SemEspaco})![2]Ticket {
        try s.trava.lock(s.io);
        defer s.trava.unlock(s.io);
        const agora = Io.Timestamp.now(s.io, .awake);
        for (&s.pares) |*p| {
            // Um par vencido, sem ninguém esperando, pode ser reaproveitado.
            if (p.em_uso and (p.espera != null or !s.vencido(p, agora))) continue;
            p.* = .{ .em_uso = true, .emitido = agora };
            for (&p.tickets) |*t| s.io.random(t);
            return p.tickets;
        }
        return error.SemEspaco;
    }

    fn vencido(s: *const Servidor, p: *const Par, agora: Io.Timestamp) bool {
        return p.emitido.durationTo(agora).nanoseconds >= s.validade_ticket.nanoseconds;
    }

    /// Acha o ticket e o consome: conhecido, não vencido e ainda não usado (spec 03 §6.6).
    fn consumir(s: *Servidor, ticket: *const Ticket) ?struct { *Par, usize } {
        const agora = Io.Timestamp.now(s.io, .awake);
        for (&s.pares) |*p| {
            if (!p.em_uso) continue;
            for (p.tickets, 0..) |t, lado| {
                if (!std.crypto.timing_safe.eql(Ticket, t, ticket.*)) continue;
                if (p.usado[lado] or s.vencido(p, agora)) return null;
                p.usado[lado] = true;
                return .{ p, lado };
            }
        }
        return null;
    }

    fn atender(s: *Servidor, stream: Io.net.Stream) Io.Cancelable!void {
        const io = s.io;
        var buf_r: [4096]u8 = undefined;
        var buf_w: [4096]u8 = undefined;
        var leitor = stream.reader(io, &buf_r);
        var escritor = stream.writer(io, &buf_w);
        const r = &leitor.interface;
        const w = &escritor.interface;

        const ticket = comPrazo(io, s.prazo_hello, lerFrameHello, .{r}) catch |e| switch (e) {
            // Sem hello no prazo, ou a conexão caiu: fecha sem mensagem.
            error.Timeout, error.ReadFailed, error.EndOfStream => return stream.close(io),
            error.Canceled => {
                stream.close(io);
                return error.Canceled;
            },
            else => return recusar(io, stream, w),
        };

        var esp: Espera = .{ .stream = stream, .escritor = w };
        var outro: ?*Espera = null;
        s.trava.lock(io) catch |e| {
            stream.close(io);
            return e;
        };
        const achado = s.consumir(&ticket);
        if (achado) |a| {
            // O mesmo lado não entra duas vezes: quem espera é sempre o outro ticket do par.
            const p = a[0];
            if (p.espera) |e| {
                outro = e;
                p.espera = null;
            } else p.espera = &esp;
        }
        s.trava.unlock(io);

        if (achado == null) return recusar(io, stream, w);
        if (outro) |e| return chegar(io, e, stream, r, w);
        return s.esperar(&esp, r);
    }

    /// O segundo lado: avisa os dois (primeiro quem esperava) e copia daqui para lá.
    fn chegar(io: Io, e: *Espera, stream: Io.net.Stream, r: *Io.Reader, w: *Io.Writer) void {
        e.outro_stream = stream;
        e.outro_escritor = w;
        const ok = blk: {
            escreverTipo(e.escritor, .pareado) catch break :blk false;
            escreverTipo(w, .pareado) catch break :blk false;
            break :blk true;
        };
        e.pareado.set(io);
        if (ok) copiar(r, e.escritor);
        fecharDois(io, e);
        // `e` vive na pilha de quem espera, que sai assim que vê `fim_chegada`: primeiro
        // espera o outro terminar, e só depois avisa, sem tocar mais em `e`.
        e.fim_espera.waitUncancelable(io);
        e.fim_chegada.set(io);
        stream.close(io);
    }

    /// O primeiro lado: espera o par até o prazo e, pareado, copia daqui para lá.
    fn esperar(s: *Servidor, e: *Espera, r: *Io.Reader) Io.Cancelable!void {
        const io = s.io;
        const limite: Io.Clock.Timestamp = .fromNow(io, .{ .raw = s.prazo_par, .clock = .awake });
        while (!e.pareado.isSet()) {
            const cancelado = blk: {
                e.pareado.waitTimeout(io, .{ .deadline = limite }) catch |err| switch (err) {
                    error.Canceled => break :blk true,
                    error.Timeout => {},
                };
                break :blk false;
            };
            if (e.pareado.isSet()) break;
            if (!cancelado and limite.durationFromNow(io).raw.nanoseconds > 0) continue;
            // Venceu (ou o servidor está parando): sai da tabela, a menos que o par tenha
            // chegado agora.
            s.trava.lockUncancelable(io);
            const ainda = for (&s.pares) |*p| {
                if (p.espera == e) {
                    p.espera = null;
                    break true;
                }
            } else false;
            s.trava.unlock(io);
            if (ainda) {
                e.stream.close(io);
                return if (cancelado) error.Canceled;
            }
            e.pareado.waitUncancelable(io);
        }
        copiar(r, e.outro_escritor);
        fecharDois(io, e);
        e.fim_espera.set(io);
        e.fim_chegada.waitUncancelable(io);
        e.stream.close(io);
    }

    fn lerFrameHello(r: *Io.Reader) (tlv.ErroLeitura || Io.Reader.Error || error{BadFrame})!Ticket {
        var buf: [max_frame]u8 = undefined;
        return lerHello(try channel.readFrame(r, &buf));
    }

    /// Ticket ausente, desconhecido, usado ou vencido, ou hello malformado: `0x010001DF = 3` e
    /// fecha (spec 05 §13.2).
    fn recusar(io: Io, stream: Io.net.Stream, w: *Io.Writer) void {
        escreverTipo(w, .recusado) catch {};
        stream.close(io);
    }

    fn escreverTipo(w: *Io.Writer, tipo: Tipo) Io.Writer.Error!void {
        var corpo: [12]u8 = undefined;
        var wc: Io.Writer = .fixed(&corpo);
        var e: tlv.Codificador = .init(&wc);
        e.int32(tag.tipo, @backingInt(tipo)) catch unreachable;
        try channel.writeFrame(w, &corpo);
        try w.flush();
    }

    /// Quando um sentido termina, os dois sockets fecham (spec 03 §6.6): o `shutdown` acorda a
    /// cópia do outro sentido, e cada lado fecha o seu descritor ao sair.
    fn fecharDois(io: Io, e: *Espera) void {
        e.stream.shutdown(io, .both) catch {};
        e.outro_stream.shutdown(io, .both) catch {};
    }
};

/// Copia de `de` para `para` até o fim ou um erro, sem olhar os bytes.
fn copiar(de: *Io.Reader, para: *Io.Writer) void {
    while (true) {
        _ = de.stream(para, .unlimited) catch return;
        para.flush() catch return;
    }
}

// --- Testes (spec 03 §6 e apêndice A.7) ---------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

/// O ticket de A.7: 256 bytes de SHAKE-256("spec-c ticket").
fn ticketA7() Ticket {
    var t: Ticket = undefined;
    std.crypto.hash.sha3.Shake256.hash("spec-c ticket", &t, .{});
    return t;
}

test "A.7: o hello no fio" {
    const t = ticketA7();
    var buf: [tamanho_hello]u8 = undefined;
    const h = montarHello(&t, &buf);
    try testing.expectEqual(@as(usize, 292), h.len);
    try testing.expectEqualSlices(u8, &hex("00000120"), h[0..4]);
    try testing.expectEqualSlices(u8, &hex("00000004" ++ "010001df" ++ "00000001" ++
        "00000004" ++ "0100032b" ++ "00000002" ++
        "00000100" ++ "090001ca" ++ "b6c81b480e0665f8"), h[4..44]);
    try testing.expectEqualSlices(u8, &t, h[36..]);
    // O servidor lê o mesmo ticket de volta.
    try testing.expectEqual(t, try lerHello(h[4..]));
}

test "A.7: a resposta do relay" {
    var r: Io.Reader = .fixed(&hex("0000000c" ++ "00000004" ++ "010001df" ++ "00000002"));
    try esperarPareamento(&r);
    var recusado: Io.Reader = .fixed(&hex("0000000c" ++ "00000004" ++ "010001df" ++ "00000003"));
    try testing.expectError(error.Recusado, esperarPareamento(&recusado));
    // Qualquer outro valor, ou o fim antes da resposta, também é recusa.
    var outro: Io.Reader = .fixed(&hex("0000000c" ++ "00000004" ++ "010001df" ++ "00000001"));
    try testing.expectError(error.Recusado, esperarPareamento(&outro));
    var fim: Io.Reader = .fixed("");
    try testing.expectError(error.Recusado, esperarPareamento(&fim));
    var meio: Io.Reader = .fixed(&hex("0000000c" ++ "00000004" ++ "010001df"));
    try testing.expectError(error.Recusado, esperarPareamento(&meio));
    // Malformadas: frame vazio ou grande demais, TLV truncado, sem o tipo, tipo com outro tamanho.
    for ([_][]const u8{
        &hex("00000000"),
        &hex("00001001"),
        &hex("00000008" ++ "00000004" ++ "010001df"),
        &hex("0000000c" ++ "00000004" ++ "010001e0" ++ "00000002"),
        &hex("0000000e" ++ "00000006" ++ "010001df" ++ "000000000002"),
    }) |bytes| {
        var m: Io.Reader = .fixed(bytes);
        try testing.expectError(error.RespostaInvalida, esperarPareamento(&m));
    }
    // O cliente apresenta o ticket e não manda nada além do hello.
    const t = ticketA7();
    var resposta: Io.Reader = .fixed(&hex("0000000c" ++ "00000004" ++ "010001df" ++ "00000002"));
    var saida: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&saida);
    try apresentar(&resposta, &w, &t);
    var esperado: [tamanho_hello]u8 = undefined;
    try testing.expectEqualSlices(u8, montarHello(&t, &esperado), w.buffered());
}

test "o servidor lê o hello: tipo 1 e o ticket, o parâmetro é ignorado" {
    const t = ticketA7();
    var buf: [400]u8 = undefined;
    const Caso = struct { tipo: ?u32, parametro: bool, ticket: ?usize, ok: bool };
    for ([_]Caso{
        .{ .tipo = 1, .parametro = true, .ticket = 256, .ok = true },
        .{ .tipo = 1, .parametro = false, .ticket = 256, .ok = true },
        .{ .tipo = 2, .parametro = true, .ticket = 256, .ok = false },
        .{ .tipo = null, .parametro = true, .ticket = 256, .ok = false },
        .{ .tipo = 1, .parametro = true, .ticket = null, .ok = false },
        .{ .tipo = 1, .parametro = true, .ticket = 255, .ok = false },
    }) |c| {
        var w: Io.Writer = .fixed(&buf);
        var e: tlv.Codificador = .init(&w);
        if (c.tipo) |x| try e.int32(tag.tipo, x);
        if (c.parametro) try e.int32(tag.parametro, 7);
        if (c.ticket) |n| try e.binario(tag.ticket, t[0..n]);
        if (c.ok) {
            try testing.expectEqual(t, try lerHello(w.buffered()));
        } else try testing.expect(std.meta.isError(lerHello(w.buffered())));
    }
}

/// Um lado de teste: conecta no relay com o ticket, manda `envia`, espera `espera` e, se
/// `fecha`, fecha primeiro; senão, espera o fim que o relay propaga.
fn ladoTeste(io: Io, destino: Io.net.IpAddress, ticket: *const Ticket, envia: []const u8, espera: []const u8, fecha: bool) !void {
    var c: Conexao = undefined;
    try c.abrir(io, destino, ticket, .fromSeconds(10));
    defer if (!fecha) c.fechar(io);
    try c.writer().writeAll(envia);
    try c.writer().flush();
    var buf: [64]u8 = undefined;
    try c.reader().readSliceAll(buf[0..espera.len]);
    try testing.expectEqualSlices(u8, espera, buf[0..espera.len]);
    if (fecha) return c.fechar(io);
    // O outro lado fechou: o relay fecha este.
    try testing.expectError(error.EndOfStream, c.reader().takeByte());
}

test "relay por TCP em loopback: pareamento, tubo nos dois sentidos e o fim propagado" {
    const io = testing.io;
    var srv: Servidor = undefined;
    try srv.iniciar(io, try .parse("127.0.0.1", 0));
    var laco = try io.concurrent(Servidor.rodar, .{&srv});
    defer {
        laco.cancel(io) catch {};
        srv.parar();
    }
    const destino = srv.endereco();
    const par = try srv.emitir();

    // O primeiro lado espera o segundo; os bytes atravessam sem mudança.
    var a = try io.concurrent(ladoTeste, .{ io, destino, &par[1], "do aceitante", "do iniciador", false });
    try io.sleep(.fromMilliseconds(50), .awake);
    try ladoTeste(io, destino, &par[0], "do iniciador", "do aceitante", true);
    try a.await(io);

    // O ticket é de uso único; um ticket desconhecido também é recusado com 3.
    var c: Conexao = undefined;
    try testing.expectError(error.Recusado, c.abrir(io, destino, &par[0], .fromSeconds(5)));
    const desconhecido: Ticket = @splat(0x5a);
    try testing.expectError(error.Recusado, c.abrir(io, destino, &desconhecido, .fromSeconds(5)));
}

test "relay: hello malformado, ticket vencido, par que não vem e prazo do cliente" {
    const io = testing.io;
    var srv: Servidor = undefined;
    try srv.iniciar(io, try .parse("127.0.0.1", 0));
    srv.prazo_par = .fromMilliseconds(100);
    var laco = try io.concurrent(Servidor.rodar, .{&srv});
    defer {
        laco.cancel(io) catch {};
        srv.parar();
    }
    const destino = srv.endereco();

    // Hello com o tipo errado: 3 e fecha.
    {
        const stream = try destino.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rb: [64]u8 = undefined;
        var wb: [512]u8 = undefined;
        var sr = stream.reader(io, &rb);
        var sw = stream.writer(io, &wb);
        var corpo: [300]u8 = undefined;
        var wc: Io.Writer = .fixed(&corpo);
        var e: tlv.Codificador = .init(&wc);
        try e.int32(tag.tipo, 2);
        try e.binario(tag.ticket, &ticketA7());
        try channel.writeFrame(&sw.interface, wc.buffered());
        try sw.interface.flush();
        try testing.expectError(error.Recusado, esperarPareamento(&sr.interface));
    }

    // O primeiro lado chega e o outro não: o relay fecha sem mensagem depois do prazo.
    const par = try srv.emitir();
    var c: Conexao = undefined;
    try testing.expectError(error.Recusado, c.abrir(io, destino, &par[0], .fromSeconds(5)));

    // Prazo do cliente menor que o do relay: `error.Timeout`, e o relay segue de pé.
    srv.prazo_par = .fromSeconds(5);
    try testing.expectError(error.Timeout, c.abrir(io, destino, &par[1], .fromMilliseconds(100)));

    // Ticket vencido.
    srv.validade_ticket = .fromMilliseconds(1);
    const velho = try srv.emitir();
    try io.sleep(.fromMilliseconds(5), .awake);
    try testing.expectError(error.Recusado, c.abrir(io, destino, &velho[0], .fromSeconds(5)));
}
