//! A codificação das mensagens de controle (spec 02 §2): registros TLV `u32 L ‖ u32 tag ‖ valor`,
//! concatenados até o fim do buffer, sem contador nem terminador. O tipo do campo vai no byte
//! alto da tag.
//!
//! O decodificador trabalha sobre slices e não aloca. Cada nível é validado inteiro antes de
//! qualquer acesso, e os contêineres são abertos sob demanda. O texto (tipo 0x03) é UTF-16BE
//! terminado na unidade 0x0001 (`00 01`), não em `00 00`.
const std = @import("std");

/// O cabeçalho de um registro: `L` e a tag, 4 bytes cada.
pub const tamanho_cabecalho = 8;
/// Limites de um nível (§2.1): bytes, registros e profundidade (a mensagem é o nível 0).
pub const max_bytes = 4 * 1024 * 1024;
pub const max_registros = 16384;
pub const max_profundidade = 8;
/// Limites do texto (§2.4). Na leitura, de 2 a 8192 bytes com o terminador. Na escrita dos
/// campos do próprio cliente, até 256 unidades antes do terminador.
pub const min_texto = 2;
pub const max_texto = 8192;
pub const max_unidades_escrita = 256;
pub const max_fio_escrita = 2 * max_unidades_escrita + 2;
/// O maior UTF-8 que um texto lido pode virar: até 3 bytes por unidade.
pub const max_texto_utf8 = 3 * (max_texto / 2 - 1);

/// O tipo do campo, no byte alto da tag (§2.2).
pub const Tipo = enum(u8) {
    conteiner = 0x00,
    int32 = 0x01,
    int64 = 0x02,
    /// UTF-16BE ‖ `00 01`.
    texto = 0x03,
    /// Bytes de tamanho fixo por campo (endereço, MAC, ticket).
    binario = 0x09,
    /// Segredo ou blob de tamanho variável.
    blob = 0x0a,
    /// 4 bytes BE, 0 ou 1.
    flag = 0x0b,
    guid = 0x0d,
    /// ASCII ‖ `00`.
    asciiz = 0x0e,
    _,
};

pub fn tipoDe(tag: u32) Tipo {
    return @fromBackingInt(@as(u8, @intCast(tag >> 24)));
}

/// A tag do opcode em cada direção (§2.6). Os espaços de opcode são separados: o op 4 do
/// cliente não tem relação com um op 4 do servidor.
pub const Direcao = enum(u32) {
    cliente = 0x0100031F,
    servidor = 0x01000320,
};

/// Por que uma mensagem é inválida (§2). Qualquer um deles invalida a mensagem inteira.
pub const ErroLeitura = error{
    /// Sobram de 1 a 7 bytes no fim de um nível (§2.1).
    CabecalhoTruncado,
    /// `L` passa do fim do nível (§2.1).
    ValorTruncado,
    /// Nível com mais de 4 MiB ou de 16 384 registros (§2.1).
    GrandeDemais,
    /// Contêiner além da profundidade 8 (§2.1).
    FundoDemais,
    /// Campo singular, ou o opcode, repetido no mesmo contêiner (§2.6, §2.7).
    Repetido,
    /// Campo obrigatório ausente, inclusive o opcode (§2.6).
    Ausente,
    /// O byte alto da tag não é o tipo pedido (§2.2).
    TipoErrado,
    /// Tamanho inválido para o tipo: u32 e flag ≠ 4, u64 ≠ 8, GUID ≠ 16 (§2.2, §2.3).
    TamanhoErrado,
    /// Flag fora de {0, 1} (§2.2).
    FlagInvalida,
    /// Texto com tamanho ímpar ou fora de 2..8192 bytes (§2.4).
    TextoTamanho,
    /// Texto cuja última unidade não é 0x0001 (§2.4).
    SemTerminador,
    /// Surrogate órfão (§2.4, leitura estrita).
    Utf16Invalido,
    /// NUL ou caractere de controle: C0, DEL ou C1 (§2.4, leitura estrita).
    Controle,
    /// ASCIIZ vazio, sem o NUL final, com NUL no meio ou com byte fora do ASCII (§2.5).
    AsciizInvalido,
};

/// Por que um texto do app não pode ir para o fio (§2.4, limites de escrita).
pub const ErroTexto = error{
    /// Os bytes não são UTF-8 válido (inclusive surrogates codificados).
    Utf8Invalido,
    /// NUL ou caractere de controle (C0, DEL, C1).
    Controle,
    /// Mais de 256 unidades UTF-16.
    TextoLongo,
};

pub const ErroEscrita = std.Io.Writer.Error || ErroTexto || error{AsciizInvalido};

/// C0, DEL e C1 (§2.4). O NUL é C0.
pub fn ehControle(c: u21) bool {
    return c < 0x20 or (c >= 0x7f and c <= 0x9f);
}

// --- Texto --------------------------------------------------------------------------------

/// Um texto do fio (§2.4), com o enquadramento já conferido: UTF-16BE ‖ `00 01`.
pub const Texto = struct {
    /// Os bytes do fio, com o terminador.
    fio: []const u8,

    /// Confere o enquadramento: tamanho par, de 2 a 8192 bytes, e a última unidade 0x0001. É o
    /// que a leitura leniente exige; o conteúdo é corrigido só na conversão.
    pub fn init(fio: []const u8) ErroLeitura!Texto {
        if (fio.len < min_texto or fio.len > max_texto or fio.len % 2 != 0) return error.TextoTamanho;
        if (fio[fio.len - 2] != 0 or fio[fio.len - 1] != 1) return error.SemTerminador;
        return .{ .fio = fio };
    }

    /// A leitura estrita, para os campos próprios e técnicos: UTF-16 válido, sem NUL e sem
    /// controle. A unidade 0x0001 antes do fim é controle.
    pub fn initEstrito(fio: []const u8) ErroLeitura!Texto {
        const t = try init(fio);
        var l: Leitor = .{ .t = t };
        while (try l.estrito()) |c| if (ehControle(c)) return error.Controle;
        return t;
    }

    /// Quantas unidades UTF-16, sem o terminador.
    pub fn unidades(t: Texto) usize {
        return t.fio.len / 2 - 1;
    }

    pub fn unidade(t: Texto, i: usize) u16 {
        return std.mem.readInt(u16, t.fio[2 * i ..][0..2], .big);
    }

    /// O tamanho exato do UTF-8 que `utf8` produz.
    pub fn tamanhoUtf8(t: Texto) usize {
        var n: usize = 0;
        var l: Leitor = .{ .t = t };
        while (l.leniente()) |c| n += std.unicode.utf8CodepointSequenceLength(c) catch unreachable;
        return n;
    }

    /// Converte para UTF-8 em `buf`. Surrogate órfão e caractere de controle viram U+FFFD (a
    /// leitura leniente, para nomes de terceiros); num texto que passou na estrita, a conversão
    /// é exata. `max_texto_utf8` bytes sempre bastam.
    pub fn utf8(t: Texto, buf: []u8) error{SemEspaco}![]u8 {
        var n: usize = 0;
        var l: Leitor = .{ .t = t };
        while (l.leniente()) |c| {
            const k = std.unicode.utf8CodepointSequenceLength(c) catch unreachable;
            if (buf.len - n < k) return error.SemEspaco;
            _ = std.unicode.utf8Encode(c, buf[n..][0..k]) catch unreachable;
            n += k;
        }
        return buf[0..n];
    }

    /// Compara com um texto do app (UTF-8), unidade a unidade e sem normalizar: é a comparação
    /// do "nome exato". UTF-8 inválido nunca é igual.
    pub fn igual(t: Texto, app: []const u8) bool {
        const view = std.unicode.Utf8View.init(app) catch return false;
        var it = view.iterator();
        const n = t.unidades();
        var i: usize = 0;
        while (it.nextCodepoint()) |c| {
            var u: [2]u16 = undefined;
            var k: usize = 1;
            if (c < 0x10000) {
                u[0] = @intCast(c);
            } else {
                const d = c - 0x10000;
                u = .{ @intCast(0xd800 + (d >> 10)), @intCast(0xdc00 + (d & 0x3ff)) };
                k = 2;
            }
            if (n - i < k) return false;
            for (u[0..k]) |x| {
                if (t.unidade(i) != x) return false;
                i += 1;
            }
        }
        return i == n;
    }
};

/// Percorre os pontos de código de um texto, sem o terminador.
const Leitor = struct {
    t: Texto,
    i: usize = 0,

    /// O próximo ponto, ou `Utf16Invalido` num surrogate órfão (que fica consumido).
    fn estrito(l: *Leitor) ErroLeitura!?u21 {
        const n = l.t.unidades();
        if (l.i >= n) return null;
        const u = l.t.unidade(l.i);
        l.i += 1;
        if (std.unicode.utf16IsLowSurrogate(u)) return error.Utf16Invalido;
        if (!std.unicode.utf16IsHighSurrogate(u)) return u;
        if (l.i < n) {
            const v = l.t.unidade(l.i);
            if (std.unicode.utf16IsLowSurrogate(v)) {
                l.i += 1;
                return 0x10000 + (@as(u21, u - 0xd800) << 10) + (v - 0xdc00);
            }
        }
        return error.Utf16Invalido;
    }

    /// O próximo ponto, com U+FFFD no lugar do que a leitura estrita recusaria.
    fn leniente(l: *Leitor) ?u21 {
        const c = (l.estrito() catch return std.unicode.replacement_character) orelse return null;
        return if (ehControle(c)) std.unicode.replacement_character else c;
    }
};

/// Converte UTF-8 (o lado do app) para o fio, UTF-16BE ‖ `00 01`, em `out`. Aplica os limites
/// de escrita (§2.4): UTF-8 válido, sem controle (nem NUL) e até 256 unidades. O texto vazio
/// vira só `00 01`.
pub fn textoParaFio(utf8: []const u8, out: *[max_fio_escrita]u8) ErroTexto![]u8 {
    const view = std.unicode.Utf8View.init(utf8) catch return error.Utf8Invalido;
    var it = view.iterator();
    var n: usize = 0;
    while (it.nextCodepoint()) |c| {
        if (ehControle(c)) return error.Controle;
        if (c < 0x10000) {
            if (n + 2 > 2 * max_unidades_escrita) return error.TextoLongo;
            std.mem.writeInt(u16, out[n..][0..2], @intCast(c), .big);
            n += 2;
        } else {
            if (n + 4 > 2 * max_unidades_escrita) return error.TextoLongo;
            const d = c - 0x10000;
            std.mem.writeInt(u16, out[n..][0..2], @intCast(0xd800 + (d >> 10)), .big);
            std.mem.writeInt(u16, out[n + 2 ..][0..2], @intCast(0xdc00 + (d & 0x3ff)), .big);
            n += 4;
        }
    }
    out[n..][0..2].* = .{ 0, 1 };
    return out[0 .. n + 2];
}

// --- Leitura ------------------------------------------------------------------------------

/// Um registro lido: a tag e o valor, um pedaço do buffer original.
pub const Registro = struct {
    tag: u32,
    valor: []const u8,
    /// O nível onde o registro está (a mensagem é o nível 0).
    nivel: u8 = 0,

    fn conferir(r: Registro, t: Tipo) ErroLeitura!void {
        if (tipoDe(r.tag) != t) return error.TipoErrado;
    }

    fn fixo(r: Registro, t: Tipo, comptime n: usize) ErroLeitura!*const [n]u8 {
        try r.conferir(t);
        if (r.valor.len != n) return error.TamanhoErrado;
        return r.valor[0..n];
    }

    pub fn int32(r: Registro) ErroLeitura!u32 {
        return std.mem.readInt(u32, try r.fixo(.int32, 4), .big);
    }

    pub fn int64(r: Registro) ErroLeitura!u64 {
        return std.mem.readInt(u64, try r.fixo(.int64, 8), .big);
    }

    pub fn flag(r: Registro) ErroLeitura!bool {
        const v = std.mem.readInt(u32, try r.fixo(.flag, 4), .big);
        if (v > 1) return error.FlagInvalida;
        return v == 1;
    }

    pub fn guid(r: Registro) ErroLeitura![16]u8 {
        return (try r.fixo(.guid, 16)).*;
    }

    /// Bytes binários de tamanho fixo `n` (tipo 0x09).
    pub fn binario(r: Registro, comptime n: usize) ErroLeitura![n]u8 {
        return (try r.fixo(.binario, n)).*;
    }

    /// Segredo ou blob (tipo 0x0a), de qualquer tamanho; os limites são de cada campo.
    pub fn blob(r: Registro) ErroLeitura![]const u8 {
        try r.conferir(.blob);
        return r.valor;
    }

    /// Texto na leitura leniente: só o enquadramento é conferido.
    pub fn texto(r: Registro) ErroLeitura!Texto {
        try r.conferir(.texto);
        return Texto.init(r.valor);
    }

    /// Texto na leitura estrita (campos próprios e técnicos).
    pub fn textoEstrito(r: Registro) ErroLeitura!Texto {
        try r.conferir(.texto);
        return Texto.initEstrito(r.valor);
    }

    /// Os bytes ASCII, sem o NUL final (§2.5).
    pub fn asciiz(r: Registro) ErroLeitura![]const u8 {
        try r.conferir(.asciiz);
        const v = r.valor;
        if (v.len == 0 or v[v.len - 1] != 0) return error.AsciizInvalido;
        for (v[0 .. v.len - 1]) |b| if (b == 0 or b >= 0x80) return error.AsciizInvalido;
        return v[0 .. v.len - 1];
    }

    /// Abre o contêiner, validando o nível de dentro.
    pub fn conteiner(r: Registro) ErroLeitura!Conteiner {
        try r.conferir(.conteiner);
        if (r.nivel + 1 >= max_profundidade) return error.FundoDemais;
        return Conteiner.initNivel(r.valor, r.nivel + 1);
    }
};

/// Um nível de registros já validado (§2.1): os cabeçalhos e os tamanhos fecham até o fim.
pub const Conteiner = struct {
    bytes: []const u8,
    nivel: u8 = 0,

    /// Valida `bytes` como o nível externo de uma mensagem.
    pub fn init(bytes: []const u8) ErroLeitura!Conteiner {
        return initNivel(bytes, 0);
    }

    fn initNivel(bytes: []const u8, nivel: u8) ErroLeitura!Conteiner {
        if (bytes.len > max_bytes) return error.GrandeDemais;
        var resto = bytes;
        var n: usize = 0;
        while (resto.len != 0) : (n += 1) {
            if (n == max_registros) return error.GrandeDemais;
            if (resto.len < tamanho_cabecalho) return error.CabecalhoTruncado;
            const l = std.mem.readInt(u32, resto[0..4], .big);
            if (l > resto.len - tamanho_cabecalho) return error.ValorTruncado;
            resto = resto[tamanho_cabecalho + l ..];
        }
        return .{ .bytes = bytes, .nivel = nivel };
    }

    /// Todos os registros do nível, na ordem.
    pub fn iterador(c: Conteiner) Iterador {
        return .{ .resto = c.bytes, .nivel = c.nivel };
    }

    /// As ocorrências de `tag`, na ordem: é assim que se lê uma lista (§2.7).
    pub fn todos(c: Conteiner, tag: u32) Iterador {
        return .{ .resto = c.bytes, .nivel = c.nivel, .filtro = tag };
    }

    pub fn contar(c: Conteiner, tag: u32) usize {
        var it = c.todos(tag);
        var n: usize = 0;
        while (it.next()) |_| n += 1;
        return n;
    }

    /// Um campo singular: `null` se não veio, `Repetido` se veio duas vezes (§2.7).
    pub fn um(c: Conteiner, tag: u32) ErroLeitura!?Registro {
        var it = c.todos(tag);
        const r = it.next() orelse return null;
        if (it.next() != null) return error.Repetido;
        return r;
    }

    /// Um campo singular e obrigatório.
    pub fn obrigatorio(c: Conteiner, tag: u32) ErroLeitura!Registro {
        return (try c.um(tag)) orelse error.Ausente;
    }
};

/// Percorre um `Conteiner` já validado; não serve para bytes crus.
pub const Iterador = struct {
    resto: []const u8,
    nivel: u8,
    filtro: ?u32 = null,

    pub fn next(it: *Iterador) ?Registro {
        while (it.resto.len != 0) {
            const l = std.mem.readInt(u32, it.resto[0..4], .big);
            const r: Registro = .{
                .tag = std.mem.readInt(u32, it.resto[4..8], .big),
                .valor = it.resto[tamanho_cabecalho..][0..l],
                .nivel = it.nivel,
            };
            it.resto = it.resto[tamanho_cabecalho + l ..];
            if (it.filtro == null or it.filtro.? == r.tag) return r;
        }
        return null;
    }
};

/// Uma mensagem lida (§2.6): o opcode da direção e o nível externo inteiro.
pub const Mensagem = struct {
    op: u32,
    raiz: Conteiner,
};

/// Valida o nível externo e acha o opcode da direção, que tem de aparecer exatamente uma vez.
/// Ele é achado pela tag, não pela posição. A mensagem vazia não tem opcode: é inválida.
pub fn lerMensagem(bytes: []const u8, direcao: Direcao) ErroLeitura!Mensagem {
    const raiz = try Conteiner.init(bytes);
    const op = try (try raiz.obrigatorio(@backingInt(direcao))).int32();
    return .{ .op = op, .raiz = raiz };
}

// --- Escrita ------------------------------------------------------------------------------

/// Escreve registros num `*std.Io.Writer`. Para montar num buffer do chamador, use
/// `std.Io.Writer.fixed`: buffer cheio vira `error.WriteFailed`.
///
/// O tamanho de cada contêiner é preenchido no `fechar`. Para isso, enquanto há contêiner
/// aberto, os bytes desde o cabeçalho do mais externo ficam no buffer do Writer (`preserve`):
/// num Writer que esvazia para um destino, o buffer precisa comportar o maior contêiner.
pub const Codificador = struct {
    w: *std.Io.Writer,
    /// Bytes escritos até agora.
    total: usize = 0,
    /// Onde começa, em `total`, o cabeçalho de cada contêiner aberto.
    abertos: [max_profundidade]usize = undefined,
    nivel: usize = 0,

    pub fn init(w: *std.Io.Writer) Codificador {
        return .{ .w = w };
    }

    /// Começa uma mensagem com o opcode da direção como primeiro registro (§2.6).
    pub fn mensagem(w: *std.Io.Writer, direcao: Direcao, op: u32) std.Io.Writer.Error!Codificador {
        var e: Codificador = .init(w);
        try e.int32(@backingInt(direcao), op);
        return e;
    }

    fn escrever(e: *Codificador, bytes: []const u8) std.Io.Writer.Error!void {
        if (e.nivel == 0) {
            try e.w.writeAll(bytes);
        } else {
            const preserva = e.total - e.abertos[0];
            @memcpy(try e.w.writableSlicePreserve(preserva, bytes.len), bytes);
        }
        e.total += bytes.len;
    }

    fn cabecalho(e: *Codificador, tag: u32, len: usize) std.Io.Writer.Error!void {
        var h: [tamanho_cabecalho]u8 = undefined;
        std.mem.writeInt(u32, h[0..4], @intCast(len), .big);
        std.mem.writeInt(u32, h[4..8], tag, .big);
        if (e.nivel == 0 and tipoDe(tag) == .conteiner) {
            // O cabeçalho de um contêiner externo tem de ficar no buffer até o `fechar`.
            @memcpy(try e.w.writableSlicePreserve(0, h.len), &h);
            e.total += h.len;
        } else try e.escrever(&h);
    }

    /// Um registro qualquer, sem conferir o tipo da tag.
    pub fn registro(e: *Codificador, tag: u32, valor: []const u8) std.Io.Writer.Error!void {
        try e.cabecalho(tag, valor.len);
        try e.escrever(valor);
    }

    pub fn int32(e: *Codificador, tag: u32, v: u32) std.Io.Writer.Error!void {
        std.debug.assert(tipoDe(tag) == .int32);
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        try e.registro(tag, &b);
    }

    pub fn int64(e: *Codificador, tag: u32, v: u64) std.Io.Writer.Error!void {
        std.debug.assert(tipoDe(tag) == .int64);
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, v, .big);
        try e.registro(tag, &b);
    }

    pub fn flag(e: *Codificador, tag: u32, v: bool) std.Io.Writer.Error!void {
        std.debug.assert(tipoDe(tag) == .flag);
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, @intFromBool(v), .big);
        try e.registro(tag, &b);
    }

    pub fn guid(e: *Codificador, tag: u32, v: [16]u8) std.Io.Writer.Error!void {
        std.debug.assert(tipoDe(tag) == .guid);
        try e.registro(tag, &v);
    }

    pub fn binario(e: *Codificador, tag: u32, v: []const u8) std.Io.Writer.Error!void {
        std.debug.assert(tipoDe(tag) == .binario);
        try e.registro(tag, v);
    }

    pub fn blob(e: *Codificador, tag: u32, v: []const u8) std.Io.Writer.Error!void {
        std.debug.assert(tipoDe(tag) == .blob);
        try e.registro(tag, v);
    }

    /// Texto do app (UTF-8), convertido e conferido por `textoParaFio`.
    pub fn texto(e: *Codificador, tag: u32, utf8: []const u8) ErroEscrita!void {
        std.debug.assert(tipoDe(tag) == .texto);
        var buf: [max_fio_escrita]u8 = undefined;
        try e.registro(tag, try textoParaFio(utf8, &buf));
    }

    /// ASCII sem NUL; o `00` final é acrescentado aqui (§2.5).
    pub fn asciiz(e: *Codificador, tag: u32, ascii: []const u8) ErroEscrita!void {
        std.debug.assert(tipoDe(tag) == .asciiz);
        for (ascii) |b| if (b == 0 or b >= 0x80) return error.AsciizInvalido;
        try e.cabecalho(tag, ascii.len + 1);
        try e.escrever(ascii);
        try e.escrever(&.{0});
    }

    /// Abre um contêiner. O tamanho vai como 0 e é preenchido no `fechar`.
    pub fn abrir(e: *Codificador, tag: u32) std.Io.Writer.Error!void {
        std.debug.assert(tipoDe(tag) == .conteiner);
        std.debug.assert(e.nivel < max_profundidade);
        const inicio = e.total;
        try e.cabecalho(tag, 0);
        e.abertos[e.nivel] = inicio;
        e.nivel += 1;
    }

    /// Fecha o contêiner aberto por último e grava o tamanho dele.
    pub fn fechar(e: *Codificador) void {
        std.debug.assert(e.nivel > 0);
        e.nivel -= 1;
        const desde = e.total - e.abertos[e.nivel];
        const buf = e.w.buffered();
        std.mem.writeInt(u32, buf[buf.len - desde ..][0..4], @intCast(desde - tamanho_cabecalho), .big);
    }
};

// --- Testes (spec 02, §2) -----------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

/// Uma mensagem com contêineres aninhados (três níveis) e um campo depois deles.
fn aninhada(e: *Codificador) ErroEscrita!void {
    try e.int32(0x0100031F, 43);
    try e.abrir(0x00001332);
    try e.int64(0x02000340, 7);
    try e.abrir(0x00001317);
    try e.texto(0x03000304, "Olá");
    try e.flag(0x0b00033f, true);
    e.fechar();
    try e.guid(0x0d000309, hex("5f3a9c10e2b74d0a8c6e11f0a2b3c4d5"));
    e.fechar();
    try e.asciiz(0x0e00036c, "1.2.3.4");
    try e.binario(0x09000305, &hex("0102"));
    try e.blob(0x0a0001c8, "");
}

const aninhada_hex = hex("00000004" ++ "0100031f" ++ "0000002b" ++
    "0000004c" ++ "00001332" ++
    "00000008" ++ "02000340" ++ "0000000000000007" ++
    "0000001c" ++ "00001317" ++
    "00000008" ++ "03000304" ++ "004f006c00e10001" ++
    "00000004" ++ "0b00033f" ++ "00000001" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000008" ++ "0e00036c" ++ "312e322e332e3400" ++
    "00000002" ++ "09000305" ++ "0102" ++
    "00000000" ++ "0a0001c8");

test "codificador: contêineres aninhados num buffer, com o tamanho preenchido no fim" {
    var buf: [160]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var e: Codificador = .init(&w);
    try aninhada(&e);
    try testing.expectEqual(@as(usize, 0), e.nivel);
    try testing.expectEqualSlices(u8, &aninhada_hex, w.buffered());

    // Buffer curto: o Writer fixo recusa, não estoura.
    var curto: [100]u8 = undefined;
    var wc: std.Io.Writer = .fixed(&curto);
    var ec: Codificador = .init(&wc);
    try testing.expectError(error.WriteFailed, aninhada(&ec));
}

/// Um Writer que esvazia para `saida` a cada buffer cheio, como um socket.
const Coletor = struct {
    w: std.Io.Writer,
    saida: [256]u8 = undefined,
    n: usize = 0,

    fn init(buffer: []u8) Coletor {
        return .{ .w = .{ .vtable = &.{ .drain = drain }, .buffer = buffer } };
    }

    fn por(c: *Coletor, bytes: []const u8) void {
        @memcpy(c.saida[c.n..][0..bytes.len], bytes);
        c.n += bytes.len;
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const c: *Coletor = @fieldParentPtr("w", w);
        c.por(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            c.por(d);
            n += d.len;
        }
        for (0..splat) |_| {
            c.por(data[data.len - 1]);
            n += data[data.len - 1].len;
        }
        return n;
    }
};

test "codificador: num Writer que esvazia no meio, os contêineres abertos ficam no buffer" {
    // 84 bytes comportam o maior contêiner (8 + 0x4c), mas não a mensagem (130).
    var buf: [84]u8 = undefined;
    var c: Coletor = .init(&buf);
    var e: Codificador = .init(&c.w);
    try aninhada(&e);
    try c.w.flush();
    try testing.expectEqualSlices(u8, &aninhada_hex, c.saida[0..c.n]);

    var a: std.Io.Writer.Allocating = .init(testing.allocator);
    defer a.deinit();
    var ea: Codificador = .init(&a.writer);
    try aninhada(&ea);
    try testing.expectEqualSlices(u8, &aninhada_hex, a.written());
}

test "decodificador: iterar, achar por tag e descer em contêineres" {
    const m = try lerMensagem(&aninhada_hex, .cliente);
    try testing.expectEqual(@as(u32, 43), m.op);
    try testing.expectError(error.Ausente, lerMensagem(&aninhada_hex, .servidor));

    var it = m.raiz.iterador();
    var tags: [8]u32 = undefined;
    var n: usize = 0;
    while (it.next()) |r| : (n += 1) tags[n] = r.tag;
    try testing.expectEqualSlices(u32, &.{ 0x0100031F, 0x00001332, 0x0e00036c, 0x09000305, 0x0a0001c8 }, tags[0..n]);

    const q = try (try m.raiz.obrigatorio(0x00001332)).conteiner();
    try testing.expectEqual(@as(u8, 1), q.nivel);
    try testing.expectEqual(@as(u64, 7), try (try q.obrigatorio(0x02000340)).int64());
    try testing.expectEqual(hex("5f3a9c10e2b74d0a8c6e11f0a2b3c4d5"), try (try q.obrigatorio(0x0d000309)).guid());
    const p = try (try q.obrigatorio(0x00001317)).conteiner();
    var nome: [16]u8 = undefined;
    try testing.expectEqualStrings("Olá", try (try (try p.obrigatorio(0x03000304)).textoEstrito()).utf8(&nome));
    try testing.expect(try (try p.obrigatorio(0x0b00033f)).flag());
    try testing.expectEqual(@as(?Registro, null), try p.um(0x0100030a));

    try testing.expectEqualStrings("1.2.3.4", try (try m.raiz.obrigatorio(0x0e00036c)).asciiz());
    try testing.expectEqual(hex("0102"), try (try m.raiz.obrigatorio(0x09000305)).binario(2));
    try testing.expectEqual(@as(usize, 0), (try (try m.raiz.obrigatorio(0x0a0001c8)).blob()).len);
    // O tipo vem do byte alto da tag; outro acessor é erro.
    try testing.expectError(error.TipoErrado, (try m.raiz.obrigatorio(0x00001332)).int32());
    try testing.expectError(error.TamanhoErrado, (try m.raiz.obrigatorio(0x09000305)).binario(16));
}

test "listas preservam a ordem; tags desconhecidas são ignoradas; singletons repetidos não" {
    const bytes = hex("00000004" ++ "01000320" ++ "00000026" ++
        "00000004" ++ "7f000001" ++ "00000001" ++ // tag desconhecida
        "00000004" ++ "0100030a" ++ "00000002" ++
        "00000004" ++ "0100030a" ++ "00000001");
    const m = try lerMensagem(&bytes, .servidor);
    try testing.expectEqual(@as(u32, 38), m.op);
    try testing.expectEqual(@as(usize, 2), m.raiz.contar(0x0100030a));
    var it = m.raiz.todos(0x0100030a);
    try testing.expectEqual(@as(u32, 2), try it.next().?.int32());
    try testing.expectEqual(@as(u32, 1), try it.next().?.int32());
    try testing.expectEqual(@as(?Registro, null), it.next());
    try testing.expectError(error.Repetido, m.raiz.um(0x0100030a));
}

test "texto: UTF-8 ↔ UTF-16BE ‖ 00 01, com par de surrogates e texto vazio" {
    var fio: [max_fio_escrita]u8 = undefined;
    const t = try textoParaFio("Ação 𝄞!", &fio);
    try testing.expectEqualSlices(u8, &hex("0041" ++ "00e7" ++ "00e3" ++ "006f" ++ "0020" ++ "d834dd1e" ++ "0021" ++ "0001"), t);
    const lido = try Texto.initEstrito(t);
    try testing.expectEqual(@as(usize, 8), lido.unidades());
    var buf: [32]u8 = undefined;
    try testing.expectEqual("Ação 𝄞!".len, lido.tamanhoUtf8());
    try testing.expectEqualStrings("Ação 𝄞!", try lido.utf8(&buf));
    try testing.expectError(error.SemEspaco, lido.utf8(buf[0..5]));

    try testing.expectEqualSlices(u8, &.{ 0, 1 }, try textoParaFio("", &fio));
    try testing.expectEqualStrings("", try (try Texto.initEstrito(&.{ 0, 1 })).utf8(&buf));
}

test "texto: comparação exata com UTF-8" {
    const t = try Texto.init(&hex("0041" ++ "00e7" ++ "d834dd1e" ++ "0001"));
    try testing.expect(t.igual("Aç𝄞"));
    try testing.expect(!t.igual("aç𝄞")); // sem ignorar maiúsculas
    try testing.expect(!t.igual("Aç"));
    try testing.expect(!t.igual("Aç𝄞 "));
    try testing.expect(!t.igual("Aç\xed\xa0\xb4")); // surrogate em UTF-8 é inválido
    try testing.expect((try Texto.init(&.{ 0, 1 })).igual(""));
    // Um surrogate órfão no fio não iguala nada.
    const orfao = try Texto.init(&hex("0041" ++ "d834" ++ "0001"));
    try testing.expect(!orfao.igual("A\u{FFFD}"));
    try testing.expect(!orfao.igual("A"));
}

test "texto: limites e recusas na escrita" {
    var fio: [max_fio_escrita]u8 = undefined;
    try testing.expectError(error.Utf8Invalido, textoParaFio("\xff", &fio));
    try testing.expectError(error.Utf8Invalido, textoParaFio("a\xc3", &fio));
    try testing.expectError(error.Utf8Invalido, textoParaFio("\xed\xa0\x80", &fio)); // surrogate
    try testing.expectError(error.Controle, textoParaFio("a\x00b", &fio));
    try testing.expectError(error.Controle, textoParaFio("tab\t", &fio));
    try testing.expectError(error.Controle, textoParaFio("\x7f", &fio));
    try testing.expectError(error.Controle, textoParaFio("\u{85}", &fio)); // C1
    const cheio: [256]u8 = @splat('a');
    try testing.expectEqual(@as(usize, 514), (try textoParaFio(&cheio, &fio)).len);
    try testing.expectError(error.TextoLongo, textoParaFio(&(cheio ++ "a".*), &fio));
    // 255 unidades e um par de surrogates: 257 unidades.
    try testing.expectError(error.TextoLongo, textoParaFio(cheio[0..255] ++ "𝄞", &fio));
}

test "texto malformado na leitura" {
    try testing.expectError(error.TextoTamanho, Texto.init(""));
    try testing.expectError(error.TextoTamanho, Texto.init(&hex("01")));
    try testing.expectError(error.TextoTamanho, Texto.init(&hex("004100")));
    const grande: [max_texto + 2]u8 = @splat(1);
    try testing.expectError(error.TextoTamanho, Texto.init(&grande));
    try testing.expectError(error.SemTerminador, Texto.init(&hex("00410000")));
    try testing.expectError(error.SemTerminador, Texto.init(&hex("0041")));
    try testing.expectError(error.Utf16Invalido, Texto.initEstrito(&hex("d8340001")));
    try testing.expectError(error.Utf16Invalido, Texto.initEstrito(&hex("dd1e00410001")));
    try testing.expectError(error.Utf16Invalido, Texto.initEstrito(&hex("d83400410001")));
    try testing.expectError(error.Controle, Texto.initEstrito(&hex("00000001")));
    try testing.expectError(error.Controle, Texto.initEstrito(&hex("000100410001")));
    try testing.expectError(error.Controle, Texto.initEstrito(&hex("009b0001")));

    // Leniente: os mesmos textos viram U+FFFD em vez de invalidar a mensagem.
    var buf: [32]u8 = undefined;
    const t = try Texto.init(&hex("0041" ++ "d834" ++ "0007" ++ "dd1e" ++ "d834dd1e" ++ "0001"));
    try testing.expectEqualStrings("A\u{FFFD}\u{FFFD}\u{FFFD}𝄞", try t.utf8(&buf));
    try testing.expectEqual(@as(usize, 14), t.tamanhoUtf8());
}

test "níveis malformados: cabeçalho e valor truncados, contêiner truncado, profundidade" {
    try testing.expectError(error.CabecalhoTruncado, lerMensagem(&hex("00000004" ++ "0100031f" ++ "00000004" ++ "00"), .cliente));
    try testing.expectError(error.CabecalhoTruncado, lerMensagem(&hex("00000004" ++ "0100031f" ++ "00000004" ++ "00000000010000"), .cliente));
    try testing.expectError(error.ValorTruncado, lerMensagem(&hex("00000005" ++ "0100031f" ++ "00000004"), .cliente));
    try testing.expectError(error.ValorTruncado, lerMensagem(&hex("00000004" ++ "0100031f" ++ "00000004" ++ "ffffffff" ++ "00001316"), .cliente));
    try testing.expectError(error.Ausente, lerMensagem("", .cliente));
    try testing.expectError(error.Repetido, lerMensagem(&hex("00000004" ++ "0100031f" ++ "00000004" ++ "00000004" ++ "0100031f" ++ "00000014"), .cliente));
    try testing.expectError(error.TamanhoErrado, lerMensagem(&hex("00000003" ++ "0100031f" ++ "000004"), .cliente));

    // O nível externo fecha, mas o contêiner por dentro não: só falha ao abrir.
    const truncado = hex("00000004" ++ "01000320" ++ "00000026" ++
        "0000000c" ++ "00001316" ++ "00000008" ++ "01000305" ++ "1a2b3c4d");
    const m = try lerMensagem(&truncado, .servidor);
    try testing.expectError(error.ValorTruncado, (try m.raiz.obrigatorio(0x00001316)).conteiner());
    const curto = hex("0000000e" ++ "00001316" ++ "00000004" ++ "01000305" ++ "1a2b3c4d" ++ "0000");
    const c = try Conteiner.init(&curto);
    try testing.expectError(error.CabecalhoTruncado, (try c.obrigatorio(0x00001316)).conteiner());

    // Oito níveis abrem (0 a 7); o nono não.
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var e: Codificador = .init(&w);
    for (0..max_profundidade) |_| try e.abrir(0x00001316);
    for (0..max_profundidade) |_| e.fechar();
    var it = (try Conteiner.init(w.buffered())).iterador();
    var r = it.next().?;
    for (1..max_profundidade) |_| {
        it = (try r.conteiner()).iterador();
        r = it.next().?;
    }
    try testing.expectEqual(@as(u8, max_profundidade - 1), r.nivel);
    try testing.expectError(error.FundoDemais, r.conteiner());
}

test "flags, ASCIIZ e limites de registros" {
    const f = Registro{ .tag = 0x0b00033f, .valor = &hex("00000002") };
    try testing.expectError(error.FlagInvalida, f.flag());
    const z = Registro{ .tag = 0x0b00033f, .valor = &hex("00000000") };
    try testing.expect(!try z.flag());

    const asciiz = struct {
        fn ler(v: []const u8) ErroLeitura![]const u8 {
            return (Registro{ .tag = 0x0e00036c, .valor = v }).asciiz();
        }
    }.ler;
    try testing.expectError(error.AsciizInvalido, asciiz(""));
    try testing.expectError(error.AsciizInvalido, asciiz("abc"));
    try testing.expectError(error.AsciizInvalido, asciiz("a\x00b\x00"));
    try testing.expectError(error.AsciizInvalido, asciiz("\xc3\xa1\x00"));
    try testing.expectEqualStrings("", try asciiz("\x00"));

    var buf: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var e: Codificador = .init(&w);
    try testing.expectError(error.AsciizInvalido, e.asciiz(0x0e00036c, "a\x00"));
    try testing.expectError(error.Controle, e.texto(0x03000304, "\x01"));

    // 16 384 registros vazios passam; 16 385 não.
    const muitos = try testing.allocator.alloc(u8, (max_registros + 1) * tamanho_cabecalho);
    defer testing.allocator.free(muitos);
    @memset(muitos, 0);
    _ = try Conteiner.init(muitos[0 .. max_registros * tamanho_cabecalho]);
    try testing.expectError(error.GrandeDemais, Conteiner.init(muitos));
}
