//! O canal cifrado (CChannel, spec 01 §5–§7) e o enquadramento dos frames TCP (§2).
//!
//! Cada registro é AES-256-CBC sem PKCS#7, com um trailer de 8 bytes que não usa a chave: é
//! uma soma de verificação, não um MAC, e trocá-lo por HMAC quebra a compatibilidade. Os IVs
//! são encadeados (o último bloco cifrado vira o IV do registro seguinte) e sobrevivem ao
//! rekey.
const std = @import("std");
const aes = std.crypto.core.aes;
const md4 = @import("md4.zig");

pub const key_length = 32;
pub const block_length = 16;
/// Limites do corpo de um frame (§2.2): durante o SH e o Login, e na sessão estabelecida.
pub const max_handshake_frame = 65536;
pub const max_frame = 4 * 1024 * 1024;
/// O maior plaintext que ainda cabe num frame de `max_frame`.
pub const max_plaintext = max_frame - 24;

pub const OpenError = error{ BadLength, BadPadding, BadTrailer };

/// O tamanho do registro cifrado de um plaintext de `len` bytes (§6.1, passo 1).
pub fn sealedLen(len: usize) usize {
    return (len + 24) / block_length * block_length;
}

/// O trailer de uma região R (§6.1, passos 4–6): a soma dos blocos u64le de R (o último
/// completado com zeros à direita), o MD4 dessa soma em u64le e a dobra `D[i] + D[i+8]`.
pub fn trailer(region: []const u8) [8]u8 {
    var s: u64 = 0;
    var i: usize = 0;
    while (region.len - i >= 8) : (i += 8) s +%= std.mem.readInt(u64, region[i..][0..8], .little);
    if (i < region.len) {
        var last: [8]u8 = @splat(0);
        @memcpy(last[0 .. region.len - i], region[i..]);
        s +%= std.mem.readInt(u64, &last, .little);
    }
    var le: [8]u8 = undefined;
    std.mem.writeInt(u64, &le, s, .little);
    var d: [md4.digest_length]u8 = undefined;
    md4.hash(&le, &d);
    var a: [8]u8 = undefined;
    for (&a, 0..) |*o, k| o.* = d[k] +% d[k + 8];
    return a;
}

pub const Channel = struct {
    enc: aes.AesEncryptCtx(aes.Aes256),
    dec: aes.AesDecryptCtx(aes.Aes256),
    iv_enc: [block_length]u8 = @splat(0),
    iv_dec: [block_length]u8 = @splat(0),

    /// Um canal novo: a mesma chave nas duas direções e os dois IVs zerados.
    pub fn init(key: [key_length]u8) Channel {
        return .{ .enc = aes.Aes256.initEnc(key), .dec = aes.Aes256.initDec(key) };
    }

    /// Troca as duas chaves e mantém os IVs (§7).
    pub fn rekey(self: *Channel, key: [key_length]u8) void {
        self.enc = aes.Aes256.initEnc(key);
        self.dec = aes.Aes256.initDec(key);
    }

    /// Cifra `plain` (1 byte ou mais) em `out`, que precisa de `sealedLen(plain.len)` bytes e
    /// não pode se sobrepor a `plain`. Devolve o registro.
    pub fn seal(self: *Channel, plain: []const u8, out: []u8) []u8 {
        @memcpy(out[0..plain.len], plain);
        return self.sealInPlace(out, plain.len);
    }

    /// Como `seal`, com o plaintext já em `buf[0..len]`.
    pub fn sealInPlace(self: *Channel, buf: []u8, len: usize) []u8 {
        std.debug.assert(len >= 1 and len <= max_plaintext);
        const t = sealedLen(len);
        const b = buf[0..t];
        @memset(b[len .. t - 9], 0xcc);
        b[t - 9 ..][0..8].* = trailer(b[0 .. t - 9]);
        b[t - 1] = @intCast(t - len);
        var iv = self.iv_enc;
        var i: usize = 0;
        while (i < t) : (i += block_length) {
            const blk = b[i..][0..block_length];
            for (blk, iv) |*x, y| x.* ^= y;
            self.enc.encrypt(blk, blk);
            iv = blk.*;
        }
        self.iv_enc = iv;
        return b;
    }

    /// Decifra o registro no lugar e devolve o plaintext (um pedaço de `rec`). O IV de
    /// decifragem avança antes da verificação, inclusive quando ela falha (§6.2, passo 3).
    pub fn open(self: *Channel, rec: []u8) OpenError![]u8 {
        if (rec.len < block_length or rec.len % block_length != 0) return error.BadLength;
        var prev = self.iv_dec;
        var i: usize = 0;
        while (i < rec.len) : (i += block_length) {
            const blk = rec[i..][0..block_length];
            const c = blk.*;
            self.dec.decrypt(blk, &c);
            for (blk, prev) |*x, y| x.* ^= y;
            prev = c;
        }
        self.iv_dec = prev;
        const t = rec.len;
        const pad = rec[t - 1];
        if (pad < 9 or pad >= 25 or pad >= t) return error.BadPadding;
        // Os bytes de enchimento não são conferidos: só entram na soma (§6.2, passo 7).
        const want = trailer(rec[0 .. t - 9]);
        if (!std.crypto.timing_safe.eql([8]u8, want, rec[t - 9 ..][0..8].*)) return error.BadTrailer;
        return rec[0 .. t - pad];
    }
};

/// Lê um frame (`u32be` tamanho ‖ corpo) para `buf`. Um tamanho 0 ou maior que `buf` é erro
/// de protocolo, e a conexão deve ser fechada sem ler o corpo (§2.1 e §2.3).
pub fn readFrame(r: *std.Io.Reader, buf: []u8) (std.Io.Reader.Error || error{BadFrame})![]u8 {
    const len = try r.takeInt(u32, .big);
    if (len == 0 or len > buf.len) return error.BadFrame;
    try r.readSliceAll(buf[0..len]);
    return buf[0..len];
}

pub fn writeFrame(w: *std.Io.Writer, body: []const u8) std.Io.Writer.Error!void {
    try w.writeInt(u32, @intCast(body.len), .big);
    try w.writeAll(body);
}

// --- Testes (spec 01, §13) ---------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

test "V1: trailer nos casos de borda" {
    try testing.expectEqual(hex("88d8c169cb3cb981"), trailer(&@as([24]u8, @splat(0xff))));
    try testing.expectEqual(hex("5bd314473b227751"), trailer(&hex("010203")));
}

const v2_key = hex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
const v2 = [_]struct { plain: []const u8, sealed: []const u8, iv: [16]u8 }{
    .{
        .plain = "Olá, canal! registro #1 do vetor A",
        .sealed = &hex("b576d5018545043f4fab0aa3b322c5e0a283746686f9a732030b9fe33d90bfda883108135ab1d09572c34c2eab0cd289"),
        .iv = hex("883108135ab1d09572c34c2eab0cd289"),
    },
    .{
        .plain = &hex("00010203040506"),
        .sealed = &hex("680f859df74041a66a59fde7f5fa9abf"),
        .iv = hex("680f859df74041a66a59fde7f5fa9abf"),
    },
    .{
        .plain = &@as([23]u8, @splat('Q')),
        .sealed = &hex("425ed04e2ecf764e20249b16ada59fef49fca75b3c20faa723b8b5b389fde446"),
        .iv = hex("49fca75b3c20faa723b8b5b389fde446"),
    },
};

test "V2: três registros encadeados, cifrando e decifrando" {
    var tx: Channel = .init(v2_key);
    var rx: Channel = .init(v2_key);
    for (v2) |r| {
        var buf: [64]u8 = undefined;
        const sealed = tx.seal(r.plain, &buf);
        try testing.expectEqualSlices(u8, r.sealed, sealed);
        try testing.expectEqual(r.iv, tx.iv_enc);
        try testing.expectEqualSlices(u8, r.plain, try rx.open(sealed));
        try testing.expectEqual(r.iv, rx.iv_dec);
    }
}

test "V3: registro adulterado falha, mas o IV avança e o seguinte decifra" {
    var tx: Channel = .init(v2_key);
    var rx: Channel = .init(v2_key);
    var buf: [64]u8 = undefined;
    for (v2) |r| _ = try rx.open(tx.seal(r.plain, &buf));

    const quarto = tx.seal("quarto registro, que chega adulterado no caminho", &buf);
    const ultimo: [16]u8 = quarto[quarto.len - 16 ..][0..16].*;
    quarto[0] ^= 1;
    try testing.expect(std.meta.isError(rx.open(quarto)));
    try testing.expectEqual(ultimo, rx.iv_dec);

    try testing.expectEqualStrings("quinto, íntegro", try rx.open(tx.seal("quinto, íntegro", &buf)));
}

test "V4: o rekey troca as chaves e mantém os IVs" {
    var ch: Channel = .init(hex("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f"));
    var buf: [32]u8 = undefined;
    try testing.expectEqualSlices(u8, &hex("7d0b5e4a446533d1a9303bebe5146080bce5dca490bb15499bbc34012f85207a"), ch.seal("antes do rekey", &buf));
    try testing.expectEqual(hex("bce5dca490bb15499bbc34012f85207a"), ch.iv_enc);
    ch.rekey(hex("e1635c19d8dd3369015327b020e2636b91ee09d494112a6c19bb446657f3a79c"));
    try testing.expectEqualSlices(u8, &hex("5c58d8217acf6f5c5e079224bb07ce98058241e461b24fc92fcb9f1bd2d8b373"), ch.seal("depois do rekey", &buf));
}

test "registros com tamanho ou padding inválidos" {
    var ch: Channel = .init(v2_key);
    var curto: [15]u8 = @splat(0);
    try testing.expectError(error.BadLength, ch.open(&curto));
    var torto: [17]u8 = @splat(0);
    try testing.expectError(error.BadLength, ch.open(&torto));
    try testing.expectEqual(@as(usize, 16), sealedLen(1));
    try testing.expectEqual(@as(usize, 16), sealedLen(7));
    try testing.expectEqual(@as(usize, 32), sealedLen(8));
}

test "frames: leitura e escrita" {
    var out: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try writeFrame(&w, &.{ 3, 0, 0, 0 });
    try testing.expectEqualSlices(u8, &hex("0000000403000000"), w.buffered());

    var r: std.Io.Reader = .fixed(w.buffered());
    var buf: [8]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{ 3, 0, 0, 0 }, try readFrame(&r, &buf));

    var vazio: std.Io.Reader = .fixed(&hex("00000000"));
    try testing.expectError(error.BadFrame, readFrame(&vazio, &buf));
    var grande: std.Io.Reader = .fixed(&hex("00000009"));
    try testing.expectError(error.BadFrame, readFrame(&grande, &buf));
}
