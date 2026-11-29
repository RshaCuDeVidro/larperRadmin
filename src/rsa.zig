//! O bootstrap RSA da sessão de controle (spec 01 §3 e §4): o marcador, a mensagem de 76
//! bytes com o segredo de sessão e a cifragem PKCS#1 v1.5 tipo 2 com a chave pública do
//! servidor.
const std = @import("std");
const hex = @import("hex.zig").bytes;

pub const Modulus = std.crypto.ff.Modulus(8192);

/// O primeiro frame do cliente e o eco do servidor (§3.1).
pub const marker = [4]u8{ 3, 0, 0, 0 };
pub const message_length = 76;
pub const secret_length = 64;
const exponent = [3]u8{ 1, 0, 1 };

/// Para que serve a sessão (§3.2).
pub const Purpose = enum(u32) {
    /// Registro de um dispositivo novo.
    register = 3,
    /// Sessão de anexação de longa duração (presença, redes).
    attach = 4,
    /// Sessão de coordenação para conectar a um peer.
    broker = 5,
};

/// O módulo da chave do servidor oficial (§4): 1536 bits, `e = 65537`.
pub const official_modulus: [192]u8 = hex("e5a22d757626a24793eccf9574b33e3c8a77c2fd468a44ab335095be04336584" ++
    "d9f47a9728f07478b161d3a004fca4fd36da5f28d436c51bcd0baa515909fc2a" ++
    "3697941554747892e205cc165e53d7758175738a4350f22583b2f415aabe3810" ++
    "b5fc60d3958c257523355152c0fca6b6167864514af08b0a0017c76d69d54dff" ++
    "12b63cd7b3d83da7d13315dad870e6f4813a0c58a4d0a7e4d783a4dc2d3b3fa7" ++
    "1528549a71c415e02428cf75626d1ef8a7bc654d44efbc249bd5e3ac1dbbba0d");

/// M: `u32le 3 ‖ u32le 0x4B ‖ u32le propósito ‖ Z` (§3.2). K0 é `Z[0:32]`.
pub fn message(purpose: Purpose, z: *const [secret_length]u8) [message_length]u8 {
    var m: [message_length]u8 = undefined;
    std.mem.writeInt(u32, m[0..4], 3, .little);
    std.mem.writeInt(u32, m[4..8], 0x4b, .little);
    std.mem.writeInt(u32, m[8..12], @backingInt(purpose), .little);
    m[12..].* = z.*;
    return m;
}

pub const PublicKey = struct {
    m: Modulus,
    /// k: a largura do módulo em bytes, que é também o tamanho do bloco cifrado.
    len: usize,

    /// Uma chave a partir do módulo em big-endian. Aceita de 87 a 1024 bytes, ímpar e sem
    /// zero à esquerda (§3.3).
    pub fn init(n: []const u8) error{BadKey}!PublicKey {
        if (n.len < 87 or n.len > 1024 or n[0] == 0) return error.BadKey;
        return .{ .m = Modulus.fromBytes(n, .big) catch return error.BadKey, .len = n.len };
    }

    pub fn official() PublicKey {
        return init(&official_modulus) catch unreachable;
    }

    /// Quantos bytes de PS a cifragem de M pede: `k − 79`.
    pub fn paddingLength(self: *const PublicKey) usize {
        return self.len - message_length - 3;
    }

    /// Cifra M com o padding `ps` (`paddingLength()` bytes, nenhum nulo) e escreve os k bytes
    /// em `out`: `int(00 02 ‖ PS ‖ 00 ‖ M)^e mod n`, com zeros à esquerda (§3.3).
    pub fn encrypt(self: *const PublicKey, msg: *const [message_length]u8, ps: []const u8, out: []u8) []u8 {
        std.debug.assert(ps.len == self.paddingLength() and std.mem.indexOfScalar(u8, ps, 0) == null);
        const k = self.len;
        var em: [1024]u8 = undefined;
        em[0] = 0;
        em[1] = 2;
        @memcpy(em[2..][0..ps.len], ps);
        em[2 + ps.len] = 0;
        em[k - message_length ..][0..message_length].* = msg.*;
        // EM começa com 00 e n não, então EM < n.
        const x = Modulus.Fe.fromBytes(self.m, em[0..k], .big) catch unreachable;
        const c = self.m.powWithEncodedPublicExponent(x, &exponent, .big) catch unreachable;
        c.toBytes(out[0..k], .big) catch unreachable;
        return out[0..k];
    }
};

/// O lado do servidor: o módulo e o expoente secreto `d`.
pub const PrivateKey = struct {
    public: PublicKey,
    /// `d` em big-endian. Precisa durar o tanto que a chave durar.
    d: []const u8,

    pub const Bootstrap = struct { purpose: Purpose, z: [secret_length]u8 };

    /// Decifra o bloco RSA do cliente e confere o padding, as constantes e o propósito
    /// (§3.4). Qualquer falha é a mesma: a conexão fecha sem resposta.
    pub fn decrypt(self: *const PrivateKey, block: []const u8) error{BadBlock}!Bootstrap {
        const k = self.public.len;
        if (block.len != k) return error.BadBlock;
        const x = Modulus.Fe.fromBytes(self.public.m, block, .big) catch return error.BadBlock;
        const y = self.public.m.powWithEncodedExponent(x, self.d, .big) catch return error.BadBlock;
        var em: [1024]u8 = undefined;
        y.toBytes(em[0..k], .big) catch return error.BadBlock;
        if (em[0] != 0 or em[1] != 2) return error.BadBlock;
        const sep = std.mem.findScalar(u8, em[2..k], 0) orelse return error.BadBlock;
        if (sep < 8) return error.BadBlock;
        const m = em[2 + sep + 1 .. k];
        if (m.len != message_length) return error.BadBlock;
        if (std.mem.readInt(u32, m[0..4], .little) != 3 or std.mem.readInt(u32, m[4..8], .little) != 0x4b) return error.BadBlock;
        const purpose = std.enums.fromInt(Purpose, std.mem.readInt(u32, m[8..12], .little)) orelse return error.BadBlock;
        return .{ .purpose = purpose, .z = m[12..][0..secret_length].* };
    }
};

/// Uma chave de 1536 bits só para os testes (gerada com o openssl para isso). Nunca use fora
/// deles: a parte privada está aqui, à vista.
pub const teste = struct {
    pub const n = hex("d16eb85104ef6711915c6fd31fa6dc461e76120f5ebf54e756b33e898adf91ea" ++
        "ffd304a313d4fde50d8e7d19d1220634447f99e846efe19b2cd1c5156a6652d7" ++
        "bcde397fab1e58469e61acd1e77b8ea912aa43b171a092506ca0b07e41a6c20f" ++
        "d70866da7c37a42b22be95fd097ec6636f85c3a7aa503a20720ceabd90dfac7c" ++
        "51a280cfbab6aac7c1781f9e06b9b99afdb30441546c9fa631ee8cfade1dc285" ++
        "6d22e25332e128066368a7df0e11d7b4119c401d167ef66fdaeb0864a36300cb");
    pub const d = hex("979df557ca1fdad910080078b28065156a36060b1487a55ab91c9898906e1c40" ++
        "29a645c41db6637c705d085a2959dd6df76cfd29f838ef761c735c9f8d60b876" ++
        "b0a79caebd5e01805666d5eb3c0eea0fa2909ae31a24a9e8094c2799afc39ed6" ++
        "f36df08fe4acfd104cf43b8017a3a3877c9f699547cc26d934467353965f7819" ++
        "13dfa89b09cd66ba1094667dc89ad19c415e4316dcb41725f5be10a51776868c" ++
        "c1baa60b713cfc37e632f5087edd2870ef60e84dd672e60bdbdd1c36fbb497b9");
};

/// Enche `buf` de bytes aleatórios não nulos (o PS).
pub fn nonzeroRandom(io: std.Io, buf: []u8) void {
    io.random(buf);
    for (buf) |*b| while (b.* == 0) {
        var one: [1]u8 = undefined;
        io.random(&one);
        b.* = one[0];
    };
}

// --- Testes (spec 01, §13) ---------------------------------------------------------------

const testing = std.testing;

test "V9: bloco RSA de bootstrap com a chave oficial" {
    var z: [secret_length]u8 = undefined;
    for (&z, 0x40..) |*b, i| b.* = @intCast(i);
    const m = message(.register, &z);
    try testing.expectEqualSlices(u8, &hex("030000004b00000003000000404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"), &m);

    const key = PublicKey.official();
    try testing.expectEqual(@as(usize, 113), key.paddingLength());
    var ps: [113]u8 = undefined;
    for (&ps, 0..) |*b, i| b.* = @intCast((37 * i + 11) % 255 + 1);
    var out: [192]u8 = undefined;
    try testing.expectEqualSlices(u8, &hex("34c563e866acfd3b9e60c5a051ef80ae4f3a358fd4bd2c54f7accd6423474999f724107c471e2f287b1aafb6c4a635141f26bfffef59f85e67b39872970a359763ce2b594eb53e6040409348808d26f988cd309f756fee8138bc344050ec31b33875796b7438a367addac788078438e3a6d88fb96226a9836b0c211295ab354c6c215947e368b782871087ca5ce64f53b88de4ebed8a7545a66707077ecca65de3326311c12972c9ef3c8689c153e827067654f663b63b2f83c918dd45bda419"), key.encrypt(&m, &ps, &out));
}

test "o servidor decifra o bloco do cliente" {
    const pub_ = try PublicKey.init(&teste.n);
    const priv: PrivateKey = .{ .public = pub_, .d = &teste.d };
    var z: [secret_length]u8 = undefined;
    for (&z, 0..) |*b, i| b.* = @intCast(i * 3 + 1);
    var ps: [113]u8 = undefined;
    for (&ps, 0..) |*b, i| b.* = @intCast(i % 250 + 1);
    var out: [192]u8 = undefined;
    const bloco = pub_.encrypt(&message(.attach, &z), &ps, &out);
    const boot = try priv.decrypt(bloco);
    try testing.expectEqual(Purpose.attach, boot.purpose);
    try testing.expectEqual(z, boot.z);
    out[100] ^= 1;
    try testing.expectError(error.BadBlock, priv.decrypt(&out));
    try testing.expectError(error.BadBlock, priv.decrypt(out[0..191]));
}

test "chaves inválidas" {
    try testing.expectError(error.BadKey, PublicKey.init(&@as([86]u8, @splat(0xff))));
    try testing.expectError(error.BadKey, PublicKey.init(&([_]u8{0} ++ official_modulus)));
    var par = official_modulus;
    par[191] ^= 1;
    try testing.expectError(error.BadKey, PublicKey.init(&par));
}
