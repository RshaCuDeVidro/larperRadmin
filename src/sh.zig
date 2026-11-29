//! A troca SH (spec 01 §8): SRP-6a com SHA-1 no grupo de 1536 bits do Radmin, e a identidade
//! e o verificador de rede privada (§9).
//!
//! As diferenças para o RFC 5054: a identidade é binária (8 bytes com os pares trocados), a
//! chave `K` tem 40 bytes (MGF1-SHA1 de `S`), e A e B entram em M1 e M2 como foram
//! transmitidos, sem padding. Só `u` usa A e B com padding.
const std = @import("std");
const Sha1 = std.crypto.hash.Sha1;
const hex = @import("hex.zig").bytes;

pub const Modulus = std.crypto.ff.Modulus(1536);
pub const Fe = Modulus.Fe;

pub const prime_length = 192;
/// N, primo seguro de 1536 bits (§8.1).
pub const prime: [prime_length]u8 = hex("e634471e75f2d76a0a3f5e252c5a6efb48edad645d31d9ecbc400416e14f5c6c" ++
    "2ed378602d6eb8e9478b99e6474932393538b4be7177e0e05d3aaed17b5ae87a" ++
    "a20f3dad37af019518f45b6dde76b2bfdfb140f379cc15383b304b7975b90796" ++
    "7553cd6fdaf08d68832b603120430a501067d21beb2ce2275a20036a2dc80f1c" ++
    "9d3ab9221afd5baceda5c2a31077c54fc6f274aaeba17ddd0b5c68f4f8e751a8" ++
    "90a58648147a82e6f4f532ccdc939a12942799a713500e17dd4f6ff216cd54c7");
pub const generator: u8 = 5;
/// `k = H(N ‖ PAD(g))` e `H(N) ⊕ H(g)`, constantes do grupo (os testes recalculam).
const multiplier = hex("7b12a483fe77c3ed56e5a4dd8e7acc4fe7ec1233");
const group_hash = hex("11516552b27cd364a4ea23de2b72fe6eb340ce54");

pub const key_length = 40;
pub const proof_length = 20;
/// O maior valor de um registro (`SHelper_GetMaxPacketSize`, §8.2).
pub const max_value = 0x2800;
/// A mensagem de falha: só o índice 0 (§8.3).
pub const reject = hex("1000000400000000");
/// O maior SH-2 (salt de `max_value` bytes); as outras mensagens cabem em `prime_length + 12`.
pub const max_message = 213 + max_value;

/// O tipo de um registro: os 5 bits altos do cabeçalho `u32be`, já na posição (§8.2).
pub const Tag = enum(u32) {
    index = 0x10000000,
    identity = 0x20000000,
    prime = 0x30000000,
    generator = 0x40000000,
    salt = 0x50000000,
    public = 0x60000000,
    proof = 0x70000000,
};

pub const Error = error{
    /// Fora do formato estrito de §8.2, ou com o índice errado.
    Malformed,
    /// O outro lado mandou a mensagem de falha.
    Rejected,
    /// O SH-2 não traz o grupo do Radmin.
    BadGroup,
    /// A ou B fora de `0 < x < N`, ou `u = 0`.
    BadPublic,
    /// M1 ou M2 não confere.
    BadProof,
    /// A senha tem menos de 6 bytes (§8.5).
    WeakPassword,
    /// O hash da senha deu zero; não acontece na prática.
    Degenerate,
};

pub const Rec = struct { tag: Tag, value: []const u8 };

/// Monta a mensagem `index` em `out`: o índice e depois os registros, na ordem.
pub fn encode(out: []u8, index: u32, recs: []const Rec) []u8 {
    var at: usize = 0;
    put(out, &at, .index, &std.mem.toBytes(std.mem.nativeToBig(u32, index)));
    for (recs) |r| put(out, &at, r.tag, r.value);
    return out[0..at];
}

fn put(out: []u8, at: *usize, tag: Tag, value: []const u8) void {
    std.debug.assert(value.len >= 1 and value.len <= max_value);
    std.mem.writeInt(u32, out[at.*..][0..4], @backingInt(tag) | @as(u32, @intCast(value.len)), .big);
    @memcpy(out[at.* + 4 ..][0..value.len], value);
    at.* += 4 + value.len;
}

/// Lê a mensagem `index`, que precisa ter exatamente os registros `tags`, nessa ordem, e nada
/// depois (§8.2). Devolve os valores. A mensagem de falha vira `error.Rejected`.
pub fn decode(comptime n: usize, msg: []const u8, index: u32, tags: [n]Tag) Error![n][]const u8 {
    var at: usize = 0;
    const first = try next(msg, &at, .index);
    if (first.len != 4) return error.Malformed;
    const got = std.mem.readInt(u32, first[0..4], .big);
    if (got == 0 and at == msg.len) return error.Rejected;
    if (got != index) return error.Malformed;
    var values: [n][]const u8 = undefined;
    for (tags, &values) |tag, *v| v.* = try next(msg, &at, tag);
    if (at != msg.len) return error.Malformed;
    return values;
}

fn next(msg: []const u8, at: *usize, tag: Tag) Error![]const u8 {
    if (msg.len - at.* < 4) return error.Malformed;
    const h = std.mem.readInt(u32, msg[at.*..][0..4], .big);
    const len: usize = h & 0x07ffffff;
    if (h & 0xf8000000 != @backingInt(tag) or len < 1 or len > max_value or len > msg.len - at.* - 4)
        return error.Malformed;
    const v = msg[at.* + 4 ..][0..len];
    at.* += 4 + len;
    return v;
}

/// Os 8 bytes da identidade no cálculo de `x` (§8.4): `u64le(id)` com os bytes de cada par
/// trocados.
pub fn identityBytes(id: u64) [8]u8 {
    const le = std.mem.toBytes(std.mem.nativeToLittle(u64, id));
    var out: [8]u8 = undefined;
    for (0..4) |i| {
        out[2 * i] = le[2 * i + 1];
        out[2 * i + 1] = le[2 * i];
    }
    return out;
}

/// `x = H(salt ‖ H(I ‖ ':' ‖ P))`, usado como expoente (20 bytes big-endian).
pub fn privateKey(id: u64, password: []const u8, salt: []const u8) [20]u8 {
    var inner = Sha1.init(.{});
    inner.update(&identityBytes(id));
    inner.update(":");
    inner.update(password);
    var h = Sha1.init(.{});
    h.update(salt);
    h.update(&inner.finalResult());
    return h.finalResult();
}

/// O grupo como módulo. Montar custa pouco, mas não é de graça: cada troca monta uma vez.
pub fn modulus() Modulus {
    return Modulus.fromBytes(&prime, .big) catch unreachable;
}

/// `v = g^x mod N`.
pub fn verifier(m: *const Modulus, x: *const [20]u8) Error!Fe {
    const g = Fe.fromPrimitive(u8, m.*, generator) catch unreachable;
    return m.powWithEncodedExponent(g, x, .big) catch error.Degenerate;
}

/// MIN(n) (§0.2): big-endian sem zeros à esquerda, dentro de `buf`.
pub fn minimal(x: Fe, buf: *[prime_length]u8) []u8 {
    x.toBytes(buf, .big) catch unreachable;
    var z: usize = 0;
    while (z < buf.len and buf[z] == 0) z += 1;
    return buf[z..];
}

/// `u = H(PAD(A) ‖ PAD(B))`.
fn scramble(a: []const u8, b: []const u8) [20]u8 {
    const zeros: [prime_length]u8 = @splat(0);
    var h = Sha1.init(.{});
    h.update(zeros[a.len..]);
    h.update(a);
    h.update(zeros[b.len..]);
    h.update(b);
    return h.finalResult();
}

/// `K = H(MIN(S) ‖ u32be 0) ‖ H(MIN(S) ‖ u32be 1)`: MGF1-SHA1 com 40 bytes.
fn sessionKey(s: Fe) [key_length]u8 {
    var buf: [prime_length]u8 = undefined;
    const seed = minimal(s, &buf);
    var out: [key_length]u8 = undefined;
    for (0..2) |i| {
        var h = Sha1.init(.{});
        h.update(seed);
        h.update(&std.mem.toBytes(std.mem.nativeToBig(u32, @intCast(i))));
        h.final(out[i * 20 ..][0..20]);
    }
    return out;
}

/// O começo de M1, que só depende do que vem até o SH-2: `(H(N) ⊕ H(g)) ‖ H(I) ‖ salt`.
fn proofStart(id: u64, salt: []const u8) Sha1 {
    var hi: [20]u8 = undefined;
    Sha1.hash(&identityBytes(id), &hi, .{});
    var h = Sha1.init(.{});
    h.update(&group_hash);
    h.update(&hi);
    h.update(salt);
    return h;
}

/// O fim das provas: M1 a partir do começo, e `M2 = H(A ‖ M1 ‖ K)`.
fn proofs(start: Sha1, a: []const u8, b: []const u8, key: *const [key_length]u8) [2][proof_length]u8 {
    var h1 = start;
    h1.update(a);
    h1.update(b);
    h1.update(key);
    const m1 = h1.finalResult();
    var h2 = Sha1.init(.{});
    h2.update(a);
    h2.update(&m1);
    h2.update(key);
    return .{ m1, h2.finalResult() };
}

/// A ou B recebido: `1 ≤ |x| ≤ 192` e `0 < x < N`.
fn readPublic(m: *const Modulus, wire: []const u8) Error!Fe {
    if (wire.len > prime_length) return error.BadPublic;
    const x = Fe.fromBytes(m.*, wire, .big) catch return error.BadPublic;
    if (x.isZero()) return error.BadPublic;
    return x;
}

fn isZero(b: []const u8) bool {
    var acc: u8 = 0;
    for (b) |x| acc |= x;
    return acc == 0;
}

/// Um expoente privado, `a` ou `b` (§8.9), em big-endian.
pub const Secret = struct {
    buf: [64]u8 = undefined,
    len: usize = 0,

    /// O expoente exatamente como dado.
    pub fn fromBytes(b: []const u8) Secret {
        std.debug.assert(b.len >= 1 and b.len <= 64);
        var s: Secret = .{ .len = b.len };
        @memcpy(s.buf[0..b.len], b);
        return s;
    }

    /// `int(entropia) + 1536`, como a spec sugere (§8.9).
    pub fn fromEntropy(e: []const u8) Secret {
        std.debug.assert(e.len >= 1 and e.len <= 63);
        var s: Secret = .{ .len = e.len + 1 };
        s.buf[0] = 0;
        @memcpy(s.buf[1..s.len], e);
        var carry: u16 = 1536;
        var i = s.len;
        while (carry != 0) {
            i -= 1;
            const v = @as(u16, s.buf[i]) + (carry & 0xff);
            s.buf[i] = @truncate(v);
            carry = (carry >> 8) + (v >> 8);
        }
        return s;
    }

    /// Um expoente novo, de 32 bytes do CSPRNG.
    pub fn random(io: std.Io) Secret {
        var e: [32]u8 = undefined;
        io.random(&e);
        return fromEntropy(&e);
    }

    fn bytes(s: *const Secret) []const u8 {
        return s.buf[0..s.len];
    }
};

/// O lado que pede (cliente SH). As mensagens vão e vêm na ordem: `hello` (SH-1), `group`
/// (SH-2 → SH-3), `public` (SH-4 → SH-5) e `finish` (SH-6 → K).
pub const Client = struct {
    m: Modulus,
    id: u64,
    password: []const u8,
    secret: Secret,
    state: enum { hello, group, public, finish, done } = .hello,
    x: [20]u8 = undefined,
    a: Fe = undefined,
    a_buf: [prime_length]u8 = undefined,
    a_wire: []const u8 = &.{},
    m1: Sha1 = undefined,
    m2: [proof_length]u8 = undefined,
    key: [key_length]u8 = undefined,

    /// `password` precisa durar até o `group`.
    pub fn init(id: u64, password: []const u8, secret: Secret) Error!Client {
        if (password.len < 6) return error.WeakPassword;
        return .{ .m = modulus(), .id = id, .password = password, .secret = secret };
    }

    /// O SH-1 (20 bytes).
    pub fn hello(self: *Client, out: *[20]u8) []u8 {
        std.debug.assert(self.state == .hello);
        self.state = .group;
        return encode(out, 1, &.{.{ .tag = .identity, .value = &std.mem.toBytes(std.mem.nativeToLittle(u64, self.id)) }});
    }

    /// Lê o SH-2 e monta o SH-3 em `out` (até `prime_length + 12` bytes).
    pub fn group(self: *Client, sh2: []const u8, out: []u8) Error![]u8 {
        std.debug.assert(self.state == .group);
        const v = try decode(3, sh2, 2, .{ .prime, .generator, .salt });
        if (!std.mem.eql(u8, v[0], &prime) or v[1].len != 1 or v[1][0] != generator) return error.BadGroup;
        const salt = v[2];
        self.x = privateKey(self.id, self.password, salt);
        if (isZero(&self.x)) return error.Degenerate;
        const g = Fe.fromPrimitive(u8, self.m, generator) catch unreachable;
        self.a = self.m.powWithEncodedExponent(g, self.secret.bytes(), .big) catch return error.Degenerate;
        self.a_wire = minimal(self.a, &self.a_buf);
        self.m1 = proofStart(self.id, salt);
        self.state = .public;
        return encode(out, 3, &.{.{ .tag = .public, .value = self.a_wire }});
    }

    /// Lê o SH-4 e monta o SH-5 em `out` (32 bytes).
    pub fn public(self: *Client, sh4: []const u8, out: []u8) Error![]u8 {
        std.debug.assert(self.state == .public);
        const b_wire = (try decode(1, sh4, 4, .{.public}))[0];
        const b = try readPublic(&self.m, b_wire);
        const u = scramble(self.a_wire, b_wire);
        if (isZero(&u)) return error.BadPublic;
        // S = (B − k·v)^(a + u·x) = base^a · (base^u)^x, sem aritmética fora do grupo.
        const m = &self.m;
        const k = Fe.fromBytes(m.*, &multiplier, .big) catch unreachable;
        const base = m.sub(b, m.mul(k, try verifier(m, &self.x)));
        const base_u = m.powWithEncodedExponent(base, &u, .big) catch unreachable;
        const s = m.mul(
            m.powWithEncodedExponent(base, self.secret.bytes(), .big) catch return error.Degenerate,
            m.powWithEncodedExponent(base_u, &self.x, .big) catch unreachable,
        );
        self.key = sessionKey(s);
        const p = proofs(self.m1, self.a_wire, b_wire, &self.key);
        self.m2 = p[1];
        self.state = .finish;
        return encode(out, 5, &.{.{ .tag = .proof, .value = &p[0] }});
    }

    /// Confere o M2 do SH-6 e devolve K (40 bytes).
    pub fn finish(self: *Client, sh6: []const u8) Error![key_length]u8 {
        std.debug.assert(self.state == .finish);
        const m2 = (try decode(1, sh6, 6, .{.proof}))[0];
        if (m2.len != proof_length or !std.crypto.timing_safe.eql([proof_length]u8, m2[0..proof_length].*, self.m2))
            return error.BadProof;
        self.state = .done;
        return self.key;
    }
};

/// O lado que responde (servidor SH). `hello` (SH-1 → identidade), `offer` ou
/// `offerPassword` (→ SH-2), `public` (SH-3 → SH-4) e `finish` (SH-5 → SH-6 e K).
pub const Server = struct {
    m: Modulus,
    secret: Secret,
    state: enum { hello, offer, public, finish, done } = .hello,
    id: u64 = 0,
    v: Fe = undefined,
    m1_start: Sha1 = undefined,
    m1: [proof_length]u8 = undefined,
    m2: [proof_length]u8 = undefined,
    key: [key_length]u8 = undefined,

    pub fn init(secret: Secret) Server {
        return .{ .m = modulus(), .secret = secret };
    }

    /// Lê o SH-1 e devolve a identidade pedida.
    pub fn hello(self: *Server, sh1: []const u8) Error!u64 {
        std.debug.assert(self.state == .hello);
        const v = (try decode(1, sh1, 1, .{.identity}))[0];
        if (v.len != 8) return error.Malformed;
        self.id = std.mem.readInt(u64, v[0..8], .little);
        self.state = .offer;
        return self.id;
    }

    /// Variante por verificador (§8.7): o SH-2 com o salt e o `MIN(v)` guardados.
    pub fn offer(self: *Server, salt: []const u8, v: []const u8, out: []u8) Error![]u8 {
        std.debug.assert(self.state == .offer);
        if (salt.len < 1 or salt.len > max_value) return error.Malformed;
        self.v = try readPublic(&self.m, v);
        return self.sendGroup(salt, out);
    }

    /// Variante por senha (§8.7): calcula `v` com esse salt e monta o SH-2.
    pub fn offerPassword(self: *Server, password: []const u8, salt: []const u8, out: []u8) Error![]u8 {
        std.debug.assert(self.state == .offer);
        if (salt.len < 1 or salt.len > max_value) return error.Malformed;
        const x = privateKey(self.id, password, salt);
        if (isZero(&x)) return error.Degenerate;
        self.v = try verifier(&self.m, &x);
        return self.sendGroup(salt, out);
    }

    fn sendGroup(self: *Server, salt: []const u8, out: []u8) []u8 {
        self.m1_start = proofStart(self.id, salt);
        self.state = .public;
        return encode(out, 2, &.{
            .{ .tag = .prime, .value = &prime },
            .{ .tag = .generator, .value = &.{generator} },
            .{ .tag = .salt, .value = salt },
        });
    }

    /// Lê o SH-3 e monta o SH-4 em `out` (até `prime_length + 12` bytes).
    pub fn public(self: *Server, sh3: []const u8, out: []u8) Error![]u8 {
        std.debug.assert(self.state == .public);
        const m = &self.m;
        const a_wire = (try decode(1, sh3, 3, .{.public}))[0];
        const a = try readPublic(m, a_wire);
        // B = k·v + g^b
        const g = Fe.fromPrimitive(u8, m.*, generator) catch unreachable;
        const k = Fe.fromBytes(m.*, &multiplier, .big) catch unreachable;
        const gb = m.powWithEncodedExponent(g, self.secret.bytes(), .big) catch return error.Degenerate;
        var b_buf: [prime_length]u8 = undefined;
        const b_wire = minimal(m.add(m.mul(k, self.v), gb), &b_buf);
        const u = scramble(a_wire, b_wire);
        if (isZero(&u)) return error.BadPublic;
        // S = (A · v^u)^b
        const avu = m.mul(a, m.powWithEncodedExponent(self.v, &u, .big) catch unreachable);
        self.key = sessionKey(m.powWithEncodedExponent(avu, self.secret.bytes(), .big) catch return error.Degenerate);
        const p = proofs(self.m1_start, a_wire, b_wire, &self.key);
        self.m1 = p[0];
        self.m2 = p[1];
        self.state = .finish;
        return encode(out, 4, &.{.{ .tag = .public, .value = b_wire }});
    }

    /// Confere o M1 do SH-5. Se bater, monta o SH-6 em `out` (32 bytes) e libera K. Se não,
    /// a troca acabou: não há segunda tentativa (§8.5).
    pub fn finish(self: *Server, sh5: []const u8, out: []u8) Error!struct { reply: []u8, key: [key_length]u8 } {
        std.debug.assert(self.state == .finish);
        self.state = .done;
        const m1 = (try decode(1, sh5, 5, .{.proof}))[0];
        if (m1.len != proof_length or !std.crypto.timing_safe.eql([proof_length]u8, m1[0..proof_length].*, self.m1))
            return error.BadProof;
        return .{ .reply = encode(out, 6, &.{.{ .tag = .proof, .value = &self.m2 }}), .key = self.key };
    }
};

// --- Rede privada (§9) --------------------------------------------------------------------

/// A identidade de uma rede (§9.1): CRC-64/WE das unidades UTF-16 do nome em little-endian,
/// com o nome exatamente como digitado.
pub fn networkId(name: []const u8) error{InvalidUtf8}!u64 {
    var crc = std.hash.crc.@"CRC-64/WE".init();
    const view = std.unicode.Utf8View.init(name) catch return error.InvalidUtf8;
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| {
        if (cp < 0x10000) {
            crc.update(&std.mem.toBytes(std.mem.nativeToLittle(u16, @intCast(cp))));
        } else {
            const c = cp - 0x10000;
            crc.update(&std.mem.toBytes(std.mem.nativeToLittle(u16, @intCast(0xd800 + (c >> 10)))));
            crc.update(&std.mem.toBytes(std.mem.nativeToLittle(u16, @intCast(0xdc00 + (c & 0x3ff)))));
        }
    }
    return crc.final();
}

pub const verifier_salt_length = 32;
pub const max_verifier_blob = 4 + verifier_salt_length + prime_length;

/// O blob do verificador de uma rede privada (§9.3): `u32le 32 ‖ salt ‖ MIN(v)`. `password`
/// são os bytes da senha de rede, `UTF-8 ‖ 00` (§9.2).
pub fn verifierBlob(id: u64, password: []const u8, salt: *const [verifier_salt_length]u8, out: *[max_verifier_blob]u8) Error![]u8 {
    const m = modulus();
    const x = privateKey(id, password, salt);
    if (isZero(&x)) return error.Degenerate;
    std.mem.writeInt(u32, out[0..4], verifier_salt_length, .little);
    out[4..36].* = salt.*;
    var buf: [prime_length]u8 = undefined;
    const v = minimal(try verifier(&m, &x), &buf);
    @memcpy(out[36..][0..v.len], v);
    return out[0 .. 36 + v.len];
}

/// Separa um blob de verificador em salt e `MIN(v)`, conferindo o formato e `0 < v < N`.
pub fn parseVerifierBlob(blob: []const u8) Error!struct { salt: []const u8, v: []const u8 } {
    if (blob.len < 37 or blob.len > max_verifier_blob) return error.Malformed;
    if (std.mem.readInt(u32, blob[0..4], .little) != verifier_salt_length) return error.Malformed;
    const v = blob[36..];
    const m = modulus();
    _ = try readPublic(&m, v);
    return .{ .salt = blob[4..36], .v = v };
}

// --- Testes (spec 01, §13) ---------------------------------------------------------------

const testing = std.testing;

test "constantes do grupo" {
    var h: [20]u8 = undefined;
    var c = Sha1.init(.{});
    c.update(&prime);
    c.update(&@as([prime_length - 1]u8, @splat(0)));
    c.update(&.{generator});
    c.final(&h);
    try testing.expectEqual(multiplier, h);

    var hn: [20]u8 = undefined;
    var hg: [20]u8 = undefined;
    Sha1.hash(&prime, &hn, .{});
    Sha1.hash(&.{generator}, &hg, .{});
    for (&hn, hg) |*a, b| a.* ^= b;
    try testing.expectEqual(group_hash, hn);
}

test "V1: bytes de identidade e CRC-64/WE" {
    try testing.expectEqual(hex("cdef89ab45670123"), identityBytes(0x0123456789abcdef));
    try testing.expectEqual(hex("0309000000000000"), identityBytes(777));
    try testing.expectEqual(hex("b2c300a101000000"), identityBytes(0x0000010000a1b2c3));
    try testing.expectEqual(@as(u64, 0x62ec59e3f1a4f00a), std.hash.crc.@"CRC-64/WE".hash("123456789"));
}

const v5 = struct {
    const id: u64 = 0x000001a2b3c4d5e6;
    const password = hex("303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f");
    const salt = hex("c0ffee00112233445566778899aabbcc");
    const a = hex("46fce31724633f6e4182a42f478798246bdda36cb9f85daa6f83cf02ce5c3791");
    const b = hex("69b4b55ced7f34b91ba41804cbfaf7189690e95932f28ea03b1b20126629d8ca");
    const x = hex("ee938b6f9b74906702dec2d322e5d4a4eb3030c2");
    const v = hex("482da64c6c75cba64598739525a3ffa03f561471a6e24cdb8cc0e9c67d9573cf76e858d7c620fa1befd10de2fb80b36ceae9c3ff3fe7eea7df0cc725f7e1d700f0cadc7e5cce1a858dd0911f3cfa57b11a0c7d0d744bef499c39e8c78a93f20d74de3da3c89ff13f138b283b708db4690e993552139163d91a1e7d10757c26144b8d93a7113cf1b551787d102d10ed7fbdf0a53f3a2e7751928abac924686e9381fbc5a7c3e49b267c9f4a5df9ef576f88398e86024a4a767bf388b62deab1f0");
    const key = hex("421d41e5f809561f1e6ca8a3e0c90293497cea507de78fb3e557e46d54dc710563e0ec59a7afcf82");
    const sh1 = hex("100000040000000120000008e6d5c4b3a2010000");
    const sh2 = hex("1000000400000002300000c0" ++ "e634471e75f2d76a0a3f5e252c5a6efb48edad645d31d9ecbc400416e14f5c6c2ed378602d6eb8e9478b99e6474932393538b4be7177e0e05d3aaed17b5ae87aa20f3dad37af019518f45b6dde76b2bfdfb140f379cc15383b304b7975b907967553cd6fdaf08d68832b603120430a501067d21beb2ce2275a20036a2dc80f1c9d3ab9221afd5baceda5c2a31077c54fc6f274aaeba17ddd0b5c68f4f8e751a890a58648147a82e6f4f532ccdc939a12942799a713500e17dd4f6ff216cd54c7" ++ "400000010550000010c0ffee00112233445566778899aabbcc");
    const sh3 = hex("1000000400000003600000bf56eece85c035ae4537298473e8f0f09d70fe24e1cf4321534bdbff09bf133b768730285f28f1aab683de14f70994cc6faa72821f26e98e48a268c4c4146ebdddddd0703487d1dcecb7e41ece55c48930cd840ff1d244e9eb043c892bc740abe22bc0f9b6ed49341c9b92f65e46a1a08f63daea384b84ee210901ecd8d7c52e94515b1a023702c2a94691126b73ca3f1cf89f3b4bdbed2e349a6e1cdbba6f3906a5c99317863f9853f4161ef37a3663b0253e3e1c824243a80f0cc248d5b505");
    const sh4 = hex("1000000400000004600000c083f9bf843dce732984237ac833e2ac5eb5325a31993f667e084c81800ce02d6b9bf4ebc50f5bff9f7b9eb266fd025f04ea325ed14cf135d3237c08046c7427b376308f06426cb510818aa692f25b50d658be3c8ee33e0dc930a8d7399489428a45f3b9e692759120e6901174056f4722ba947a2836ad1b65fe457f13458e9ce2984f14ac657c05e13da247cbb2a6debf969a96b5d707d862a9303b0e3b1a44ea7e7b17f61925b9dd346a191d20077527749774ee2861bd72d4e70f36a8d1286e");
    const sh5 = hex("100000040000000570000014fc5fb4469caba1cff41ffc5f0589208e5b81bf00");
    const sh6 = hex("1000000400000006700000147cd82a5595b155e90bc8e7949a3c7e342325a1c6");
};

test "V5: x e v" {
    const x = privateKey(v5.id, &v5.password, &v5.salt);
    try testing.expectEqual(v5.x, x);
    const m = modulus();
    var buf: [prime_length]u8 = undefined;
    try testing.expectEqualSlices(u8, &v5.v, minimal(try verifier(&m, &x), &buf));
}

/// Roda uma troca inteira, conferindo cada mensagem com as esperadas.
fn transcript(
    id: u64,
    password: []const u8,
    salt: []const u8,
    a: Secret,
    b: Secret,
    blob: ?[]const u8,
    want: [6][]const u8,
) ![key_length]u8 {
    var c = try Client.init(id, password, a);
    var s = Server.init(b);
    var b1: [20]u8 = undefined;
    var b2: [max_message]u8 = undefined;
    var b3: [prime_length + 12]u8 = undefined;
    var b4: [prime_length + 12]u8 = undefined;
    var b5: [32]u8 = undefined;
    var b6: [32]u8 = undefined;

    const m1 = c.hello(&b1);
    try testing.expectEqualSlices(u8, want[0], m1);
    try testing.expectEqual(id, try s.hello(m1));
    const m2 = if (blob) |bl| blk: {
        const p = try parseVerifierBlob(bl);
        try testing.expectEqualSlices(u8, salt, p.salt);
        break :blk try s.offer(p.salt, p.v, &b2);
    } else try s.offerPassword(password, salt, &b2);
    try testing.expectEqualSlices(u8, want[1], m2);
    const m3 = try c.group(m2, &b3);
    try testing.expectEqualSlices(u8, want[2], m3);
    const m4 = try s.public(m3, &b4);
    try testing.expectEqualSlices(u8, want[3], m4);
    const m5 = try c.public(m4, &b5);
    try testing.expectEqualSlices(u8, want[4], m5);
    const done = try s.finish(m5, &b6);
    try testing.expectEqualSlices(u8, want[5], done.reply);
    const key = try c.finish(done.reply);
    try testing.expectEqual(done.key, key);
    return key;
}

test "V5: transcrição SH completa" {
    const key = try transcript(v5.id, &v5.password, &v5.salt, .fromBytes(&v5.a), .fromBytes(&v5.b), null, .{ &v5.sh1, &v5.sh2, &v5.sh3, &v5.sh4, &v5.sh5, &v5.sh6 });
    try testing.expectEqual(v5.key, key);
}

test "V5: o cliente recusa grupo, B e M2 errados" {
    var b3: [prime_length + 12]u8 = undefined;
    var b5: [32]u8 = undefined;
    var b1: [20]u8 = undefined;

    var sh2 = v5.sh2;
    sh2[12 + 191] ^= 2; // N trocado
    var c = try Client.init(v5.id, &v5.password, .fromBytes(&v5.a));
    _ = c.hello(&b1);
    try testing.expectError(error.BadGroup, c.group(&sh2, &b3));

    c = try Client.init(v5.id, &v5.password, .fromBytes(&v5.a));
    _ = c.hello(&b1);
    _ = try c.group(&v5.sh2, &b3);
    // B = N
    var b_n: [prime_length + 12]u8 = undefined;
    try testing.expectError(error.BadPublic, c.public(encode(&b_n, 4, &.{.{ .tag = .public, .value = &prime }}), &b5));
    try testing.expectError(error.BadPublic, c.public(encode(&b_n, 4, &.{.{ .tag = .public, .value = &.{0} }}), &b5));

    _ = try c.public(&v5.sh4, &b5);
    var sh6 = v5.sh6;
    sh6[31] ^= 1;
    try testing.expectError(error.BadProof, c.finish(&sh6));
}

test "V5: o servidor recusa M1 errado e a mensagem de falha vira Rejected" {
    var s = Server.init(.fromBytes(&v5.b));
    var b2: [max_message]u8 = undefined;
    var b4: [prime_length + 12]u8 = undefined;
    var b6: [32]u8 = undefined;
    _ = try s.hello(&v5.sh1);
    _ = try s.offerPassword(&v5.password, &v5.salt, &b2);
    _ = try s.public(&v5.sh3, &b4);
    var sh5 = v5.sh5;
    sh5[12] ^= 1;
    try testing.expectError(error.BadProof, s.finish(&sh5, &b6));

    try testing.expectError(error.Rejected, decode(1, &reject, 6, .{.proof}));
}

test "formato estrito das mensagens" {
    // Sobra no fim, índice errado, tipo errado, tamanho zero e tamanho além do fim.
    try testing.expectError(error.Malformed, decode(1, &(v5.sh1 ++ [_]u8{0}), 1, .{.identity}));
    try testing.expectError(error.Malformed, decode(1, &v5.sh1, 3, .{.identity}));
    try testing.expectError(error.Malformed, decode(1, &v5.sh1, 1, .{.salt}));
    try testing.expectError(error.Malformed, decode(1, &hex("100000040000000120000000"), 1, .{.identity}));
    try testing.expectError(error.Malformed, decode(1, &hex("1000000400000001200000080102"), 1, .{.identity}));
    try testing.expectError(error.Malformed, decode(0, &hex("1000000400000000" ++ "1000000400000000"), 0, .{}));
    try testing.expectError(error.WeakPassword, Client.init(1, "12345", .fromBytes(&.{1})));
}

test "V7: verificadores de bootstrap (rpassword)" {
    const salt = hex("0f1e2d3c4b5a69788796a5b4c3d2e1f0");
    const cases = [_]struct { s: u64, x: [20]u8, v: []const u8 }{
        .{ .s = 1, .x = hex("e70eca85d88b2d3784529ec305530674dc059cb0"), .v = &hex("7660a469b7748e8b3f9f43dc028ab25c30940bc7c9eb2019faf9b3d62d247d828f7fc96e8810f9b410534ea975132286962f5ebd18b0df17e3080061b07dd58e276fa89d4e503f7c966bd20b4ce95667f5caf178e8d86b7cd79428cbb35fefdb96e94ac98a22403e5d7e94e837c1bd8bba6a293c72baa279085e8b3e174c681257cf3366aa76b84fec6f0129926df970342ad5c152aa371d5136ea40d82358acd738fec615afe0a8b0641e512b62d33514cf28e8a00257d317a567c630c8871d") },
        .{ .s = 777, .x = hex("6bf48654f72b8533085b3cc5c3a22b332abc18c9"), .v = &hex("078145f2bb10cbf19e403cdd8df4b2703769dd983dc244f1015c8798c80278371ebc5a70baa541a7d355bec4ed8b32d20e9b6e3183db11c0a9159af3d2c47f61655ebfecd3199ba5292555955f29fdd57e79fd2c98810ba4924ac7f1b9b3dd38b2b2f279792311559307fce69ade6e9b70f5fd01a316d024e30b8de3fe0d67cf0d0a97eb2aafd49ffad193f814ea03694d9eb9ee10b0c513ff6bbb8be91c913fd5586ae1bbaff976d14a7ec776b60a8947f851a7ad8ebc17afc1e342ef756218") },
        .{ .s = 1000, .x = hex("4fab6534126fcb60081ccc6862d46ccdc8b0572c"), .v = &hex("8dfb56315fe5293e09d636b4dd44a9bf8db9985796b60e738c26130b4624675c9771887d6d913cd05f1edbe480a1392fd4b18262b732da7bc268dd30d5f8a63d16d6af4a063d2f314e87c3c7b57a152bc4dbd9985fcbf172f7a826c24b5ca1a55df6232ade7881daadf835b79cbea6affb8eaa2c1af2c466fd63efddc231bd6adecab7f341e368e1cdf1f0faefd747c88fdcf9e348ba634ec00948c388ef046f65858c0a20a199e2864b9a0ce9ad3755ff47b55d2ffe47144864eeb1ec746991") },
    };
    const m = modulus();
    for (cases) |cs| {
        const x = privateKey(cs.s, "rpassword", &salt);
        try testing.expectEqual(cs.x, x);
        var buf: [prime_length]u8 = undefined;
        try testing.expectEqualSlices(u8, cs.v, minimal(try verifier(&m, &x), &buf));
    }
}

test "V8: identidade e verificador de rede" {
    const cases = [_]struct { name: []const u8, password: []const u8, id: u64, salt: [32]u8, blob: []const u8 }{
        .{
            .name = "Rede Teste Ω",
            .password = "senha-secreta-ç\x00",
            .id = 0xaae35a0826ee5142,
            .salt = hex("40eda23816a2f61035e55f31e76181dee26926c011f6ad8ec52a2984abaafd7c"),
            .blob = &hex("2000000040eda23816a2f61035e55f31e76181dee26926c011f6ad8ec52a2984abaafd7c22dc942200d9f2b05650ca16d9cf85cb13fdf7dca3fee62603a1bae60c6bc543ba20f7d1fba8c1ccabf22deb81938a833bf8dd25a3b3cf225d8e018fb0cb8c4168401e5efddf3555192ba95726e8074c2e80ccaaa6b71e4bca175a276727e140aaf52c06256f408011dd972de3470455dbdfeb5d03471f4fd38c65ee64d90a9899caa1afab3df0fc1ad6dd17ff50048e13322fecec34e51792fef5e36c2b5acd173c68327dde9756bbb7b678c372a6c190d523dd9c62283d218e26f785f2fcb3"),
        },
        .{
            .name = "lan-party-2026",
            .password = "abcdef\x00",
            .id = 0xf1af08fe8fe3503f,
            .salt = hex("f602216dad5bfe08f3374b9c0ccd3b0b9657b85111f6ad8ec52a2984abaafd7c"),
            .blob = &v8_blob2,
        },
    };
    for (cases) |cs| {
        try testing.expectEqual(cs.id, try networkId(cs.name));
        var out: [max_verifier_blob]u8 = undefined;
        try testing.expectEqualSlices(u8, cs.blob, try verifierBlob(cs.id, cs.password, &cs.salt, &out));
    }
    try testing.expectEqual(hex("514226ee5a08aae3"), identityBytes(0xaae35a0826ee5142));
    try testing.expectError(error.InvalidUtf8, networkId("\xff"));
}

const v8_blob2 = hex("20000000f602216dad5bfe08f3374b9c0ccd3b0b9657b85111f6ad8ec52a2984abaafd7c75a996439c83c7d31d18e99c9a9b4319827281247de6a048abdc975994babf48befc9fb63944d3f8c931cf60a1f079ca6f07c75388f5ef06114661ad62f58c5f87f2d3775558fe696a4cf732f81b1b03daadde549da89860a471bc1bb80709d0d587aed50fae16dd5a0e2411c6a30305026ef1548bb7a088b857d1f4d7631aeccfebe0308c58b5362eda68cd793eb522a8b7d276d0c2eeabdf98216a3e8b1e92300f1026df67165e65fc97c26acf8c9c8d23ba74fb5c7193d33c5337c7270274");

test "V8: SH de entrada na rede do caso 2, pelo verificador" {
    const salt = hex("f602216dad5bfe08f3374b9c0ccd3b0b9657b85111f6ad8ec52a2984abaafd7c");
    const sh2 = v5.sh2[0 .. 12 + prime_length + 5] ++ hex("50000020") ++ salt;
    _ = try transcript(0xf1af08fe8fe3503f, "abcdef\x00", &salt, .fromEntropy(&hex("1234567890abcdef1234567890abcdef")), .fromEntropy(&hex("fedcba0987654321fedcba0987654321")), &v8_blob2, .{
        &hex("1000000400000001200000083f50e38ffe08aff1"),
        sh2,
        &hex("1000000400000003600000c051ba66b7ccb0c953a773bfe61b08d3a309d55b44be5f3b93b433170d667b3c6176e8b2d8cd504d9a28e1bd4e55e72dc50b7aafcc63861a3f3827d68b275ef0f498515dab61b8ced3ce0ab0a8cdccde4eb778c22b00b953d07536515601b6e2e7e36c92863199bc5647186eeb3a8415411754647b10ce89b5e247ba8d1a78249d03661e00cbcccd0147d40a781bf2897a59c4a399a7fc8c9da14173eba63a18cd4e53d2bc1032988ab1edf17c2710260d575faf7aeede7881db16256b549225a3"),
        &hex("1000000400000004600000c07935788f8ddf85f07ae3dfe92ec3ca527b20a03452793e860e61ed10a5bdade03d71bcbdd69a8be76e38d9a76663f1a114ce861b59503d55ab5cca92cdb481abab4e68102422d1316750e6a4435319c3372d750c974c29db631d886fc9585f4928a64684d12c8b2b1cae0c729d0a6101bc6b9e442c9c220d6bedbb6f6884efa3ff4c7a1abc231a2bdda23ccc6e4b598fbe001cb734da65d5104d3611fddd421ca93937e8fb44a33204e70316495dc92b8b3ee409aeb45f9eefde963dd5c0e938"),
        &hex("1000000400000005700000146d8acf8f262567d93eb98d52df4fa3bb74e25615"),
        &hex("100000040000000670000014cbe03207a6b869406cedb3a09a176499faf7f4d9"),
    });
}

test "Secret.fromEntropy soma 1536" {
    const s = Secret.fromEntropy(&hex("1234567890abcdef1234567890abcdef"));
    try testing.expectEqualSlices(u8, &hex("001234567890abcdef1234567890abd3ef"), s.bytes());
    const t = Secret.fromEntropy(&hex("fffffa00"));
    try testing.expectEqualSlices(u8, &hex("0100000000"), t.bytes());
}
