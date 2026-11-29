//! MD4 (RFC 1320). O trailer do canal cifrado usa MD4 (spec 01, §6.1 e §11), e a biblioteca
//! padrão do Zig não tem.
const std = @import("std");

pub const digest_length = 16;

pub fn hash(data: []const u8, out: *[digest_length]u8) void {
    var st: [4]u32 = .{ 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
    var off: usize = 0;
    while (data.len - off >= 64) : (off += 64) block(&st, data[off..][0..64]);
    // O resto, o 0x80, zeros até 56 (mod 64) e o tamanho em bits (u64le): um ou dois blocos.
    var tail: [128]u8 = @splat(0);
    const rest = data.len - off;
    @memcpy(tail[0..rest], data[off..]);
    tail[rest] = 0x80;
    const n: usize = if (rest < 56) 64 else 128;
    std.mem.writeInt(u64, tail[n - 8 ..][0..8], @as(u64, data.len) *% 8, .little);
    block(&st, tail[0..64]);
    if (n == 128) block(&st, tail[64..128]);
    for (st, 0..) |w, i| std.mem.writeInt(u32, out[i * 4 ..][0..4], w, .little);
}

const shifts = [3][4]u5{ .{ 3, 7, 11, 19 }, .{ 3, 5, 9, 13 }, .{ 3, 9, 11, 15 } };
const order3 = [16]u4{ 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 };

fn block(st: *[4]u32, p: *const [64]u8) void {
    var x: [16]u32 = undefined;
    for (&x, 0..) |*w, i| w.* = std.mem.readInt(u32, p[i * 4 ..][0..4], .little);
    var r = st.*;
    // Cada passo atualiza uma palavra, e os papéis giram: abcd, dabc, cdab, bcda.
    inline for (0..48) |i| {
        const t = (4 - i % 4) % 4;
        const b = r[(t + 1) % 4];
        const c = r[(t + 2) % 4];
        const d = r[(t + 3) % 4];
        const j = i % 16;
        const f = switch (i / 16) {
            0 => ((b & c) | (~b & d)) +% x[j],
            1 => ((b & c) | (b & d) | (c & d)) +% x[(j % 4) * 4 + j / 4] +% 0x5a827999,
            else => (b ^ c ^ d) +% x[order3[j]] +% 0x6ed9eba1,
        };
        r[t] = std.math.rotl(u32, r[t] +% f, shifts[i / 16][i % 4]);
    }
    for (st, r) |*o, v| o.* +%= v;
}

test "md4: vetores do RFC 1320" {
    const cases = [_][2][]const u8{
        .{ "", "31d6cfe0d16ae931b73c59d7e0c089c0" },
        .{ "a", "bde52cb31de33e46245e05fbdbd6fb24" },
        .{ "abc", "a448017aaf21d8525fc10ae87aa6729d" },
        .{ "message digest", "d9130a8164549fe818874806e1c7014b" },
        .{ "abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9" },
        .{ "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4" },
        .{ "12345678901234567890123456789012345678901234567890123456789012345678901234567890", "e33b4ddc9c38f2199c3e7b164fcc0536" },
    };
    for (cases) |c| {
        var out: [digest_length]u8 = undefined;
        hash(c[0], &out);
        try std.testing.expectEqualStrings(c[1], &std.fmt.bytesToHex(out, .lower));
    }
}
