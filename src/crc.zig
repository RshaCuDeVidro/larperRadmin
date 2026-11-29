//! O checksum do rendezvous TCP direto (spec 03 §4.5) e do datagrama ENET (spec 04 §6.3).
//!
//! As duas specs definem o mesmo registrador: polinômio 0x04C11DB7 lido MSB-first, começo em
//! 0xFFFFFFFF, cada byte entra nos 8 bits **baixos** e o byte que sai pelo topo é reduzido pela
//! tabela; no fim, o complemento. Não é o CRC-32/MPEG-2 (que injeta o byte no topo) nem o
//! CRC-32/IEEE. Os vetores das duas specs batem com esta função (a nota de §4.5 de que o ENET
//! "usa outro checksum" fala do uso, com o campo zerado, e não do registrador).
const std = @import("std");

/// O polinômio, sem o x³² (spec 03 §4.5).
pub const polinomio: u32 = 0x04C11DB7;

/// `T[v] = (v · x³²) mod P(x)`: `v` no byte alto, oito passos de "desloca e reduz".
pub const tabela: [256]u32 = blk: {
    @setEvalBranchQuota(10_000);
    var t: [256]u32 = undefined;
    for (&t, 0..) |*e, v| {
        var r: u32 = @as(u32, v) << 24;
        for (0..8) |_| r = if (r & 0x8000_0000 != 0) (r << 1) ^ polinomio else r << 1;
        e.* = r;
    }
    break :blk t;
};

/// O registrador, para quem calcula em partes (o ENET zera o campo do checksum no meio).
pub const Crc = struct {
    r: u32 = 0xFFFF_FFFF,

    pub fn atualizar(c: *Crc, dados: []const u8) void {
        for (dados) |b| c.r = ((c.r << 8) | b) ^ tabela[c.r >> 24];
    }

    pub fn final(c: Crc) u32 {
        return ~c.r;
    }
};

pub fn checksum(dados: []const u8) u32 {
    var c: Crc = .{};
    c.atualizar(dados);
    return c.final();
}

// --- Testes (spec 03 §4.5 e spec 04 §6.3) --------------------------------------------------

const testing = std.testing;

test "os vetores de §4.5 (spec 03) e de §6.3 (spec 04)" {
    try testing.expectEqual(@as(u32, 0x00000000), checksum(""));
    try testing.expectEqual(@as(u32, 0xb995a485), checksum("123456789"));
    try testing.expectEqual(@as(u32, 0xb1f7404a), checksum(&.{0x01}));
    try testing.expectEqual(@as(u32, 0xc704dd7b), checksum(&.{ 0xff, 0xff, 0xff, 0xff }));
    try testing.expectEqual(@as(u32, 0xb1d9abf0), checksum(&@as([20]u8, @splat(0))));
    try testing.expectEqual(@as(u32, 0x38fb2284), checksum(&.{ 0, 0, 0, 0 }));
    try testing.expectEqual(@as(u32, 0xb1f7402a), checksum("a"));
    try testing.expectEqual([4]u32{ 0x04c11db7, 0x09823b6e, 0x0d4326d9, 0x130476dc }, tabela[1..5].*);
    // Em partes dá o mesmo.
    var c: Crc = .{};
    c.atualizar("1234");
    c.atualizar("56789");
    try testing.expectEqual(@as(u32, 0xb995a485), c.final());
}
