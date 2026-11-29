//! Hex para bytes, para as constantes do protocolo e os vetores de teste.
const std = @import("std");

/// Os bytes de uma string hex conhecida na compilação (sem espaços).
pub fn bytes(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(10 * s.len + 1000);
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}
