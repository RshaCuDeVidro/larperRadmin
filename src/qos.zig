//! Prioridade no roteador (DSCP / QoS): marca os sockets dos túneis com DSCP EF (`0xB8`,
//! Expedited Forwarding — 46 << 2) para roteadores compatíveis priorizarem tráfego interativo
//! de jogos mesmo quando há downloads pesados na rede local.
//!
//! Só no Linux. No Windows, o `IP_TOS` pedido por `setsockopt` é ignorado: a marca só sai com
//! uma política de QoS do sistema (Política de Grupo ou a API qWAVE), que este cliente não cria.
//! Lá, `aplicar` não faz nada.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

/// DSCP EF (46 << 2 = 0xB8): classe padrão de baixa latência (VoIP / jogos).
pub const dscp_ef: u8 = 0xB8;

/// O byte TOS (IPv4) e Traffic Class (IPv6) para o estado pedido.
pub fn tos(ativo: bool) u8 {
    return if (ativo) dscp_ef else 0;
}

/// Aplica (ou remove) a marca DSCP EF no socket de transporte, para IPv4 e IPv6. Falhas são
/// ignoradas: alguns kernels e ambientes bloqueiam IP_TOS, e o socket de uma família pode
/// recusar a opção da outra.
pub fn aplicar(handle: Io.net.Socket.Handle, ativo: bool) void {
    if (builtin.os.tag != .linux) return;
    const linux = std.os.linux;
    const v: c_int = tos(ativo);
    _ = linux.setsockopt(handle, linux.IPPROTO.IP, linux.IP.TOS, std.mem.asBytes(&v), @sizeOf(c_int));
    _ = linux.setsockopt(handle, linux.IPPROTO.IPV6, linux.IPV6.TCLASS, std.mem.asBytes(&v), @sizeOf(c_int));
}

fn lerTos(fd: std.os.linux.fd_t) c_int {
    const linux = std.os.linux;
    var v: c_int = -1;
    var len: linux.socklen_t = @sizeOf(c_int);
    _ = linux.getsockopt(fd, linux.IPPROTO.IP, linux.IP.TOS, @ptrCast(&v), &len);
    return v;
}

test "aplicar põe e tira a marca DSCP EF de um socket UDP" {
    try std.testing.expectEqual(@as(u8, 46 << 2), tos(true));
    try std.testing.expectEqual(@as(u8, 0), tos(false));
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    aplicar(fd, true);
    try std.testing.expectEqual(@as(c_int, dscp_ef), lerTos(fd));
    aplicar(fd, false);
    try std.testing.expectEqual(@as(c_int, 0), lerTos(fd));
}
