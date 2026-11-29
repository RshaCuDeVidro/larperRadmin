//! O cofre da identidade: o arquivo `identidade.txt` cifrado com uma senha, para levar o
//! mesmo computador (RID, IP e credencial) para outra máquina.
//!
//! Formato: `larperid1` (9 bytes) ‖ salt (16) ‖ nonce (12) ‖ tamanho u32 LE ‖ ciphertext ‖
//! tag GCM (16). A chave vem do Argon2id da senha; o cabeçalho inteiro é o dado autenticado,
//! então trocar salt, nonce ou tamanho invalida a abertura.
const std = @import("std");
const Io = std.Io;

pub const magic = "larperid1";
pub const salt_len = 16;
pub const nonce_len = 12;
pub const tag_len = 16;
pub const cabecalho = magic.len + salt_len + nonce_len + 4;
/// O arquivo de identidade tem menos de 64 KiB; o limite evita alocar o que um arquivo
/// adulterado pedir.
pub const max_plano = 64 * 1024;

const Params = std.crypto.pwhash.argon2.Params{ .t = 3, .m = 32 * 1024, .p = 1 };

pub const Erro = error{
    Formato,
    SenhaErrada,
    Grande,
    SemEspaco,
} || std.mem.Allocator.Error || std.crypto.errors.KdfError;

/// Cifra `plano` com `senha` e devolve o arquivo pronto (quem chama libera).
pub fn cifrar(io: Io, gpa: std.mem.Allocator, plano: []const u8, senha: []const u8) ![]u8 {
    if (plano.len > max_plano) return error.Grande;
    const saida = try gpa.alloc(u8, cabecalho + plano.len + tag_len);
    errdefer gpa.free(saida);
    @memcpy(saida[0..magic.len], magic);
    const salt = saida[magic.len..][0..salt_len];
    const nonce = saida[magic.len + salt_len ..][0..nonce_len];
    io.random(salt);
    io.random(nonce);
    std.mem.writeInt(u32, saida[magic.len + salt_len + nonce_len ..][0..4], @intCast(plano.len), .little);

    var chave: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &chave);
    try std.crypto.pwhash.argon2.kdf(gpa, &chave, senha, salt, Params, .argon2id, io);

    const ad = saida[0..cabecalho];
    const corpo = saida[cabecalho..][0..plano.len];
    var tag: [tag_len]u8 = undefined;
    std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(corpo, &tag, plano, ad, nonce[0..nonce_len].*, chave);
    @memcpy(saida[cabecalho + plano.len ..][0..tag_len], &tag);
    return saida;
}

/// Abre o arquivo feito por `cifrar` e devolve o texto (quem chama zera com
/// `std.crypto.secureZero` e libera: é a credencial em claro).
pub fn decifrar(io: Io, gpa: std.mem.Allocator, entrada: []const u8, senha: []const u8) ![]u8 {
    if (entrada.len < cabecalho + tag_len) return error.Formato;
    if (!std.mem.eql(u8, entrada[0..magic.len], magic)) return error.Formato;
    const salt = entrada[magic.len..][0..salt_len];
    const nonce = entrada[magic.len + salt_len ..][0..nonce_len];
    const n = std.mem.readInt(u32, entrada[magic.len + salt_len + nonce_len ..][0..4], .little);
    if (n > max_plano or entrada.len != cabecalho + n + tag_len) return error.Formato;

    var chave: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &chave);
    try std.crypto.pwhash.argon2.kdf(gpa, &chave, senha, salt, Params, .argon2id, io);

    const plano = try gpa.alloc(u8, n);
    errdefer {
        // O que sobrou de uma abertura que não passou não fica solto na memória.
        std.crypto.secureZero(u8, plano);
        gpa.free(plano);
    }
    const ad = entrada[0..cabecalho];
    const tag = entrada[cabecalho + n ..][0..tag_len].*;
    std.crypto.aead.aes_gcm.Aes256Gcm.decrypt(plano, entrada[cabecalho..][0..n], tag, ad, nonce[0..nonce_len].*, chave) catch return error.SenhaErrada;
    return plano;
}

test "cofre: ida e volta, senha errada e cabeçalho adulterado" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const claro = "rid=123\nnome=teste\n";
    const cofre = try cifrar(io, gpa, claro, "senha longa");
    defer gpa.free(cofre);
    const aberto = try decifrar(io, gpa, cofre, "senha longa");
    defer gpa.free(aberto);
    try std.testing.expectEqualStrings(claro, aberto);
    try std.testing.expectError(error.SenhaErrada, decifrar(io, gpa, cofre, "outra senha"));
    var mau = try gpa.dupe(u8, cofre);
    defer gpa.free(mau);
    mau[20] ^= 1;
    try std.testing.expectError(error.SenhaErrada, decifrar(io, gpa, mau, "senha longa"));
}
