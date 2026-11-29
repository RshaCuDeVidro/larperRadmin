//! V6 (spec 01, §13): uma sessão de controle de ponta a ponta, do SH-1 ao primeiro registro
//! depois do rekey, com cliente e servidor no mesmo processo e cada frame conferido.
const std = @import("std");
const channel = @import("channel.zig");
const sh = @import("sh.zig");
const hex = @import("hex.zig").bytes;
const testing = std.testing;

const Channel = channel.Channel;

/// Cifra `plain` no canal, monta o frame e confere com o esperado; o outro lado abre.
fn hop(tx: *Channel, rx: *Channel, plain: []const u8, want: []const u8) !void {
    var rec: [512]u8 = undefined;
    var frame: [520]u8 = undefined;
    var w: std.Io.Writer = .fixed(&frame);
    try channel.writeFrame(&w, tx.seal(plain, &rec));
    try testing.expectEqualSlices(u8, want, w.buffered());

    var r: std.Io.Reader = .fixed(w.buffered());
    var body: [512]u8 = undefined;
    try testing.expectEqualSlices(u8, plain, try rx.open(try channel.readFrame(&r, &body)));
}

test "V6: SH cifrado com K0, rekey para K1 e o primeiro registro de cada lado" {
    var z: [64]u8 = undefined;
    for (&z, 0x40..) |*b, i| b.* = @intCast(i);
    var cli: Channel = .init(z[0..32].*);
    var srv: Channel = .init(z[0..32].*);

    const id = 0x000001a2b3c4d5e6;
    const password = hex("303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f");
    var c = try sh.Client.init(id, &password, .fromBytes(&hex("46fce31724633f6e4182a42f478798246bdda36cb9f85daa6f83cf02ce5c3791")));
    var s = sh.Server.init(.fromBytes(&hex("69b4b55ced7f34b91ba41804cbfaf7189690e95932f28ea03b1b20126629d8ca")));

    var b1: [20]u8 = undefined;
    var b2: [sh.max_message]u8 = undefined;
    var b3: [sh.prime_length + 12]u8 = undefined;
    var b4: [sh.prime_length + 12]u8 = undefined;
    var b5: [32]u8 = undefined;
    var b6: [32]u8 = undefined;

    const m1 = c.hello(&b1);
    try hop(&cli, &srv, m1, &hex("000000208f145e3b77b88c46940491f40d2844d2b016da453baf5d818f5894cbc4924423"));
    _ = try s.hello(m1);
    const m2 = try s.offerPassword(&password, &hex("c0ffee00112233445566778899aabbcc"), &b2);
    try hop(&srv, &cli, m2, &hex("000000f0c3a1866162a02351b278ae834233b0ab640c5a3ae695c03ce32c012e97c04d67cf2304fe66093b92121c304d4219407a87d5d48e41e4603d248b0a5d27cf7671b27dafdb0cefe5773bbac10b8533d374cee6c8cc4ead1ab853350f8410d2fd1a99ebceb947bafe2a711d5863f65938d7187197fa6d0d92e258e68e7af7f149488bb583bc64a96290610f8b4bf1c13f4521dd8c1b8f2f23a7bd7c2f13a352532804107ae8c520122dc833efea2fac87b713365f31f7c814b1a5880a44862fbb696b03f685eb0c1d487d402fa0d64756847f0bb4739d6378786eb8608251401e3cb13532af88603a16ce9bd262c014783a"));
    const m3 = try c.group(m2, &b3);
    try hop(&cli, &srv, m3, &hex("000000e0d9b848d77e782608031343b8e1eadc97ddf2aa825da2eee86e1e2a61db48687863897167280aaf2db872a873926593e32c97c825b13251c6989fe0dba8bde6ee3c9dd6a6b0df21920a003753f7d64bb937e14b0591a95ab22ed291e5da37218cda1a2854d2d3dd4c653b658adb7475cafeb6bfbfa353d8fd6411ac2f17ca066883727abf8f21afe7b2b489af766fd61c6a3710ba181a62aaceb8efb98c35d0ecd201c2cf6231274e305a6adfd698caf47949f66c2f59230b140b67d76bd4068dfdc6209d9c8b888350a02fa9a606185eb7587c50cda54735cf2cf22a8106eda3"));
    const m4 = try s.public(m3, &b4);
    try hop(&srv, &cli, m4, &hex("000000e051b2566a273aa7fe756d783f03b838226a59ffa5806a67a0e47dae0182296351ffdc4f81b1eedeaff9a23a152a2272057ebfa31f27806e1ae15a17c9f54e0b09d2a5217c9529f3ec0d731565d0a8654dea31d0af23f0558db1605644cc6230fc436032fae3e5d6dce7fd6046d7072fca5e3c41d886312e9d1a329906db36ce12ab1c28daea0c8568116855455a76e12129a71c909ecec9a2eae6568c7133b0a02db6a0336faaadf959c4011242cac1bfb395a0b36f8edf7be2024d3e03dccfeb1e8eb38532e32ef8afcc464927ce89796f6f043aa7667dde4905a180b3a48eb1"));
    const m5 = try c.public(m4, &b5);
    try hop(&cli, &srv, m5, &hex("00000030d97f64debc675dcaecfd0241132248f9094fba77800cf8377f11e7781f07f3c8dbb00b38f2169c3d8fc90c08be04285e"));
    const done = try s.finish(m5, &b6);
    try hop(&srv, &cli, done.reply, &hex("00000030c8f3d4c9ec6174c77b2628551212d978f271f4fae3d78b341e3250f8096c4067f721ea1ca14782a4ae72639c6952ef51"));

    // O servidor troca para K1 depois de cifrar o SH-6; o cliente, depois de conferir o M2.
    srv.rekey(done.key[0..32].*);
    const key = try c.finish(done.reply);
    cli.rekey(key[0..32].*);
    try testing.expectEqual(hex("dbb00b38f2169c3d8fc90c08be04285e"), cli.iv_enc);

    try hop(&cli, &srv, "PRIMEIRO REGISTRO APOS REKEY (C->S)", &hex("000000307d2d06cbf7215ce0d015b927e70eb962ab33de65bbb61e6c99b06460e564a14a79e50b82e7ffbada12a5c5b32fcfa224"));
    try hop(&srv, &cli, "resposta do servidor apos rekey", &hex("000000302cb348d38c3978a58e682a74ae7e6c8795d4ef2a35ad6524d499bf8f467ec639f50e42c52eecc5e3cd14ccdbca2bb10d"));
}
