const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // O motor: protocolo, cripto e rede. Não depende de libc, de janela nem do LarperKit.
    const larper = b.addModule("larper", .{
        .root_source_file = b.path("src/larper.zig"),
        .target = target,
        .optimize = optimize,
    });

    const tests = b.addTest(.{ .name = "larper-test", .root_module = larper });
    b.step("test", "Roda os testes").dependOn(&b.addRunArtifact(tests).step);

    // larperd: o motor na linha de comando (sonda, registrar, conectar).
    const larperd_mod = b.createModule(.{
        .root_source_file = b.path("src/larperd.zig"),
        .target = target,
        .optimize = optimize,
    });
    larperd_mod.addImport("larper", larper);
    const larperd = b.addExecutable(.{ .name = "larperd", .root_module = larperd_mod });
    b.installArtifact(larperd);
    const larperd_step = b.step("larperd", "Compila o motor (larperd)");
    larperd_step.dependOn(&b.addInstallArtifact(larperd, .{}).step);
    // No Windows, a interface virtual é o Wintun: a wintun.dll oficial vai ao lado do .exe.
    if (target.result.os.tag == .windows) {
        const arch: ?[]const u8 = switch (target.result.cpu.arch) {
            .x86_64 => "amd64",
            .aarch64 => "arm64",
            .x86 => "x86",
            .thumb, .arm => "arm",
            else => null,
        };
        if (arch) |a| if (b.lazyDependency("wintun", .{})) |w| {
            const dll = b.addInstallBinFile(w.path(b.fmt("bin/{s}/wintun.dll", .{a})), "wintun.dll");
            b.getInstallStep().dependOn(&dll.step);
            larperd_step.dependOn(&dll.step);
        };
    }

    // A interface, com o LarperKit (SDL3 + Dear ImGui). A SDL e o ImGui só são compilados
    // quando um passo pede a interface: `zig build test` não precisa deles.
    const kit = b.dependency("larperkit", .{ .target = target, .optimize = optimize });
    const gui_mod = b.createModule(.{
        .root_source_file = b.path("src/gui/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    gui_mod.addImport("larperkit", kit.module("larperkit"));
    gui_mod.addImport("larper", larper);
    gui_mod.addAnonymousImport("icone", .{ .root_source_file = b.path("assets/icon-128.png") });
    // No Linux, a libSDL3 que o pacote leva (lib/larper-radmin) vem antes da do sistema.
    if (target.result.os.tag == .linux) gui_mod.addRPathSpecial("$ORIGIN/../lib/larper-radmin");
    const gui = b.addExecutable(.{ .name = "larper-gui", .root_module = gui_mod });
    const gui_step = b.step("gui", "Compila a interface (larper-gui)");
    gui_step.dependOn(&b.addInstallArtifact(gui, .{}).step);
    // No Windows, o SDL3.dll do lado do .exe (o kit o põe no passo de instalação).
    @import("larperkit").installSdl(b, kit);
    gui_step.dependOn(b.getInstallStep());

    // As fontes da interface (Inter e JetBrains Mono, SIL OFL) e os ícones, em share/larper-radmin/fonts,
    // onde o binário procura.
    const inter = b.dependency("inter", .{});
    const jb = b.dependency("jetbrains_mono", .{});
    const fontes = b.addWriteFiles();
    for ([_][]const u8{ "Regular", "Medium", "SemiBold", "Bold", "Italic" }) |w|
        _ = fontes.addCopyFile(inter.path(b.fmt("extras/ttf/Inter-{s}.ttf", .{w})), b.fmt("Inter-{s}.ttf", .{w}));
    _ = fontes.addCopyFile(inter.path("LICENSE.txt"), "Inter-LICENSE.txt");
    for ([_][]const u8{ "Regular", "Medium" }) |w|
        _ = fontes.addCopyFile(jb.path(b.fmt("fonts/ttf/JetBrainsMono-{s}.ttf", .{w})), b.fmt("JetBrainsMono-{s}.ttf", .{w}));
    _ = fontes.addCopyFile(jb.path("OFL.txt"), "JetBrainsMono-LICENSE.txt");
    // Os ícones: Font Awesome Free (fontes em SIL OFL).
    const fa = b.dependency("font_awesome", .{});
    _ = fontes.addCopyFile(fa.path("webfonts/fa-solid-900.ttf"), "fa-solid-900.ttf");
    _ = fontes.addCopyFile(fa.path("LICENSE.txt"), "FontAwesome-LICENSE.txt");
    gui_step.dependOn(&b.addInstallDirectory(.{
        .source_dir = fontes.getDirectory(),
        .install_dir = .{ .custom = "share/larper-radmin" },
        .install_subdir = "fonts",
    }).step);

    const run_gui = b.addRunArtifact(gui);
    run_gui.addArg("--fonts");
    run_gui.addDirectoryArg(fontes.getDirectory());
    b.step("run-gui", "Abre a interface").dependOn(&run_gui.step);
}
