const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Version option (injected by GitHub Release workflow via -Dversion=<tag>)
    const app_version = b.option(
        []const u8,
        "version",
        "Version string embedded into the perithek binary (default: 0.1.0-dev)",
    ) orelse "0.1.0-dev";

    const build_options = b.addOptions();
    build_options.addOption([]const u8, "version", app_version);

    // Test execution options
    const force_test = b.option(
        bool,
        "force-test",
        "Bypass Zig test-run cache and execute all matched test modules even if unchanged",
    ) orelse false;
    const test_filters = b.option(
        []const []const u8,
        "filter",
        "Run only tests whose name contains one of these substrings",
    ) orelse &.{};
    const prop_iters = b.option(
        u32,
        "prop-iters",
        "Number of iterations per deterministic property test (default: 200)",
    ) orelse 200;

    const test_options = b.addOptions();
    test_options.addOption(u32, "prop_iters", prop_iters);

    // -------------------------------------------------------------------------
    // Shared test-only utility module (NEVER imported by production executable)
    // -------------------------------------------------------------------------
    const testutil_mod = b.createModule(.{
        .root_source_file = b.path("src/testutil/prop.zig"),
        .target = target,
        .optimize = optimize,
    });
    testutil_mod.addOptions("test_options", test_options);

    // -------------------------------------------------------------------------
    // External pinned Zig dependencies (TDR-0001: libghostty-vt & libvaxis)
    // -------------------------------------------------------------------------
    const ghostty_dep = b.dependency("ghostty", .{
        .target = target,
        .optimize = optimize,
    });
    const ghostty_vt_mod = ghostty_dep.module("ghostty-vt");
    const uucode_mod = ghostty_dep.module("uucode");

    // Build libvaxis against Ghostty's singleton uucode module so both
    // dependencies share one uucode instance instead of colliding module roots.
    const vaxis_dep = b.dependency("vaxis", .{
        .target = target,
        .optimize = optimize,
        .external_uucode = true,
    });
    const vaxis_mod = vaxis_dep.module("vaxis");
    vaxis_mod.addImport("uucode", uucode_mod);

    // -------------------------------------------------------------------------
    // External pinned C library (TDR-0003: libyaml 0.2.5 for sbxenv.yaml)
    // -------------------------------------------------------------------------
    const libyaml_dep = b.dependency("libyaml", .{});
    const libyaml_static = buildLibyaml(b, libyaml_dep, target, optimize);
    const yaml_c_mod = buildYamlC(b, libyaml_dep, target, optimize);

    // -------------------------------------------------------------------------
    // Domain modules (Zig enforces acyclic hexagonal boundaries at compile time)
    // -------------------------------------------------------------------------
    const security_mod = b.createModule(.{
        .root_source_file = b.path("src/security/mod.zig"),
        .target = target,
        .optimize = optimize,
    });

    const config_mod = b.createModule(.{
        .root_source_file = b.path("src/config/mod.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "security", .module = security_mod },
        },
    });

    const sandbox_mod = b.createModule(.{
        .root_source_file = b.path("src/sandbox/mod.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "security", .module = security_mod },
            .{ .name = "config", .module = config_mod },
        },
    });

    const terminal_mod = b.createModule(.{
        .root_source_file = b.path("src/terminal/mod.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "security", .module = security_mod },
            .{ .name = "config", .module = config_mod },
            .{ .name = "sandbox", .module = sandbox_mod },
            .{ .name = "ghostty-vt", .module = ghostty_vt_mod },
            .{ .name = "vaxis", .module = vaxis_mod },
        },
    });

    const tui_mod = b.createModule(.{
        .root_source_file = b.path("src/tui/mod.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "security", .module = security_mod },
            .{ .name = "config", .module = config_mod },
            .{ .name = "sandbox", .module = sandbox_mod },
            .{ .name = "terminal", .module = terminal_mod },
            .{ .name = "vaxis", .module = vaxis_mod },
        },
    });

    const skills_mod = b.createModule(.{
        .root_source_file = b.path("src/skills/mod.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "security", .module = security_mod },
            .{ .name = "sandbox", .module = sandbox_mod },
            .{ .name = "tui", .module = tui_mod },
            .{ .name = "vaxis", .module = vaxis_mod },
        },
    });

    const folders_mod = b.createModule(.{
        .root_source_file = b.path("src/folders/mod.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "security", .module = security_mod },
            .{ .name = "config", .module = config_mod },
            .{ .name = "sandbox", .module = sandbox_mod },
            .{ .name = "terminal", .module = terminal_mod },
            .{ .name = "tui", .module = tui_mod },
            .{ .name = "skills", .module = skills_mod },
            .{ .name = "vaxis", .module = vaxis_mod },
        },
    });
    attachLibyaml(folders_mod, libyaml_dep, libyaml_static, yaml_c_mod);

    const network_mod = b.createModule(.{
        .root_source_file = b.path("src/network/mod.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "security", .module = security_mod },
            .{ .name = "config", .module = config_mod },
            .{ .name = "sandbox", .module = sandbox_mod },
            .{ .name = "tui", .module = tui_mod },
            .{ .name = "vaxis", .module = vaxis_mod },
        },
    });

    const secrets_mod = b.createModule(.{
        .root_source_file = b.path("src/secrets/mod.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "security", .module = security_mod },
            .{ .name = "sandbox", .module = sandbox_mod },
            .{ .name = "folders", .module = folders_mod },
            .{ .name = "tui", .module = tui_mod },
            .{ .name = "vaxis", .module = vaxis_mod },
        },
    });

    // -------------------------------------------------------------------------
    // Main executable (default optimize from -Doptimize)
    // -------------------------------------------------------------------------
    const app_imports = [_]std.Build.Module.Import{
        .{ .name = "security", .module = security_mod },
        .{ .name = "config", .module = config_mod },
        .{ .name = "sandbox", .module = sandbox_mod },
        .{ .name = "terminal", .module = terminal_mod },
        .{ .name = "tui", .module = tui_mod },
        .{ .name = "folders", .module = folders_mod },
        .{ .name = "network", .module = network_mod },
        .{ .name = "secrets", .module = secrets_mod },
        .{ .name = "skills", .module = skills_mod },
    };

    const main_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &app_imports,
    });
    main_mod.addOptions("build_options", build_options);

    const exe = b.addExecutable(.{
        .name = "perithek",
        .root_module = main_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    const run_step = b.step("run", "Run perithek");
    run_step.dependOn(&run_cmd.step);

    // -------------------------------------------------------------------------
    // Safe Release build step (TDR-0004 & SEC-MEM-001: ReleaseSafe / .safe ONLY)
    // -------------------------------------------------------------------------
    const release_step = b.step("release", "Build ReleaseSafe production binary (TDR-0004)");
    if (optimize == .fast or optimize == .small) {
        release_step.dependOn(&b.addFail(
            "TDR-0004 / SEC-MEM-001 forbids ReleaseFast (.fast) and ReleaseSmall (.small); use ReleaseSafe (.safe)",
        ).step);
    } else {
        const rel_ghostty_dep = b.dependency("ghostty", .{
            .target = target,
            .optimize = .safe,
        });
        const rel_ghostty_vt = rel_ghostty_dep.module("ghostty-vt");
        const rel_uucode = rel_ghostty_dep.module("uucode");
        const rel_vaxis_dep = b.dependency("vaxis", .{
            .target = target,
            .optimize = .safe,
            .external_uucode = true,
        });
        const rel_vaxis = rel_vaxis_dep.module("vaxis");
        rel_vaxis.addImport("uucode", rel_uucode);

        const rel_libyaml = buildLibyaml(b, libyaml_dep, target, .safe);
        const rel_yaml_c_mod = buildYamlC(b, libyaml_dep, target, .safe);
        const rel_security = b.createModule(.{ .root_source_file = b.path("src/security/mod.zig"), .target = target, .optimize = .safe });
        const rel_config = b.createModule(.{ .root_source_file = b.path("src/config/mod.zig"), .target = target, .optimize = .safe, .imports = &.{.{ .name = "security", .module = rel_security }} });
        const rel_sandbox = b.createModule(.{ .root_source_file = b.path("src/sandbox/mod.zig"), .target = target, .optimize = .safe, .imports = &.{ .{ .name = "security", .module = rel_security }, .{ .name = "config", .module = rel_config } } });
        const rel_terminal = b.createModule(.{ .root_source_file = b.path("src/terminal/mod.zig"), .target = target, .optimize = .safe, .link_libc = true, .imports = &.{ .{ .name = "security", .module = rel_security }, .{ .name = "config", .module = rel_config }, .{ .name = "sandbox", .module = rel_sandbox }, .{ .name = "ghostty-vt", .module = rel_ghostty_vt }, .{ .name = "vaxis", .module = rel_vaxis } } });
        const rel_tui = b.createModule(.{ .root_source_file = b.path("src/tui/mod.zig"), .target = target, .optimize = .safe, .imports = &.{ .{ .name = "security", .module = rel_security }, .{ .name = "config", .module = rel_config }, .{ .name = "sandbox", .module = rel_sandbox }, .{ .name = "terminal", .module = rel_terminal }, .{ .name = "vaxis", .module = rel_vaxis } } });
        const rel_skills = b.createModule(.{ .root_source_file = b.path("src/skills/mod.zig"), .target = target, .optimize = .safe, .imports = &.{ .{ .name = "security", .module = rel_security }, .{ .name = "sandbox", .module = rel_sandbox }, .{ .name = "tui", .module = rel_tui }, .{ .name = "vaxis", .module = rel_vaxis } } });
        const rel_folders = b.createModule(.{ .root_source_file = b.path("src/folders/mod.zig"), .target = target, .optimize = .safe, .link_libc = true, .imports = &.{ .{ .name = "security", .module = rel_security }, .{ .name = "config", .module = rel_config }, .{ .name = "sandbox", .module = rel_sandbox }, .{ .name = "terminal", .module = rel_terminal }, .{ .name = "tui", .module = rel_tui }, .{ .name = "skills", .module = rel_skills }, .{ .name = "vaxis", .module = rel_vaxis } } });
        attachLibyaml(rel_folders, libyaml_dep, rel_libyaml, rel_yaml_c_mod);
        const rel_network = b.createModule(.{ .root_source_file = b.path("src/network/mod.zig"), .target = target, .optimize = .safe, .imports = &.{ .{ .name = "security", .module = rel_security }, .{ .name = "config", .module = rel_config }, .{ .name = "sandbox", .module = rel_sandbox }, .{ .name = "tui", .module = rel_tui }, .{ .name = "vaxis", .module = rel_vaxis } } });
        const rel_secrets = b.createModule(.{ .root_source_file = b.path("src/secrets/mod.zig"), .target = target, .optimize = .safe, .imports = &.{ .{ .name = "security", .module = rel_security }, .{ .name = "sandbox", .module = rel_sandbox }, .{ .name = "folders", .module = rel_folders }, .{ .name = "tui", .module = rel_tui }, .{ .name = "vaxis", .module = rel_vaxis } } });
        const rel_main_mod = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = .safe,
            .imports = &.{
                .{ .name = "security", .module = rel_security },
                .{ .name = "config", .module = rel_config },
                .{ .name = "sandbox", .module = rel_sandbox },
                .{ .name = "terminal", .module = rel_terminal },
                .{ .name = "tui", .module = rel_tui },
                .{ .name = "folders", .module = rel_folders },
                .{ .name = "network", .module = rel_network },
                .{ .name = "secrets", .module = rel_secrets },
                .{ .name = "skills", .module = rel_skills },
            },
        });
        rel_main_mod.addOptions("build_options", build_options);
        const rel_exe = b.addExecutable(.{
            .name = "perithek",
            .root_module = rel_main_mod,
        });
        release_step.dependOn(&b.addInstallArtifact(rel_exe, .{}).step);
    }

    // -------------------------------------------------------------------------
    // Per-module cached test DAG (unchanged modules skip rebuild AND re-run!)
    // -------------------------------------------------------------------------
    const TestTarget = struct {
        name: []const u8,
        description: []const u8,
        root_source: []const u8,
        imports: []const std.Build.Module.Import,
        fixture_inputs: []const []const u8 = &.{},
    };

    const test_targets = [_]TestTarget{
        .{
            .name = "testutil",
            .description = "Run property/fuzz harness self-tests",
            .root_source = "src/testutil/prop.zig",
            .imports = &.{},
        },
        .{
            .name = "security",
            .description = "Run security domain unit & property tests",
            .root_source = "src/security/mod.zig",
            .imports = &.{
                .{ .name = "testutil", .module = testutil_mod },
            },
        },
        .{
            .name = "config",
            .description = "Run config domain unit & property tests",
            .root_source = "src/config/mod.zig",
            .imports = &.{
                .{ .name = "security", .module = security_mod },
                .{ .name = "testutil", .module = testutil_mod },
            },
        },
        .{
            .name = "sandbox",
            .description = "Run sandbox domain unit & fixture tests",
            .root_source = "src/sandbox/mod.zig",
            .imports = &.{
                .{ .name = "security", .module = security_mod },
                .{ .name = "config", .module = config_mod },
                .{ .name = "testutil", .module = testutil_mod },
            },
            .fixture_inputs = &.{
                "testdata/sbx/json/ls.json",
                "testdata/sbx/json/policy_log.json",
                "testdata/sbx/json/policy_ls.json",
                "testdata/sbx/json/approval_ls.json",
                "testdata/sbx/json/secret_ls.json",
                "testdata/sbx/json/real_v054_secret_ls.json",
                "testdata/sbx/json/events.json",
                "testdata/sbx/json/malformed.json",
                "testdata/sbx/json/missing_field_ls.json",
                "testdata/sbx/json/missing_field_approval.json",
                "testdata/sbx/json/missing_field_secret.json",
                "testdata/sbx/json/missing_field_event.json",
                "testdata/sbx/help/ls.txt",
                "testdata/sbx/help/env-run.txt",
                "testdata/sbx/help/env-exec.txt",
                "testdata/sbx/help/env-rm.txt",
                "testdata/sbx/help/events.txt",
                "testdata/sbx/help/policy-log.txt",
                "testdata/sbx/help/policy-ls.txt",
                "testdata/sbx/help/policy-allow-network.txt",
                "testdata/sbx/help/policy-deny-network.txt",
                "testdata/sbx/help/policy-rm-network.txt",
                "testdata/sbx/help/policy-approval-ls.txt",
                "testdata/sbx/help/policy-approval-respond.txt",
                "testdata/sbx/help/secret-ls.txt",
                "testdata/sbx/help/secret-set.txt",
                "testdata/sbx/help/secret-rm.txt",
                "testdata/sbx/json/skills_ls.json",
                "testdata/sbx/proc_stats.txt",
                "testdata/sbx/help/skills.txt",
                "testdata/sbx/help/skills-ls.txt",
                "testdata/sbx/help/skills-add.txt",
                "testdata/sbx/help/skills-import.txt",
                "testdata/sbx/help/skills-update.txt",
                "testdata/sbx/help/skills-rm.txt",
                "testdata/sbx/help/policy-profile.txt",
                "testdata/sbx/help/policy-profile-ls.txt",
            },
        },
        .{
            .name = "terminal",
            .description = "Run terminal PTY & renderer unit tests",
            .root_source = "src/terminal/mod.zig",
            .imports = &.{
                .{ .name = "security", .module = security_mod },
                .{ .name = "config", .module = config_mod },
                .{ .name = "sandbox", .module = sandbox_mod },
                .{ .name = "ghostty-vt", .module = ghostty_vt_mod },
                .{ .name = "vaxis", .module = vaxis_mod },
                .{ .name = "testutil", .module = testutil_mod },
            },
        },
        .{
            .name = "tui",
            .description = "Run TUI focus, status bar & OSC 2 unit tests",
            .root_source = "src/tui/mod.zig",
            .imports = &.{
                .{ .name = "security", .module = security_mod },
                .{ .name = "config", .module = config_mod },
                .{ .name = "sandbox", .module = sandbox_mod },
                .{ .name = "terminal", .module = terminal_mod },
                .{ .name = "vaxis", .module = vaxis_mod },
                .{ .name = "testutil", .module = testutil_mod },
            },
        },
        .{
            .name = "folders",
            .description = "Run folders YAML store, templates & recreation unit tests",
            .root_source = "src/folders/mod.zig",
            .imports = &.{
                .{ .name = "security", .module = security_mod },
                .{ .name = "config", .module = config_mod },
                .{ .name = "sandbox", .module = sandbox_mod },
                .{ .name = "terminal", .module = terminal_mod },
                .{ .name = "tui", .module = tui_mod },
                .{ .name = "skills", .module = skills_mod },
                .{ .name = "vaxis", .module = vaxis_mod },
                .{ .name = "testutil", .module = testutil_mod },
            },
            .fixture_inputs = &.{
                "testdata/sbxenv/minimal.yaml",
                "testdata/sbxenv/full.yaml",
                "testdata/sbxenv/malformed.yaml",
            },
        },
        .{
            .name = "network",
            .description = "Run network policy, approvals & notifications unit tests",
            .root_source = "src/network/mod.zig",
            .imports = &.{
                .{ .name = "security", .module = security_mod },
                .{ .name = "config", .module = config_mod },
                .{ .name = "sandbox", .module = sandbox_mod },
                .{ .name = "tui", .module = tui_mod },
                .{ .name = "vaxis", .module = vaxis_mod },
                .{ .name = "testutil", .module = testutil_mod },
            },
            .fixture_inputs = &.{
                "testdata/sbx/json/real_v054_policy_ls.json",
                "testdata/sbx/json/real_v054_policy_log.json",
                "testdata/sbx/json/real_v054_approval_ls.json",
            },
        },
        .{
            .name = "secrets",
            .description = "Run secrets management unit tests",
            .root_source = "src/secrets/mod.zig",
            .imports = &.{
                .{ .name = "security", .module = security_mod },
                .{ .name = "sandbox", .module = sandbox_mod },
                .{ .name = "folders", .module = folders_mod },
                .{ .name = "tui", .module = tui_mod },
                .{ .name = "vaxis", .module = vaxis_mod },
                .{ .name = "testutil", .module = testutil_mod },
            },
            .fixture_inputs = &.{
                "testdata/sbx/json/real_v054_secret_ls.json",
                "testdata/sbx/json/secret_ls.json",
            },
        },
        .{
            .name = "skills",
            .description = "Run skills store, dialog and async loader tests",
            .root_source = "src/skills/mod.zig",
            .imports = &.{
                .{ .name = "security", .module = security_mod },
                .{ .name = "sandbox", .module = sandbox_mod },
                .{ .name = "tui", .module = tui_mod },
                .{ .name = "vaxis", .module = vaxis_mod },
                .{ .name = "testutil", .module = testutil_mod },
            },
            .fixture_inputs = &.{
                "testdata/sbx/json/skills_ls.json",
                "testdata/sbx/proc_stats.txt",
                "testdata/sbx/help/skills.txt",
                "testdata/sbx/help/skills-ls.txt",
                "testdata/sbx/help/skills-add.txt",
                "testdata/sbx/help/skills-import.txt",
                "testdata/sbx/help/skills-update.txt",
                "testdata/sbx/help/skills-rm.txt",
                "testdata/sbx/help/policy-profile.txt",
                "testdata/sbx/help/policy-profile-ls.txt",
            },
        },
        .{
            .name = "integration",
            .description = "Run cross-domain integration tests",
            .root_source = "tests/integration.zig",
            .imports = &(app_imports ++ [_]std.Build.Module.Import{
                .{ .name = "vaxis", .module = vaxis_mod },
                .{ .name = "testutil", .module = testutil_mod },
            }),
            .fixture_inputs = &.{
                "testdata/sbx/json/events.json",
                "testdata/sbx/json/real_v054_policy_ls.json",
                "testdata/sbx/json/real_v054_policy_log.json",
                "testdata/sbx/json/real_v054_approval_ls.json",
                "testdata/sbx/json/real_v054_secret_ls.json",
            },
        },
    };

    const test_all_step = b.step("test", "Run all modular tests (cached per module)");
    const install_tests_step = b.step("install-tests", "Compile & install test binaries into zig-out/tests/ for kcov");
    const check_step = b.step("check", "Fast compile & semantic check without emitting binaries");

    // Compile-check main executable without installing
    const exe_check = b.addExecutable(.{
        .name = "perithek-check",
        .root_module = main_mod,
    });
    check_step.dependOn(&exe_check.step);

    for (test_targets) |spec| {
        const mod = b.createModule(.{
            .root_source_file = b.path(spec.root_source),
            .target = target,
            .optimize = optimize,
            .imports = spec.imports,
        });
        if (std.mem.eql(u8, spec.name, "testutil")) {
            mod.addOptions("test_options", test_options);
        }
        if (std.mem.eql(u8, spec.name, "terminal")) {
            mod.link_libc = true;
        }
        if (std.mem.eql(u8, spec.name, "folders")) {
            mod.link_libc = true;
            attachLibyaml(mod, libyaml_dep, libyaml_static, yaml_c_mod);
        }

        const test_exe = b.addTest(.{
            .name = b.fmt("test-{s}", .{spec.name}),
            .root_module = mod,
            .filters = test_filters,
        });

        const run_test = b.addRunArtifact(test_exe);
        // Key caching property: pure unit tests keep has_side_effects = false by default,
        // so Zig caches test pass results in ZIG_LOCAL_CACHE_DIR and skips unchanged modules.
        run_test.has_side_effects = force_test;
        for (spec.fixture_inputs) |fixture_path| {
            run_test.addFileInput(b.path(fixture_path));
        }

        const step_name = b.fmt("test-{s}", .{spec.name});
        const mod_step = b.step(step_name, spec.description);
        mod_step.dependOn(&run_test.step);

        test_all_step.dependOn(&run_test.step);
        check_step.dependOn(&test_exe.step);

        const install_bin = b.addInstallArtifact(test_exe, .{
            .dest_dir = .{ .override = .{ .custom = "tests" } },
        });
        install_tests_step.dependOn(&install_bin.step);
    }

    // -------------------------------------------------------------------------
    // Formatting gate (`zig build fmt-check`)
    // -------------------------------------------------------------------------
    const fmt_check = b.addFmt(.{
        .paths = &.{ b.path("src"), b.path("tests"), b.path("build.zig"), b.path("build.zig.zon") },
        .check = true,
    });
    const fmt_step = b.step("fmt-check", "Verify Zig source formatting");
    fmt_step.dependOn(&fmt_check.step);
}

fn buildLibyaml(
    b: *std.Build,
    dep: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Compile {
    const c_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    c_mod.addIncludePath(dep.path("include"));
    c_mod.addIncludePath(dep.path("src"));
    c_mod.addCSourceFiles(.{
        .root = dep.path("src"),
        .files = &.{
            "api.c",
            "dumper.c",
            "emitter.c",
            "loader.c",
            "parser.c",
            "reader.c",
            "scanner.c",
            "writer.c",
        },
        .flags = &.{
            "-std=c99",
            "-D_POSIX_C_SOURCE=200809L",
            "-DYAML_VERSION_MAJOR=0",
            "-DYAML_VERSION_MINOR=2",
            "-DYAML_VERSION_PATCH=5",
            "-DYAML_VERSION_STRING=\"0.2.5\"",
            "-DYAML_DECLARE_STATIC",
        },
    });
    return b.addLibrary(.{
        .name = "yaml",
        .linkage = .static,
        .root_module = c_mod,
    });
}

fn buildYamlC(
    b: *std.Build,
    dep: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    const translate_c = b.addTranslateC(.{
        .root_source_file = dep.path("include/yaml.h"),
        .target = target,
        .optimize = optimize,
    });
    translate_c.addIncludePath(dep.path("include"));
    translate_c.defineCMacro("YAML_DECLARE_STATIC", "1");
    return translate_c.createModule();
}

fn attachLibyaml(
    mod: *std.Build.Module,
    dep: *std.Build.Dependency,
    lib: *std.Build.Step.Compile,
    yaml_c_mod: *std.Build.Module,
) void {
    mod.addIncludePath(dep.path("include"));
    mod.addCMacro("YAML_DECLARE_STATIC", "1");
    mod.linkLibrary(lib);
    mod.addImport("yaml_c", yaml_c_mod);
}
