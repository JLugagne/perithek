const std = @import("std");

/// Supported host shells for init and completion subcommands (TRM-CLI-002.I1).
pub const Shell = enum {
    bash,
    zsh,
    fish,
};

/// Usage text printed to stderr on shell init/completion argument errors.
pub const usage_text =
    \\Usage:
    \\  perithek init <bash|zsh|fish> [--no-wrappers]
    \\  perithek completion <bash|zsh|fish>
    \\
    \\Supported shells: bash zsh fish
    \\
;

const bash_completion_script =
    \\_perithek_completions() {
    \\    local cur prev
    \\    if declare -F _init_completion >/dev/null 2>&1; then
    \\        _init_completion || return
    \\    else
    \\        cur="${COMP_WORDS[COMP_CWORD]}"
    \\        prev="${COMP_WORDS[COMP_CWORD-1]}"
    \\    fi
    \\
    \\    local subcommands="claude opencode init completion"
    \\    local flags="--name --help -h --version"
    \\    local shells="bash zsh fish"
    \\
    \\    if [[ "$prev" == "--name" ]]; then
    \\        return 0
    \\    fi
    \\
    \\    if [[ "$COMP_CWORD" -eq 1 ]]; then
    \\        COMPREPLY=( $(compgen -W "$subcommands $flags" -- "$cur") )
    \\        return 0
    \\    fi
    \\
    \\    case "${COMP_WORDS[1]}" in
    \\        init)
    \\            if [[ "$COMP_CWORD" -eq 2 ]]; then
    \\                COMPREPLY=( $(compgen -W "$shells" -- "$cur") )
    \\            else
    \\                COMPREPLY=( $(compgen -W "--no-wrappers $flags" -- "$cur") )
    \\            fi
    \\            ;;
    \\        completion)
    \\            COMPREPLY=( $(compgen -W "$shells" -- "$cur") )
    \\            ;;
    \\        claude|opencode)
    \\            if [[ "$cur" == -* ]]; then
    \\                COMPREPLY=( $(compgen -W "$flags" -- "$cur") )
    \\            else
    \\                COMPREPLY=( $(compgen -d -- "$cur") )
    \\            fi
    \\            ;;
    \\        *)
    \\            COMPREPLY=( $(compgen -d -- "$cur") )
    \\            ;;
    \\    esac
    \\}
    \\complete -o filenames -F _perithek_completions perithek
    \\
;

const zsh_completion_script =
    \\#compdef perithek
    \\
    \\_perithek() {
    \\    local -a subcommands shells flags
    \\    subcommands=(
    \\        'claude:Run Claude Code in a sandbox'
    \\        'opencode:Run OpenCode in a sandbox'
    \\        'init:Print shell init script'
    \\        'completion:Print shell completion script'
    \\    )
    \\    shells=(bash zsh fish)
    \\    flags=(--name --help -h --version)
    \\
    \\    if (( CURRENT == 2 )); then
    \\        _describe 'subcommand' subcommands
    \\        _describe 'flag' flags
    \\        return 0
    \\    fi
    \\
    \\    case "${words[2]}" in
    \\        init)
    \\            if (( CURRENT == 3 )); then
    \\                _describe 'shell' shells
    \\            else
    \\                _arguments '--no-wrappers[omit agent shell wrappers]' '--help[print help]'
    \\            fi
    \\            ;;
    \\        completion)
    \\            _describe 'shell' shells
    \\            ;;
    \\        claude|opencode)
    \\            _arguments '--name[override sandbox name]:name:' '--help[print help]' '-h[print help]' '--version[print version]' '*:host folder:_directories'
    \\            ;;
    \\    esac
    \\    return 0
    \\}
    \\
    \\if (( $+functions[compdef] )); then
    \\    compdef _perithek perithek
    \\fi
    \\
;

const fish_completion_script =
    \\complete -c perithek -f -n '__fish_use_subcommand' -a claude -d 'Run Claude Code in a sandbox'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a opencode -d 'Run OpenCode in a sandbox'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a init -d 'Print shell init script'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a completion -d 'Print shell completion script'
    \\complete -c perithek -f -n '__fish_use_subcommand' -l name -r -d 'Override sandbox name'
    \\complete -c perithek -f -n '__fish_use_subcommand' -l help -s h -d 'Print help'
    \\complete -c perithek -f -n '__fish_use_subcommand' -l version -d 'Print version'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from init' -a 'bash zsh fish' -d 'Shell'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from init' -l no-wrappers -d 'Omit agent shell wrappers'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish' -d 'Shell'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from claude opencode' -l name -r -d 'Override sandbox name'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from claude opencode' -l help -s h -d 'Print help'
    \\complete -c perithek -n '__fish_seen_subcommand_from claude opencode' -d 'Host folder'
    \\
;

const bash_wrappers_script =
    \\claude() {
    \\    if [ "$#" -eq 0 ]; then
    \\        perithek claude
    \\    else
    \\        perithek claude -- "$@"
    \\    fi
    \\}
    \\
    \\opencode() {
    \\    if [ "$#" -eq 0 ]; then
    \\        perithek opencode
    \\    else
    \\        perithek opencode -- "$@"
    \\    fi
    \\}
    \\
;

const zsh_wrappers_script =
    \\claude() {
    \\    if (( $# == 0 )); then
    \\        perithek claude
    \\    else
    \\        perithek claude -- "$@"
    \\    fi
    \\}
    \\
    \\opencode() {
    \\    if (( $# == 0 )); then
    \\        perithek opencode
    \\    else
    \\        perithek opencode -- "$@"
    \\    fi
    \\}
    \\
;

const fish_wrappers_script =
    \\function claude
    \\    if test (count $argv) -eq 0
    \\        perithek claude
    \\    else
    \\        perithek claude -- $argv
    \\    end
    \\end
    \\
    \\function opencode
    \\    if test (count $argv) -eq 0
    \\        perithek opencode
    \\    else
    \\        perithek opencode -- $argv
    \\    end
    \\end
    \\
;

/// Parses a shell argument, accepting only the literal values bash, zsh, and fish.
/// @implements(TRM-CLI-002.I1#911f0a8e)
pub fn parseShell(value: []const u8) ?Shell {
    if (std.mem.eql(u8, value, "bash")) return .bash;
    if (std.mem.eql(u8, value, "zsh")) return .zsh;
    if (std.mem.eql(u8, value, "fish")) return .fish;
    return null;
}

/// Returns the static tab completion script only for `shell` (zero wrappers).
/// @implements(TRM-CLI-002.I4#5938d29e)
/// @implements(TRM-CLI-002.I5#bf3b51f8)
pub fn completionScript(shell: Shell) []const u8 {
    return switch (shell) {
        .bash => bash_completion_script,
        .zsh => zsh_completion_script,
        .fish => fish_completion_script,
    };
}

/// Returns the static shell init script for `shell`, with or without wrappers.
/// @implements(TRM-CLI-002#775be4dd)
/// @implements(TRM-CLI-002.I2#7f451d8e)
/// @implements(TRM-CLI-002.I3#e74adfae)
/// @implements(TRM-CLI-002.I5#bf3b51f8)
pub fn initScript(shell: Shell, wrappers: bool) []const u8 {
    if (!wrappers) return completionScript(shell);
    return switch (shell) {
        .bash => bash_wrappers_script ++ "\n" ++ bash_completion_script,
        .zsh => zsh_wrappers_script ++ "\n" ++ zsh_completion_script,
        .fish => fish_wrappers_script ++ "\n" ++ fish_completion_script,
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const golden_bash_completion =
    \\_perithek_completions() {
    \\    local cur prev
    \\    if declare -F _init_completion >/dev/null 2>&1; then
    \\        _init_completion || return
    \\    else
    \\        cur="${COMP_WORDS[COMP_CWORD]}"
    \\        prev="${COMP_WORDS[COMP_CWORD-1]}"
    \\    fi
    \\
    \\    local subcommands="claude opencode init completion"
    \\    local flags="--name --help -h --version"
    \\    local shells="bash zsh fish"
    \\
    \\    if [[ "$prev" == "--name" ]]; then
    \\        return 0
    \\    fi
    \\
    \\    if [[ "$COMP_CWORD" -eq 1 ]]; then
    \\        COMPREPLY=( $(compgen -W "$subcommands $flags" -- "$cur") )
    \\        return 0
    \\    fi
    \\
    \\    case "${COMP_WORDS[1]}" in
    \\        init)
    \\            if [[ "$COMP_CWORD" -eq 2 ]]; then
    \\                COMPREPLY=( $(compgen -W "$shells" -- "$cur") )
    \\            else
    \\                COMPREPLY=( $(compgen -W "--no-wrappers $flags" -- "$cur") )
    \\            fi
    \\            ;;
    \\        completion)
    \\            COMPREPLY=( $(compgen -W "$shells" -- "$cur") )
    \\            ;;
    \\        claude|opencode)
    \\            if [[ "$cur" == -* ]]; then
    \\                COMPREPLY=( $(compgen -W "$flags" -- "$cur") )
    \\            else
    \\                COMPREPLY=( $(compgen -d -- "$cur") )
    \\            fi
    \\            ;;
    \\        *)
    \\            COMPREPLY=( $(compgen -d -- "$cur") )
    \\            ;;
    \\    esac
    \\}
    \\complete -o filenames -F _perithek_completions perithek
    \\
;

const golden_zsh_completion =
    \\#compdef perithek
    \\
    \\_perithek() {
    \\    local -a subcommands shells flags
    \\    subcommands=(
    \\        'claude:Run Claude Code in a sandbox'
    \\        'opencode:Run OpenCode in a sandbox'
    \\        'init:Print shell init script'
    \\        'completion:Print shell completion script'
    \\    )
    \\    shells=(bash zsh fish)
    \\    flags=(--name --help -h --version)
    \\
    \\    if (( CURRENT == 2 )); then
    \\        _describe 'subcommand' subcommands
    \\        _describe 'flag' flags
    \\        return 0
    \\    fi
    \\
    \\    case "${words[2]}" in
    \\        init)
    \\            if (( CURRENT == 3 )); then
    \\                _describe 'shell' shells
    \\            else
    \\                _arguments '--no-wrappers[omit agent shell wrappers]' '--help[print help]'
    \\            fi
    \\            ;;
    \\        completion)
    \\            _describe 'shell' shells
    \\            ;;
    \\        claude|opencode)
    \\            _arguments '--name[override sandbox name]:name:' '--help[print help]' '-h[print help]' '--version[print version]' '*:host folder:_directories'
    \\            ;;
    \\    esac
    \\    return 0
    \\}
    \\
    \\if (( $+functions[compdef] )); then
    \\    compdef _perithek perithek
    \\fi
    \\
;

const golden_fish_completion =
    \\complete -c perithek -f -n '__fish_use_subcommand' -a claude -d 'Run Claude Code in a sandbox'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a opencode -d 'Run OpenCode in a sandbox'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a init -d 'Print shell init script'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a completion -d 'Print shell completion script'
    \\complete -c perithek -f -n '__fish_use_subcommand' -l name -r -d 'Override sandbox name'
    \\complete -c perithek -f -n '__fish_use_subcommand' -l help -s h -d 'Print help'
    \\complete -c perithek -f -n '__fish_use_subcommand' -l version -d 'Print version'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from init' -a 'bash zsh fish' -d 'Shell'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from init' -l no-wrappers -d 'Omit agent shell wrappers'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish' -d 'Shell'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from claude opencode' -l name -r -d 'Override sandbox name'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from claude opencode' -l help -s h -d 'Print help'
    \\complete -c perithek -n '__fish_seen_subcommand_from claude opencode' -d 'Host folder'
    \\
;

const golden_bash_wrappers =
    \\claude() {
    \\    if [ "$#" -eq 0 ]; then
    \\        perithek claude
    \\    else
    \\        perithek claude -- "$@"
    \\    fi
    \\}
    \\
    \\opencode() {
    \\    if [ "$#" -eq 0 ]; then
    \\        perithek opencode
    \\    else
    \\        perithek opencode -- "$@"
    \\    fi
    \\}
    \\
;

const golden_zsh_wrappers =
    \\claude() {
    \\    if (( $# == 0 )); then
    \\        perithek claude
    \\    else
    \\        perithek claude -- "$@"
    \\    fi
    \\}
    \\
    \\opencode() {
    \\    if (( $# == 0 )); then
    \\        perithek opencode
    \\    else
    \\        perithek opencode -- "$@"
    \\    fi
    \\}
    \\
;

const golden_fish_wrappers =
    \\function claude
    \\    if test (count $argv) -eq 0
    \\        perithek claude
    \\    else
    \\        perithek claude -- $argv
    \\    end
    \\end
    \\
    \\function opencode
    \\    if test (count $argv) -eq 0
    \\        perithek opencode
    \\    else
    \\        perithek opencode -- $argv
    \\    end
    \\end
    \\
;

fn countOccurrences(haystack: []const u8, needle: []const u8) usize {
    if (needle.len == 0) return 0;
    var count: usize = 0;
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, haystack, pos, needle)) |idx| {
        count += 1;
        pos = idx + needle.len;
    }
    return count;
}

fn expectNoWrappers(script: []const u8) !void {
    try std.testing.expect(std.mem.indexOf(u8, script, "claude()") == null);
    try std.testing.expect(std.mem.indexOf(u8, script, "opencode()") == null);
    try std.testing.expect(std.mem.indexOf(u8, script, "claude ()") == null);
    try std.testing.expect(std.mem.indexOf(u8, script, "opencode ()") == null);
    try std.testing.expect(std.mem.indexOf(u8, script, "function claude") == null);
    try std.testing.expect(std.mem.indexOf(u8, script, "function opencode") == null);
}

fn findInPath(allocator: std.mem.Allocator, program: []const u8) ?[]u8 {
    var map = std.testing.environ.createMap(allocator) catch return null;
    defer map.deinit();
    const path_val = map.get("PATH") orelse "/usr/bin:/bin";
    var it = std.mem.splitScalar(u8, path_val, ':');
    while (it.next()) |dir| {
        if (dir.len == 0) continue;
        const candidate = std.fs.path.join(allocator, &.{ dir, program }) catch continue;
        const candidate_z = allocator.dupeSentinel(u8, candidate, 0) catch {
            allocator.free(candidate);
            continue;
        };
        defer allocator.free(candidate_z);
        if (std.c.access(candidate_z.ptr, std.c.X_OK) == 0) return candidate;
        allocator.free(candidate);
    }
    return null;
}

fn writeExecutableFile(dir: std.Io.Dir, sub_path: []const u8, data: []const u8) !void {
    try dir.writeFile(std.testing.io, .{ .sub_path = sub_path, .data = data });
    const path_z = try dir.realPathFileAlloc(std.testing.io, sub_path, std.testing.allocator);
    defer std.testing.allocator.free(path_z);
    if (std.c.chmod(path_z.ptr, 0o755) != 0) return error.ChmodFailed;
}

fn makeFakeLoggerScripts(allocator: std.mem.Allocator, tmp_dir: std.Io.Dir, bash_path: []const u8) !void {
    const names = [_][]const u8{ "perithek", "claude", "opencode" };
    for (names) |name| {
        const log_name = if (std.mem.eql(u8, name, "perithek")) "calls.log" else "direct.log";
        const script = try std.fmt.allocPrint(
            allocator,
            "#!{s}\n" ++
                "log={s}\n" ++
                "printf 'BEGIN %s\\n' '{s}' >> \"$log\"\n" ++
                "for a in \"$@\"; do printf 'ARG=%s\\n' \"$a\" >> \"$log\"; done\n" ++
                "printf 'END\\n' >> \"$log\"\n",
            .{ bash_path, log_name, name },
        );
        defer allocator.free(script);
        try writeExecutableFile(tmp_dir, name, script);
    }
}

const ShellRun = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,

    fn deinit(self: *ShellRun, allocator: std.mem.Allocator) void {
        allocator.free(self.stdout);
        allocator.free(self.stderr);
        self.* = undefined;
    }

    fn exitCode(self: ShellRun) ?u8 {
        return switch (self.term) {
            .exited => |code| code,
            else => null,
        };
    }
};

fn runShellStdin(
    allocator: std.mem.Allocator,
    shell_argv: []const []const u8,
    script: []const u8,
    cwd_dir: std.Io.Dir,
    env_map: ?*const std.process.Environ.Map,
) !ShellRun {
    const io = std.testing.io;
    var child = try std.process.spawn(io, .{
        .argv = shell_argv,
        .cwd = .{ .dir = cwd_dir },
        .stdin = .pipe,
        .stdout = .pipe,
        .stderr = .pipe,
        .environ_map = env_map,
    });
    defer child.kill(io);

    if (child.stdin) |stdin| {
        try stdin.writeStreamingAll(io, script);
        stdin.close(io);
        child.stdin = null;
    }

    var multi_buffer: std.Io.File.MultiReader.Buffer(2) = undefined;
    var multi_reader: std.Io.File.MultiReader = undefined;
    multi_reader.init(allocator, io, multi_buffer.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer multi_reader.deinit();

    while (true) {
        _ = multi_reader.fill(4096, .none) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (multi_reader.reader(0).bufferedLen() > 1024 * 1024 or
            multi_reader.reader(1).bufferedLen() > 1024 * 1024)
        {
            return error.TestOutputTooLarge;
        }
    }
    try multi_reader.checkAnyError();

    const term = try child.wait(io);
    const stdout = try multi_reader.toOwnedSlice(0);
    errdefer allocator.free(stdout);
    const stderr = try multi_reader.toOwnedSlice(1);
    return .{ .term = term, .stdout = stdout, .stderr = stderr };
}

fn readTmpFile(allocator: std.mem.Allocator, dir: std.Io.Dir, sub_path: []const u8) ![]u8 {
    return dir.readFileAlloc(std.testing.io, sub_path, allocator, .limited(1024 * 1024));
}

fn prependTmpToPathEnv(allocator: std.mem.Allocator, tmp_dir: std.Io.Dir) !std.process.Environ.Map {
    var map = try std.testing.environ.createMap(allocator);
    errdefer map.deinit();
    var real_buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp_dir.realPath(std.testing.io, &real_buf);
    const old_path = map.get("PATH") orelse "/usr/bin:/bin";
    const joined = try std.fmt.allocPrint(allocator, "{s}:{s}", .{ real_buf[0..n], old_path });
    defer allocator.free(joined);
    try map.put("PATH", joined);
    return map;
}

test "TRM-CLI-002.I1 parseShell accepts only literal bash zsh fish" {
    // @test(TRM-CLI-002.I1#911f0a8e)
    try std.testing.expectEqual(Shell.bash, parseShell("bash").?);
    try std.testing.expectEqual(Shell.zsh, parseShell("zsh").?);
    try std.testing.expectEqual(Shell.fish, parseShell("fish").?);

    const invalid = [_][]const u8{
        "",       "Bash",    "ZSH",        "Fish",     "sh",    "dash",
        "ksh",    "tcsh",    "powershell", "nu",       " bash", "bash ",
        "bash\n", "bash\t",  "bash\x00",   "bash\x1b", "-bash", "--no-wrappers",
        "ba",     "bashess", "fishy",      "zsh5",     "init",  "completion",
    };
    for (invalid) |value| {
        try std.testing.expect(parseShell(value) == null);
    }
}

test "TRM-CLI-002.I1 property: parseShell iff literal and never panics on adversarial bytes" {
    // @test(TRM-CLI-002.I1#911f0a8e)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const alphabet = "bashzfi BASHZFI-\n\t\x00\x1b_12";
            var buf: [16]u8 = undefined;
            const len = rng.intRangeAtMost(usize, 0, buf.len);
            for (0..len) |i| buf[i] = alphabet[rng.uintLessThan(usize, alphabet.len)];
            const sample = buf[0..len];
            const expected: ?Shell = if (std.mem.eql(u8, sample, "bash"))
                .bash
            else if (std.mem.eql(u8, sample, "zsh"))
                .zsh
            else if (std.mem.eql(u8, sample, "fish"))
                .fish
            else
                null;
            const actual = parseShell(sample);
            try std.testing.expectEqual(expected, actual);
            if (len > 0) {
                var prefixed: [20]u8 = undefined;
                prefixed[0] = '-';
                @memcpy(prefixed[1 .. len + 1], sample);
                try std.testing.expect(parseShell(prefixed[0 .. len + 1]) == null);
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TRM-CLI-002 golden completion templates exact bytes and no wrappers" {
    // @test(TRM-CLI-002.I4#5938d29e)
    // @integration(TRM-CLI-002.S2#7af00eca)
    try std.testing.expectEqualStrings(golden_bash_completion, completionScript(.bash));
    try std.testing.expectEqualStrings(golden_zsh_completion, completionScript(.zsh));
    try std.testing.expectEqualStrings(golden_fish_completion, completionScript(.fish));

    const scripts = [_][]const u8{
        completionScript(.bash),
        completionScript(.zsh),
        completionScript(.fish),
    };
    for (scripts) |script| {
        try expectNoWrappers(script);
        for ([_][]const u8{ "claude", "opencode", "init", "completion", "name", "help", "version", "bash", "zsh", "fish", "perithek" }) |needle| {
            try std.testing.expect(std.mem.indexOf(u8, script, needle) != null);
        }
        try std.testing.expect(std.mem.indexOfScalar(u8, script, 0) == null);
        try std.testing.expect(std.mem.endsWith(u8, script, "\n"));
        try std.testing.expect(std.mem.indexOf(u8, script, "sbx") == null);
        try std.testing.expect(std.mem.indexOf(u8, script, "tmux") == null);
        try std.testing.expect(std.mem.indexOf(u8, script, "{s}") == null);
        try std.testing.expect(std.mem.indexOf(u8, script, "{d}") == null);
    }
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "compgen -d") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "complete ") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "_directories") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "compdef _perithek perithek") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "complete -c perithek") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "'__fish_seen_subcommand_from claude opencode' -d 'Host folder'") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "--name") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "--help") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "--version") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "--name") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "--help") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "--version") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-l name") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-l help") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-l version") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-l no-wrappers") != null);
}

test "TRM-CLI-002.I2 init emits one wrapper per agent plus completion with exact array forwarding" {
    // @test(TRM-CLI-002.I2#7f451d8e)
    try std.testing.expectEqualStrings(golden_bash_wrappers ++ "\n" ++ golden_bash_completion, initScript(.bash, true));
    try std.testing.expectEqualStrings(golden_zsh_wrappers ++ "\n" ++ golden_zsh_completion, initScript(.zsh, true));
    try std.testing.expectEqualStrings(golden_fish_wrappers ++ "\n" ++ golden_fish_completion, initScript(.fish, true));

    const bash_init = initScript(.bash, true);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(bash_init, "claude()"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(bash_init, "opencode()"));
    try std.testing.expectEqual(@as(usize, 2), countOccurrences(bash_init, "-- \"$@\""));

    const zsh_init = initScript(.zsh, true);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(zsh_init, "claude()"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(zsh_init, "opencode()"));
    try std.testing.expectEqual(@as(usize, 2), countOccurrences(zsh_init, "-- \"$@\""));

    const fish_init = initScript(.fish, true);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(fish_init, "function claude\n"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(fish_init, "function opencode\n"));
    try std.testing.expectEqual(@as(usize, 2), countOccurrences(fish_init, "-- $argv\n"));
    try std.testing.expect(std.mem.indexOf(u8, fish_init, "\"$@\"") == null);

    for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
        const script = initScript(shell, true);
        try std.testing.expect(std.mem.indexOf(u8, script, "perithek claude\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, script, "perithek opencode\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, script, "command claude()") == null);
        try std.testing.expect(std.mem.indexOf(u8, script, "tmux") == null);
        try std.testing.expect(std.mem.indexOf(u8, script, "sbx") == null);
    }
}

test "TRM-CLI-002.I3 init --no-wrappers equals completion-only output" {
    // @test(TRM-CLI-002.I3#e74adfae)
    for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
        const no_wrap = initScript(shell, false);
        try std.testing.expectEqualStrings(completionScript(shell), no_wrap);
        try expectNoWrappers(no_wrap);
        try std.testing.expect(std.mem.indexOf(u8, no_wrap, "perithek") != null);
    }
    try std.testing.expect(initScript(.bash, true).len > initScript(.bash, false).len);
    try std.testing.expect(initScript(.zsh, true).len > initScript(.zsh, false).len);
    try std.testing.expect(initScript(.fish, true).len > initScript(.fish, false).len);
}

test "TRM-CLI-002.I5 scripts are static, deterministic, and have zero interpolation" {
    // @test(TRM-CLI-002.I5#bf3b51f8)
    for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
        const a = completionScript(shell);
        const b = completionScript(shell);
        try std.testing.expect(a.ptr == b.ptr);
        try std.testing.expectEqualStrings(a, b);
        const ia = initScript(shell, true);
        const ib = initScript(shell, true);
        try std.testing.expect(ia.ptr == ib.ptr);
        try std.testing.expectEqualStrings(ia, ib);
        try std.testing.expect(std.mem.indexOfScalar(u8, ia, 0) == null);
    }
}

test "TRM-CLI-002.S1 and I2 bash init wrappers forward after --, preserve words, and command bypasses" {
    // @integration(TRM-CLI-002.S1#57cb9725)
    // @test(TRM-CLI-002.I2#7f451d8e)
    const allocator = std.testing.allocator;
    const bash_path = findInPath(allocator, "bash") orelse return error.SkipZigTest;
    defer allocator.free(bash_path);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try makeFakeLoggerScripts(allocator, tmp.dir, bash_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "init.bash",
        .data = initScript(.bash, true),
    });

    var env_map = try prependTmpToPathEnv(allocator, tmp.dir);
    defer env_map.deinit();

    var script: std.ArrayList(u8) = .empty;
    defer script.deinit(allocator);
    try script.appendSlice(allocator,
        \\set -u
        \\source ./init.bash
        \\[[ "$(type -t claude)" == "function" ]] || { echo "claude wrapper missing" >&2; exit 11; }
        \\[[ "$(type -t opencode)" == "function" ]] || { echo "opencode wrapper missing" >&2; exit 12; }
        \\[[ "$(complete -p perithek)" == *_perithek_completions* ]] || { echo "completion missing" >&2; exit 13; }
        \\claude
        \\claude --resume --model "sonnet 4" '$(touch INJECTED_PWN)' '*' --flag=val
        \\command claude --version direct-arg
        \\perithek claude --name dev-box
        \\opencode
        \\opencode --model opus
        \\command opencode --help
        \\perithek opencode --name box2 -- --check
        \\
    );

    var run = try runShellStdin(allocator, &.{ bash_path, "--noprofile", "--norc" }, script.items, tmp.dir, &env_map);
    defer run.deinit(allocator);
    if (run.exitCode() != 0) {
        std.debug.print("bash stderr: {s}\n", .{run.stderr});
    }
    try std.testing.expectEqual(@as(?u8, 0), run.exitCode());

    const calls = try readTmpFile(allocator, tmp.dir, "calls.log");
    defer allocator.free(calls);
    const expected_calls =
        \\BEGIN perithek
        \\ARG=claude
        \\END
        \\BEGIN perithek
        \\ARG=claude
        \\ARG=--
        \\ARG=--resume
        \\ARG=--model
        \\ARG=sonnet 4
        \\ARG=$(touch INJECTED_PWN)
        \\ARG=*
        \\ARG=--flag=val
        \\END
        \\BEGIN perithek
        \\ARG=claude
        \\ARG=--name
        \\ARG=dev-box
        \\END
        \\BEGIN perithek
        \\ARG=opencode
        \\END
        \\BEGIN perithek
        \\ARG=opencode
        \\ARG=--
        \\ARG=--model
        \\ARG=opus
        \\END
        \\BEGIN perithek
        \\ARG=opencode
        \\ARG=--name
        \\ARG=box2
        \\ARG=--
        \\ARG=--check
        \\END
        \\
    ;
    try std.testing.expectEqualStrings(expected_calls, calls);

    const direct = try readTmpFile(allocator, tmp.dir, "direct.log");
    defer allocator.free(direct);
    const expected_direct =
        \\BEGIN claude
        \\ARG=--version
        \\ARG=direct-arg
        \\END
        \\BEGIN opencode
        \\ARG=--help
        \\END
        \\
    ;
    try std.testing.expectEqualStrings(expected_direct, direct);

    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "INJECTED_PWN", .{}));
}

test "TRM-CLI-002.I3 bash init --no-wrappers omits wrappers and keeps completion behavioral" {
    // @test(TRM-CLI-002.I3#e74adfae)
    const allocator = std.testing.allocator;
    const bash_path = findInPath(allocator, "bash") orelse return error.SkipZigTest;
    defer allocator.free(bash_path);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try makeFakeLoggerScripts(allocator, tmp.dir, bash_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "init.bash",
        .data = initScript(.bash, false),
    });

    var env_map = try prependTmpToPathEnv(allocator, tmp.dir);
    defer env_map.deinit();

    const script =
        \\set -u
        \\source ./init.bash
        \\[[ "$(type -t claude)" != "function" ]] || { echo "claude wrapper present" >&2; exit 21; }
        \\[[ "$(type -t opencode)" != "function" ]] || { echo "opencode wrapper present" >&2; exit 22; }
        \\[[ "$(complete -p perithek)" == *_perithek_completions* ]] || { echo "completion missing" >&2; exit 23; }
        \\claude --direct
        \\opencode --direct2
        \\
    ;
    var run = try runShellStdin(allocator, &.{ bash_path, "--noprofile", "--norc" }, script, tmp.dir, &env_map);
    defer run.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, 0), run.exitCode());

    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "calls.log", .{}));
    const direct = try readTmpFile(allocator, tmp.dir, "direct.log");
    defer allocator.free(direct);
    try std.testing.expectEqualStrings(
        "BEGIN claude\nARG=--direct\nEND\nBEGIN opencode\nARG=--direct2\nEND\n",
        direct,
    );
}

test "TRM-CLI-002.I4 bash completion resolves subcommands, flags, shells, and real directory paths" {
    // @test(TRM-CLI-002.I4#5938d29e)
    const allocator = std.testing.allocator;
    const bash_path = findInPath(allocator, "bash") orelse return error.SkipZigTest;
    defer allocator.free(bash_path);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "dir_alpha");
    try tmp.dir.createDirPath(std.testing.io, "dir_beta");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "regular_file.txt", .data = "not a directory" });

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "comp.bash",
        .data = completionScript(.bash),
    });
    const script =
        \\set -u
        \\source ./comp.bash
        \\COMP_WORDS=(perithek "")
        \\COMP_CWORD=1
        \\_perithek_completions
        \\printf 'TOP:%s\n' "${COMPREPLY[@]}"
        \\COMP_WORDS=(perithek completion "")
        \\COMP_CWORD=2
        \\COMPREPLY=()
        \\_perithek_completions
        \\printf 'SHELL:%s\n' "${COMPREPLY[@]}"
        \\COMP_WORDS=(perithek claude "")
        \\COMP_CWORD=2
        \\COMPREPLY=()
        \\_perithek_completions
        \\printf 'DIR:%s\n' "${COMPREPLY[@]}"
        \\
    ;
    var run = try runShellStdin(allocator, &.{ bash_path, "--noprofile", "--norc" }, script, tmp.dir, null);
    defer run.deinit(allocator);
    if (run.exitCode() != 0) std.debug.print("bash completion stderr: {s}\n", .{run.stderr});
    try std.testing.expectEqual(@as(?u8, 0), run.exitCode());

    for ([_][]const u8{ "TOP:claude", "TOP:opencode", "TOP:init", "TOP:completion", "TOP:--name", "TOP:--version" }) |needle| {
        try std.testing.expect(std.mem.indexOf(u8, run.stdout, needle) != null);
    }
    for ([_][]const u8{ "SHELL:bash", "SHELL:zsh", "SHELL:fish" }) |needle| {
        try std.testing.expect(std.mem.indexOf(u8, run.stdout, needle) != null);
    }
    try std.testing.expect(std.mem.indexOf(u8, run.stdout, "DIR:dir_alpha") != null);
    try std.testing.expect(std.mem.indexOf(u8, run.stdout, "DIR:dir_beta") != null);
    try std.testing.expect(std.mem.indexOf(u8, run.stdout, "DIR:regular_file.txt") == null);
}

test "TRM-CLI-002.S2 zsh completion syntax and function registration when zsh available" {
    // @integration(TRM-CLI-002.S2#7af00eca)
    const allocator = std.testing.allocator;
    const zsh_path = findInPath(allocator, "zsh") orelse return error.SkipZigTest;
    defer allocator.free(zsh_path);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "comp.zsh",
        .data = completionScript(.zsh),
    });
    const script =
        \\compdef() { printf 'COMPDEF:%s:%s\n' "$1" "$2"; }
        \\source ./comp.zsh
        \\typeset -f _perithek >/dev/null || { echo "missing _perithek" >&2; exit 31; }
        \\
    ;
    var run = try runShellStdin(allocator, &.{ zsh_path, "-f" }, script, tmp.dir, null);
    defer run.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, 0), run.exitCode());
    try std.testing.expect(std.mem.indexOf(u8, run.stdout, "COMPDEF:_perithek:perithek") != null);
}

test "TRM-CLI-002.S3 fish init emits valid wrappers and completions" {
    // @integration(TRM-CLI-002.S3#f343c4f5)
    // @test(TRM-CLI-002.I2#7f451d8e)
    // Non-skipping structural checks for fish even when fish is not installed.
    const fish_script = initScript(.fish, true);
    try std.testing.expectEqualStrings(golden_fish_wrappers ++ "\n" ++ golden_fish_completion, fish_script);
    try std.testing.expectEqual(@as(usize, 2), countOccurrences(fish_script, "function "));
    try std.testing.expect(std.mem.startsWith(u8, fish_script, "function claude\n"));
    try std.testing.expect(std.mem.indexOf(u8, fish_script, "if test (count $argv) -eq 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, fish_script, "perithek claude -- $argv\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, fish_script, "perithek opencode -- $argv\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, fish_script, "complete -c perithek") != null);
    // Every if inside each function plus the function itself closes with `end`.
    var line_it = std.mem.splitScalar(u8, fish_script, '\n');
    var end_lines: usize = 0;
    while (line_it.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (std.mem.eql(u8, trimmed, "end")) end_lines += 1;
    }
    try std.testing.expectEqual(@as(usize, 4), end_lines);

    const allocator = std.testing.allocator;
    const fish_path = findInPath(allocator, "fish") orelse return;
    defer allocator.free(fish_path);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const bash_path = findInPath(allocator, "bash") orelse return error.SkipZigTest;
    defer allocator.free(bash_path);
    try makeFakeLoggerScripts(allocator, tmp.dir, bash_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "init.fish",
        .data = fish_script,
    });
    var env_map = try prependTmpToPathEnv(allocator, tmp.dir);
    defer env_map.deinit();

    const inner =
        \\source ./init.fish
        \\type -q claude; or exit 41
        \\type -q opencode; or exit 42
        \\claude
        \\claude --resume "sonnet 4" '*'
        \\command claude --version
        \\perithek claude --name dev-box
        \\
    ;
    var run = try runShellStdin(allocator, &.{ fish_path, "--no-config" }, inner, tmp.dir, &env_map);
    defer run.deinit(allocator);
    if (run.exitCode() != 0) std.debug.print("fish stderr: {s}\n", .{run.stderr});
    try std.testing.expectEqual(@as(?u8, 0), run.exitCode());

    const calls = try readTmpFile(allocator, tmp.dir, "calls.log");
    defer allocator.free(calls);
    try std.testing.expectEqualStrings(
        "BEGIN perithek\nARG=claude\nEND\n" ++
            "BEGIN perithek\nARG=claude\nARG=--\nARG=--resume\nARG=sonnet 4\nARG=*\nEND\n" ++
            "BEGIN perithek\nARG=claude\nARG=--name\nARG=dev-box\nEND\n",
        calls,
    );
    const direct = try readTmpFile(allocator, tmp.dir, "direct.log");
    defer allocator.free(direct);
    try std.testing.expectEqualStrings("BEGIN claude\nARG=--version\nEND\n", direct);
}
