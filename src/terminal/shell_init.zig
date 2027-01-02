const std = @import("std");
const config = @import("config");

/// Default agent preset list rendered in static completion scripts and
/// replaced by configured agents in `initScriptAlloc`.
const default_agents_line = "claude opencode codex gemini copilot cursor-agent vibe pi aider amp cline goose crush droid qwen";

/// Supported host shells for init and completion subcommands (TRM-CLI-002.I1).
pub const Shell = enum {
    bash,
    zsh,
    fish,
};

/// Explicit error set for dynamic init script generation.
pub const InitError = error{
    OutOfMemory,
    InvalidAgentName,
    DuplicateAgentName,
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
    \\    local subcommands="run edit init completion upgrade"
    \\    local flags="--help -h --version"
    \\    local run_flags="--agent -a --name --help -h --version"
    \\    local upgrade_flags="--check --version --help -h"
    \\    local agents="claude opencode codex gemini copilot cursor-agent vibe pi aider amp cline goose crush droid qwen"
    \\    local shells="bash zsh fish"
    \\
    \\    if [[ "$prev" == "--name" ]]; then
    \\        return 0
    \\    fi
    \\    if [[ "$prev" == "--agent" || "$prev" == "-a" ]]; then
    \\        COMPREPLY=( $(compgen -W "$agents" -- "$cur") )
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
    \\        edit)
    \\            if [[ "$cur" == -* ]]; then
    \\                COMPREPLY=( $(compgen -W "$flags" -- "$cur") )
    \\            else
    \\                COMPREPLY=( $(compgen -f -- "$cur") )
    \\            fi
    \\            ;;
    \\        run)
    \\            if [[ "$cur" == -* ]]; then
    \\                COMPREPLY=( $(compgen -W "$run_flags" -- "$cur") )
    \\            else
    \\                COMPREPLY=( $(compgen -d -- "$cur") )
    \\            fi
    \\            ;;
    \\        upgrade)
    \\            if [[ "$cur" == -* ]]; then
    \\                COMPREPLY=( $(compgen -W "$upgrade_flags" -- "$cur") )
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
    \\    local -a subcommands shells flags run_flags agents
    \\    subcommands=(
    \\        'run:Run an agent in a sandbox'
    \\        'edit:Edit environment YAML file'
    \\        'init:Print shell init script'
    \\        'completion:Print shell completion script'
    \\        'upgrade:Upgrade perithek'
    \\    )
    \\    shells=(bash zsh fish)
    \\    flags=(--help -h --version)
    \\    run_flags=(--agent -a --name --help -h --version)
    \\    agents=(claude opencode codex gemini copilot cursor-agent vibe pi aider amp cline goose crush droid qwen)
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
    \\        edit)
    \\            _arguments '--help[print help]' '-h[print help]' '--version[print version]' '*:environment file:_files'
    \\            ;;
    \\        run)
    \\            _arguments \
    \\                "-a[agent to launch]:agent:($agents)" \
    \\                "--agent[agent to launch]:agent:($agents)" \
    \\                '--name[override sandbox name]:name:' \
    \\                '--help[print help]' '-h[print help]' '--version[print version]' \
    \\                '*:host folder:_directories'
    \\            ;;
    \\        upgrade)
    \\            _arguments \
    \\                '--check[check for updates without modifying the binary]' \
    \\                '--version[upgrade to a specific release tag]:tag:' \
    \\                '--help[print help]' '-h[print help]'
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
    \\complete -c perithek -f -n '__fish_use_subcommand' -a run -d 'Run an agent in a sandbox'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a edit -d 'Edit environment YAML file'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a init -d 'Print shell init script'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a completion -d 'Print shell completion script'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a upgrade -d 'Upgrade perithek'
    \\complete -c perithek -f -n '__fish_use_subcommand' -l help -s h -d 'Print help'
    \\complete -c perithek -f -n '__fish_use_subcommand' -l version -d 'Print version'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from init' -a 'bash zsh fish' -d 'Shell'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from init' -l no-wrappers -d 'Omit agent shell wrappers'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish' -d 'Shell'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from edit' -a '(__fish_complete_path)' -d 'environment file'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from edit' -l help -s h -d 'Print help'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from edit' -l version -d 'Print version'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from run' -l agent -s a -r -a 'claude opencode codex gemini copilot cursor-agent vibe pi aider amp cline goose crush droid qwen' -d 'Agent to launch'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from run' -l name -r -d 'Override sandbox name'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from run' -l help -s h -d 'Print help'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from run' -l version -d 'Print version'
    \\complete -c perithek -n '__fish_seen_subcommand_from run' -d 'Host folder'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from upgrade' -l check -d 'Check for updates'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from upgrade' -l version -r -d 'Upgrade to release tag'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from upgrade' -l help -s h -d 'Print help'
    \\
;

fn wrapperBlock(comptime shell: Shell, comptime agent: []const u8) []const u8 {
    return switch (shell) {
        .bash => std.fmt.comptimePrint(
            \\{s}() {{
            \\    if [ "$#" -eq 0 ]; then
            \\        perithek run --agent {s}
            \\    else
            \\        perithek run --agent {s} -- "$@"
            \\    fi
            \\}}
        , .{ agent, agent, agent }),
        .zsh => std.fmt.comptimePrint(
            \\{s}() {{
            \\    if (( $# == 0 )); then
            \\        perithek run --agent {s}
            \\    else
            \\        perithek run --agent {s} -- "$@"
            \\    fi
            \\}}
        , .{ agent, agent, agent }),
        .fish => std.fmt.comptimePrint(
            \\function {s}
            \\    if test (count $argv) -eq 0
            \\        perithek run --agent {s}
            \\    else
            \\        perithek run --agent {s} -- $argv
            \\    end
            \\end
        , .{ agent, agent, agent }),
    };
}

fn staticWrappers(comptime shell: Shell) []const u8 {
    return comptime blk: {
        var out: []const u8 = "";
        for (config.config.default_agents, 0..) |agent, i| {
            out = out ++ wrapperBlock(shell, agent) ++ "\n";
            if (i + 1 < config.config.default_agents.len) out = out ++ "\n";
        }
        if (config.config.default_agents.len > 0) out = out ++ "\n";
        break :blk out;
    };
}

const bash_wrappers_script = staticWrappers(.bash);
const zsh_wrappers_script = staticWrappers(.zsh);
const fish_wrappers_script = staticWrappers(.fish);

/// Parses a shell argument, accepting only the literal values bash, zsh, and fish.
/// @implements(TRM-CLI-002.I1#911f0a8e)
pub fn parseShell(value: []const u8) ?Shell {
    if (std.mem.eql(u8, value, "bash")) return .bash;
    if (std.mem.eql(u8, value, "zsh")) return .zsh;
    if (std.mem.eql(u8, value, "fish")) return .fish;
    return null;
}

/// Returns the static tab completion script only for `shell` (zero wrappers).
/// @implements(TRM-CLI-002.I4#892377dc)
/// @implements(TRM-CLI-002.I5#c54f2008)
pub fn completionScript(shell: Shell) []const u8 {
    return switch (shell) {
        .bash => bash_completion_script,
        .zsh => zsh_completion_script,
        .fish => fish_completion_script,
    };
}

/// Returns the static default shell init script for `shell`, with or without wrappers.
/// @implements(TRM-CLI-002#b656b37b)
/// @implements(TRM-CLI-002.I2#dd4c08e1)
/// @implements(TRM-CLI-002.I3#e74adfae)
/// @implements(TRM-CLI-002.I5#c54f2008)
pub fn initScript(shell: Shell, wrappers: bool) []const u8 {
    if (!wrappers) return completionScript(shell);
    return switch (shell) {
        .bash => bash_wrappers_script ++ bash_completion_script,
        .zsh => zsh_wrappers_script ++ zsh_completion_script,
        .fish => fish_wrappers_script ++ fish_completion_script,
    };
}

fn appendWrappers(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    shell: Shell,
    agents: []const []const u8,
) error{OutOfMemory}!void {
    for (agents, 0..) |agent, i| {
        const block = switch (shell) {
            .bash => std.fmt.allocPrint(
                allocator,
                \\{s}() {{
                \\    if [ "$#" -eq 0 ]; then
                \\        perithek run --agent {s}
                \\    else
                \\        perithek run --agent {s} -- "$@"
                \\    fi
                \\}}
            ,
                .{ agent, agent, agent },
            ),
            .zsh => std.fmt.allocPrint(
                allocator,
                \\{s}() {{
                \\    if (( $# == 0 )); then
                \\        perithek run --agent {s}
                \\    else
                \\        perithek run --agent {s} -- "$@"
                \\    fi
                \\}}
            ,
                .{ agent, agent, agent },
            ),
            .fish => std.fmt.allocPrint(
                allocator,
                \\function {s}
                \\    if test (count $argv) -eq 0
                \\        perithek run --agent {s}
                \\    else
                \\        perithek run --agent {s} -- $argv
                \\    end
                \\end
            ,
                .{ agent, agent, agent },
            ),
        } catch return error.OutOfMemory;
        defer allocator.free(block);
        out.appendSlice(allocator, block) catch return error.OutOfMemory;
        out.append(allocator, '\n') catch return error.OutOfMemory;
        if (i + 1 < agents.len) {
            out.append(allocator, '\n') catch return error.OutOfMemory;
        }
    }
    if (agents.len > 0) {
        out.append(allocator, '\n') catch return error.OutOfMemory;
    }
}

/// Generates a shell init script with wrappers for validated configured `agents`
/// plus the shell's static tab completion script. `wrappers == false` emits
/// completion only. Re-validates every agent name as defense-in-depth.
/// @implements(TRM-CLI-002#b656b37b)
/// @implements(TRM-CLI-002.I2#dd4c08e1)
/// @implements(TRM-CLI-002.I3#e74adfae)
/// @implements(TRM-CLI-002.I5#c54f2008)
pub fn initScriptAlloc(
    allocator: std.mem.Allocator,
    shell: Shell,
    wrappers: bool,
    agents: []const []const u8,
) InitError![]u8 {
    var seen_agents: std.StringHashMapUnmanaged(void) = .empty;
    defer seen_agents.deinit(allocator);
    for (agents) |agent| {
        if (!config.config.isValidShellWrapperAgent(agent)) return error.InvalidAgentName;
        if (seen_agents.contains(agent)) return error.DuplicateAgentName;
        seen_agents.put(allocator, agent, {}) catch return error.OutOfMemory;
    }
    if (!wrappers) {
        return allocator.dupe(u8, completionScript(shell)) catch return error.OutOfMemory;
    }

    var agents_line: std.ArrayList(u8) = .empty;
    defer agents_line.deinit(allocator);
    for (agents, 0..) |agent, i| {
        if (i > 0) agents_line.append(allocator, ' ') catch return error.OutOfMemory;
        agents_line.appendSlice(allocator, agent) catch return error.OutOfMemory;
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    appendWrappers(allocator, &out, shell, agents) catch return error.OutOfMemory;
    const completion = std.mem.replaceOwned(
        u8,
        allocator,
        completionScript(shell),
        default_agents_line,
        agents_line.items,
    ) catch return error.OutOfMemory;
    defer allocator.free(completion);
    out.appendSlice(allocator, completion) catch return error.OutOfMemory;
    return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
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
    \\    local subcommands="run edit init completion upgrade"
    \\    local flags="--help -h --version"
    \\    local run_flags="--agent -a --name --help -h --version"
    \\    local upgrade_flags="--check --version --help -h"
    \\    local agents="claude opencode codex gemini copilot cursor-agent vibe pi aider amp cline goose crush droid qwen"
    \\    local shells="bash zsh fish"
    \\
    \\    if [[ "$prev" == "--name" ]]; then
    \\        return 0
    \\    fi
    \\    if [[ "$prev" == "--agent" || "$prev" == "-a" ]]; then
    \\        COMPREPLY=( $(compgen -W "$agents" -- "$cur") )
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
    \\        edit)
    \\            if [[ "$cur" == -* ]]; then
    \\                COMPREPLY=( $(compgen -W "$flags" -- "$cur") )
    \\            else
    \\                COMPREPLY=( $(compgen -f -- "$cur") )
    \\            fi
    \\            ;;
    \\        run)
    \\            if [[ "$cur" == -* ]]; then
    \\                COMPREPLY=( $(compgen -W "$run_flags" -- "$cur") )
    \\            else
    \\                COMPREPLY=( $(compgen -d -- "$cur") )
    \\            fi
    \\            ;;
    \\        upgrade)
    \\            if [[ "$cur" == -* ]]; then
    \\                COMPREPLY=( $(compgen -W "$upgrade_flags" -- "$cur") )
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
    \\    local -a subcommands shells flags run_flags agents
    \\    subcommands=(
    \\        'run:Run an agent in a sandbox'
    \\        'edit:Edit environment YAML file'
    \\        'init:Print shell init script'
    \\        'completion:Print shell completion script'
    \\        'upgrade:Upgrade perithek'
    \\    )
    \\    shells=(bash zsh fish)
    \\    flags=(--help -h --version)
    \\    run_flags=(--agent -a --name --help -h --version)
    \\    agents=(claude opencode codex gemini copilot cursor-agent vibe pi aider amp cline goose crush droid qwen)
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
    \\        edit)
    \\            _arguments '--help[print help]' '-h[print help]' '--version[print version]' '*:environment file:_files'
    \\            ;;
    \\        run)
    \\            _arguments \
    \\                "-a[agent to launch]:agent:($agents)" \
    \\                "--agent[agent to launch]:agent:($agents)" \
    \\                '--name[override sandbox name]:name:' \
    \\                '--help[print help]' '-h[print help]' '--version[print version]' \
    \\                '*:host folder:_directories'
    \\            ;;
    \\        upgrade)
    \\            _arguments \
    \\                '--check[check for updates without modifying the binary]' \
    \\                '--version[upgrade to a specific release tag]:tag:' \
    \\                '--help[print help]' '-h[print help]'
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
    \\complete -c perithek -f -n '__fish_use_subcommand' -a run -d 'Run an agent in a sandbox'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a edit -d 'Edit environment YAML file'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a init -d 'Print shell init script'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a completion -d 'Print shell completion script'
    \\complete -c perithek -f -n '__fish_use_subcommand' -a upgrade -d 'Upgrade perithek'
    \\complete -c perithek -f -n '__fish_use_subcommand' -l help -s h -d 'Print help'
    \\complete -c perithek -f -n '__fish_use_subcommand' -l version -d 'Print version'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from init' -a 'bash zsh fish' -d 'Shell'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from init' -l no-wrappers -d 'Omit agent shell wrappers'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish' -d 'Shell'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from edit' -a '(__fish_complete_path)' -d 'environment file'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from edit' -l help -s h -d 'Print help'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from edit' -l version -d 'Print version'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from run' -l agent -s a -r -a 'claude opencode codex gemini copilot cursor-agent vibe pi aider amp cline goose crush droid qwen' -d 'Agent to launch'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from run' -l name -r -d 'Override sandbox name'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from run' -l help -s h -d 'Print help'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from run' -l version -d 'Print version'
    \\complete -c perithek -n '__fish_seen_subcommand_from run' -d 'Host folder'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from upgrade' -l check -d 'Check for updates'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from upgrade' -l version -r -d 'Upgrade to release tag'
    \\complete -c perithek -f -n '__fish_seen_subcommand_from upgrade' -l help -s h -d 'Print help'
    \\
;

const golden_wrapper_agents = [_][]const u8{
    "claude", "opencode", "codex", "gemini", "copilot", "cursor-agent",
    "vibe",   "pi",       "aider", "amp",    "cline",   "goose",
    "crush",  "droid",    "qwen",
};

fn goldenWrappers(comptime shell: Shell) []const u8 {
    return comptime blk: {
        var out: []const u8 = "";
        for (golden_wrapper_agents, 0..) |agent, i| {
            const block = switch (shell) {
                .bash => std.fmt.comptimePrint(
                    \\{s}() {{
                    \\    if [ "$#" -eq 0 ]; then
                    \\        perithek run --agent {s}
                    \\    else
                    \\        perithek run --agent {s} -- "$@"
                    \\    fi
                    \\}}
                , .{ agent, agent, agent }),
                .zsh => std.fmt.comptimePrint(
                    \\{s}() {{
                    \\    if (( $# == 0 )); then
                    \\        perithek run --agent {s}
                    \\    else
                    \\        perithek run --agent {s} -- "$@"
                    \\    fi
                    \\}}
                , .{ agent, agent, agent }),
                .fish => std.fmt.comptimePrint(
                    \\function {s}
                    \\    if test (count $argv) -eq 0
                    \\        perithek run --agent {s}
                    \\    else
                    \\        perithek run --agent {s} -- $argv
                    \\    end
                    \\end
                , .{ agent, agent, agent }),
            };
            out = out ++ block ++ "\n";
            if (i + 1 < golden_wrapper_agents.len) out = out ++ "\n";
        }
        if (golden_wrapper_agents.len > 0) out = out ++ "\n";
        break :blk out;
    };
}

const golden_bash_wrappers = goldenWrappers(.bash);
const golden_zsh_wrappers = goldenWrappers(.zsh);
const golden_fish_wrappers = goldenWrappers(.fish);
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
    // @test(TRM-CLI-002.I4#892377dc)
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
        for ([_][]const u8{ "run", "edit", "upgrade", "init", "completion", "claude", "opencode", "bash", "zsh", "fish", "perithek" }) |needle| {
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
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "'__fish_seen_subcommand_from run' -d 'Host folder'") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "--name") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "--agent") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "-a") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "--help") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "-h") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "--version") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "--name") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "--agent") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "-a") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "--help") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "-h") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "--version") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-l name") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-l agent -s a") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-l help -s h") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-l version") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-l no-wrappers") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-a upgrade") != null);
    for (scripts) |script| {
        try std.testing.expect(std.mem.indexOf(u8, script, "upgrade") != null);
    }
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "--check") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "--check") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.fish), "-l check") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.bash), "upgrade_flags") != null);
    try std.testing.expect(std.mem.indexOf(u8, completionScript(.zsh), "upgrade)") != null);
}

test "TRM-CLI-002.I2 init emits one wrapper per agent plus completion with exact array forwarding" {
    // @test(TRM-CLI-002.I2#dd4c08e1)
    try std.testing.expectEqualStrings(golden_bash_wrappers ++ golden_bash_completion, initScript(.bash, true));
    try std.testing.expectEqualStrings(golden_zsh_wrappers ++ golden_zsh_completion, initScript(.zsh, true));
    try std.testing.expectEqualStrings(golden_fish_wrappers ++ golden_fish_completion, initScript(.fish, true));

    const bash_init = initScript(.bash, true);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(bash_init, "claude()"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(bash_init, "opencode()"));
    try std.testing.expectEqual(golden_wrapper_agents.len, countOccurrences(bash_init, "-- \"$@\""));

    const zsh_init = initScript(.zsh, true);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(zsh_init, "claude()"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(zsh_init, "opencode()"));
    try std.testing.expectEqual(golden_wrapper_agents.len, countOccurrences(zsh_init, "-- \"$@\""));

    const fish_init = initScript(.fish, true);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(fish_init, "function claude\n"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(fish_init, "function opencode\n"));
    try std.testing.expectEqual(golden_wrapper_agents.len, countOccurrences(fish_init, "-- $argv\n"));
    try std.testing.expect(std.mem.indexOf(u8, fish_init, "\"$@\"") == null);

    for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
        const script = initScript(shell, true);
        try std.testing.expect(std.mem.indexOf(u8, script, "perithek run --agent claude\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, script, "perithek run --agent opencode\n") != null);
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
    // @test(TRM-CLI-002.I5#c54f2008)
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
    // @integration(TRM-CLI-002.S1#85c82d26)
    // @test(TRM-CLI-002.I2#dd4c08e1)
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
        \\perithek run --name dev-box --agent claude
        \\opencode
        \\opencode --model opus
        \\command opencode --help
        \\perithek run --agent opencode --name box2 -- --check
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
        \\ARG=run
        \\ARG=--agent
        \\ARG=claude
        \\END
        \\BEGIN perithek
        \\ARG=run
        \\ARG=--agent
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
        \\ARG=run
        \\ARG=--name
        \\ARG=dev-box
        \\ARG=--agent
        \\ARG=claude
        \\END
        \\BEGIN perithek
        \\ARG=run
        \\ARG=--agent
        \\ARG=opencode
        \\END
        \\BEGIN perithek
        \\ARG=run
        \\ARG=--agent
        \\ARG=opencode
        \\ARG=--
        \\ARG=--model
        \\ARG=opus
        \\END
        \\BEGIN perithek
        \\ARG=run
        \\ARG=--agent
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
    // @test(TRM-CLI-002.I4#892377dc)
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
        \\COMP_WORDS=(perithek run "")
        \\COMP_CWORD=2
        \\COMPREPLY=()
        \\_perithek_completions
        \\printf 'DIR:%s\n' "${COMPREPLY[@]}"
        \\COMP_WORDS=(perithek run "-")
        \\COMP_CWORD=2
        \\COMPREPLY=()
        \\_perithek_completions
        \\printf 'FLAG:%s\n' "${COMPREPLY[@]}"
        \\COMP_WORDS=(perithek run --agent "")
        \\COMP_CWORD=3
        \\COMPREPLY=()
        \\_perithek_completions
        \\printf 'AGENT:%s\n' "${COMPREPLY[@]}"
        \\COMP_WORDS=(perithek run -a "")
        \\COMP_CWORD=3
        \\COMPREPLY=()
        \\_perithek_completions
        \\printf 'SHORT_AGENT:%s\n' "${COMPREPLY[@]}"
        \\COMP_WORDS=(perithek upgrade "-")
        \\COMP_CWORD=2
        \\COMPREPLY=()
        \\_perithek_completions
        \\printf 'UPGRADE_FLAG:%s\n' "${COMPREPLY[@]}"
        \\
    ;
    var run = try runShellStdin(allocator, &.{ bash_path, "--noprofile", "--norc" }, script, tmp.dir, null);
    defer run.deinit(allocator);
    if (run.exitCode() != 0) std.debug.print("bash completion stderr: {s}\n", .{run.stderr});
    try std.testing.expectEqual(@as(?u8, 0), run.exitCode());

    for ([_][]const u8{ "TOP:run", "TOP:edit", "TOP:upgrade", "TOP:init", "TOP:completion", "TOP:--help", "TOP:-h", "TOP:--version" }) |needle| {
        try std.testing.expect(std.mem.indexOf(u8, run.stdout, needle) != null);
    }
    for ([_][]const u8{ "UPGRADE_FLAG:--check", "UPGRADE_FLAG:--version", "UPGRADE_FLAG:--help", "UPGRADE_FLAG:-h" }) |needle| {
        try std.testing.expect(std.mem.indexOf(u8, run.stdout, needle) != null);
    }
    try std.testing.expect(std.mem.indexOf(u8, run.stdout, "TOP:claude") == null);
    try std.testing.expect(std.mem.indexOf(u8, run.stdout, "TOP:opencode") == null);
    for ([_][]const u8{ "SHELL:bash", "SHELL:zsh", "SHELL:fish" }) |needle| {
        try std.testing.expect(std.mem.indexOf(u8, run.stdout, needle) != null);
    }
    for ([_][]const u8{ "FLAG:--agent", "FLAG:-a", "FLAG:--name", "FLAG:--help", "FLAG:--version" }) |needle| {
        try std.testing.expect(std.mem.indexOf(u8, run.stdout, needle) != null);
    }
    for ([_][]const u8{ "AGENT:claude", "AGENT:opencode", "SHORT_AGENT:claude", "SHORT_AGENT:opencode" }) |needle| {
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
    // @test(TRM-CLI-002.I2#dd4c08e1)
    // Non-skipping structural checks for fish even when fish is not installed.
    const fish_script = initScript(.fish, true);
    try std.testing.expectEqualStrings(golden_fish_wrappers ++ golden_fish_completion, fish_script);
    try std.testing.expectEqual(golden_wrapper_agents.len, countOccurrences(fish_script, "function "));
    try std.testing.expect(std.mem.startsWith(u8, fish_script, "function claude\n"));
    try std.testing.expect(std.mem.indexOf(u8, fish_script, "if test (count $argv) -eq 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, fish_script, "perithek run --agent claude -- $argv\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, fish_script, "perithek run --agent opencode -- $argv\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, fish_script, "complete -c perithek") != null);
    // Every if inside each function plus the function itself closes with `end`.
    var line_it = std.mem.splitScalar(u8, fish_script, '\n');
    var end_lines: usize = 0;
    while (line_it.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (std.mem.eql(u8, trimmed, "end")) end_lines += 1;
    }
    try std.testing.expectEqual(golden_wrapper_agents.len * 2, end_lines);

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
        \\perithek run --agent claude --name dev-box
        \\
    ;
    var run = try runShellStdin(allocator, &.{ fish_path, "--no-config" }, inner, tmp.dir, &env_map);
    defer run.deinit(allocator);
    if (run.exitCode() != 0) std.debug.print("fish stderr: {s}\n", .{run.stderr});
    try std.testing.expectEqual(@as(?u8, 0), run.exitCode());

    const calls = try readTmpFile(allocator, tmp.dir, "calls.log");
    defer allocator.free(calls);
    try std.testing.expectEqualStrings(
        "BEGIN perithek\nARG=run\nARG=--agent\nARG=claude\nEND\n" ++
            "BEGIN perithek\nARG=run\nARG=--agent\nARG=claude\nARG=--\nARG=--resume\nARG=sonnet 4\nARG=*\nEND\n" ++
            "BEGIN perithek\nARG=run\nARG=--agent\nARG=claude\nARG=--name\nARG=dev-box\nEND\n",
        calls,
    );
    const direct = try readTmpFile(allocator, tmp.dir, "direct.log");
    defer allocator.free(direct);
    try std.testing.expectEqualStrings("BEGIN claude\nARG=--version\nEND\n", direct);
}

test "TRM-CLI-002.I2 initScriptAlloc emits dynamic wrappers for custom configured agents" {
    // @test(TRM-CLI-002.I2#dd4c08e1)
    // @test(TRM-CLI-002.I5#c54f2008)
    const allocator = std.testing.allocator;
    const agents = [_][]const u8{ "vibe", "pi" };

    for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
        const script = try initScriptAlloc(allocator, shell, true, &agents);
        defer allocator.free(script);
        try std.testing.expect(std.mem.indexOfScalar(u8, script, 0) == null);

        switch (shell) {
            .bash, .zsh => {
                try std.testing.expectEqual(@as(usize, 1), countOccurrences(script, "vibe()"));
                try std.testing.expectEqual(@as(usize, 1), countOccurrences(script, "pi()"));
                try std.testing.expect(std.mem.indexOf(u8, script, "claude()") == null);
                try std.testing.expect(std.mem.indexOf(u8, script, "opencode()") == null);
                try std.testing.expect(std.mem.indexOf(u8, script, "perithek run --agent vibe\n") != null);
                try std.testing.expect(std.mem.indexOf(u8, script, "perithek run --agent vibe -- \"$@\"\n") != null);
                try std.testing.expect(std.mem.indexOf(u8, script, "perithek run --agent pi -- \"$@\"\n") != null);
                try std.testing.expectEqual(@as(usize, 2), countOccurrences(script, "-- \"$@\""));
            },
            .fish => {
                try std.testing.expectEqual(@as(usize, 1), countOccurrences(script, "function vibe\n"));
                try std.testing.expectEqual(@as(usize, 1), countOccurrences(script, "function pi\n"));
                try std.testing.expect(std.mem.indexOf(u8, script, "function claude\n") == null);
                try std.testing.expect(std.mem.indexOf(u8, script, "function opencode\n") == null);
                try std.testing.expect(std.mem.indexOf(u8, script, "perithek run --agent vibe\n") != null);
                try std.testing.expect(std.mem.indexOf(u8, script, "perithek run --agent vibe -- $argv\n") != null);
                try std.testing.expect(std.mem.indexOf(u8, script, "perithek run --agent pi -- $argv\n") != null);
            },
        }
        // Completion portion carries configured agent names instead of defaults.
        try std.testing.expect(std.mem.indexOf(u8, script, "vibe pi") != null);
        try std.testing.expect(std.mem.indexOf(u8, script, "claude opencode") == null);
        // Completion-only part remains present.
        try std.testing.expect(std.mem.indexOf(u8, script, "perithek") != null);
    }

    // Empty agent list emits completion only (no wrappers) and valid empty agent slot.
    for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
        const script = try initScriptAlloc(allocator, shell, true, &.{});
        defer allocator.free(script);
        try expectNoWrappers(script);
        try std.testing.expect(std.mem.indexOf(u8, script, "perithek") != null);
        if (shell == .bash) {
            try std.testing.expect(std.mem.indexOf(u8, script, "local agents=\"\"") != null);
        }
    }

    // wrappers=false emits static completion only.
    for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
        const script = try initScriptAlloc(allocator, shell, false, &agents);
        defer allocator.free(script);
        try std.testing.expectEqualStrings(completionScript(shell), script);
    }
}

test "TRM-CLI-002.I2 initScriptAlloc rejects invalid agent names defense-in-depth" {
    // @test(TRM-CLI-002.I2#dd4c08e1)
    // @test(TRM-CLI-002.I5#c54f2008)
    const allocator = std.testing.allocator;
    const bad = [_][]const u8{
        "perithek",  "Perithek", "if",     "then",    "1agent",   "bad name",
        "claude;id", "a/b",      "quote'", "dollar$", "dot.name", "",
    };
    for (bad) |name| {
        const agents = [_][]const u8{name};
        for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
            try std.testing.expectError(
                error.InvalidAgentName,
                initScriptAlloc(allocator, shell, true, &agents),
            );
        }
    }
    var long_name: [64]u8 = @splat('x');
    const long_agents = [_][]const u8{long_name[0..]};
    try std.testing.expectError(error.InvalidAgentName, initScriptAlloc(allocator, .bash, true, &long_agents));
    // Mixed valid+invalid list fails before emitting anything.
    const mixed = [_][]const u8{ "vibe", "bad name" };
    try std.testing.expectError(error.InvalidAgentName, initScriptAlloc(allocator, .bash, true, &mixed));
}

test "TRM-CLI-002.I2 initScriptAlloc rejects zsh and fish reserved keywords" {
    // @test(TRM-CLI-002.I2#dd4c08e1)
    const allocator = std.testing.allocator;
    const keywords = [_][]const u8{
        "repeat", "foreach", "nocorrect", "argparse", "read", "status", "string",
    };
    for (keywords) |name| {
        const agents = [_][]const u8{name};
        for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
            try std.testing.expectError(
                error.InvalidAgentName,
                initScriptAlloc(allocator, shell, true, &agents),
            );
        }
    }
}

test "TRM-CLI-002.I2 initScriptAlloc rejects duplicate agent names defense-in-depth" {
    // @test(TRM-CLI-002.I2#dd4c08e1)
    const allocator = std.testing.allocator;
    const duplicate_sets = [_][]const []const u8{
        &.{ "claude", "claude" },
        &.{ "vibe", "pi", "vibe" },
        &.{ "claude", "opencode", "claude" },
    };
    for (duplicate_sets) |agents| {
        for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
            try std.testing.expectError(
                error.DuplicateAgentName,
                initScriptAlloc(allocator, shell, true, agents),
            );
            try std.testing.expectError(
                error.DuplicateAgentName,
                initScriptAlloc(allocator, shell, false, agents),
            );
        }
    }
}

test "TRM-CLI-002.I2 initScriptAlloc OOM cleans up on all allocation failures" {
    // @test(TRM-CLI-002.I5#c54f2008)
    const agents = [_][]const u8{ "claude", "vibe", "pi" };
    const Runner = struct {
        fn run(allocator: std.mem.Allocator, shell: Shell, list: []const []const u8) !void {
            const script = try initScriptAlloc(allocator, shell, true, list);
            allocator.free(script);
        }
    };
    for ([_]Shell{ .bash, .zsh, .fish }) |shell| {
        try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{ shell, &agents });
    }
}

test "TRM-CLI-002.I2 shell syntax check: bash -n and fish -n accept dynamic scripts" {
    // @test(TRM-CLI-002.I2#dd4c08e1)
    const allocator = std.testing.allocator;
    const agents = [_][]const u8{ "claude", "vibe", "pi" };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const bash_script = try initScriptAlloc(allocator, .bash, true, &agents);
    defer allocator.free(bash_script);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "init.bash", .data = bash_script });
    if (findInPath(allocator, "bash")) |bash_path| {
        defer allocator.free(bash_path);
        var run = try runShellStdin(allocator, &.{ bash_path, "--noprofile", "--norc", "-n", "init.bash" }, "", tmp.dir, null);
        defer run.deinit(allocator);
        try std.testing.expectEqual(@as(?u8, 0), run.exitCode());
    }

    const fish_script = try initScriptAlloc(allocator, .fish, true, &agents);
    defer allocator.free(fish_script);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "init.fish", .data = fish_script });
    if (findInPath(allocator, "fish")) |fish_path| {
        defer allocator.free(fish_path);
        var run = try runShellStdin(allocator, &.{ fish_path, "--no-config", "-n", "init.fish" }, "", tmp.dir, null);
        defer run.deinit(allocator);
        if (run.exitCode() != 0) std.debug.print("fish -n stderr: {s}\n", .{run.stderr});
        try std.testing.expectEqual(@as(?u8, 0), run.exitCode());
    }

    const zsh_script = try initScriptAlloc(allocator, .zsh, true, &agents);
    defer allocator.free(zsh_script);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "init.zsh", .data = zsh_script });
    if (findInPath(allocator, "zsh")) |zsh_path| {
        defer allocator.free(zsh_path);
        var run = try runShellStdin(allocator, &.{ zsh_path, "-f", "-n", "init.zsh" }, "", tmp.dir, null);
        defer run.deinit(allocator);
        if (run.exitCode() != 0) std.debug.print("zsh -n stderr: {s}\n", .{run.stderr});
        try std.testing.expectEqual(@as(?u8, 0), run.exitCode());
    }
}

test "REVIEW-BUG terminal static initScript wrappers omit expanded default agent presets" {
    const script = initScript(.bash, true);
    try std.testing.expect(std.mem.indexOf(u8, script, "codex()") != null);
    try std.testing.expect(std.mem.indexOf(u8, script, "cursor-agent()") != null);
}
