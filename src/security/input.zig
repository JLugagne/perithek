const std = @import("std");

/// @implements(SEC-INP-001.E1#628b3324)
pub const ValidationError = error{
    Empty,
    InitialHyphen,
    ControlCharacter,
    Whitespace,
    InvalidHostname,
    InvalidServiceName,
    InvalidSandboxName,
    InvalidHostPath,
    InvalidExecutable,
    InvalidTargetPath,
    InvalidDaemonIdentifier,
    InvalidSkillName,
    InvalidSkillRepo,
    ShellWrapperForbidden,
};

fn checkCommon(value: []const u8) ValidationError!void {
    if (value.len == 0) return error.Empty;
    if (value[0] == '-') return error.InitialHyphen;

    var i: usize = 0;
    while (i < value.len) {
        const b = value[i];
        if (b == ' ' or b == '\t' or b == '\n' or b == '\r' or b == 0x0B or b == 0x0C) {
            return error.Whitespace;
        }
        if (b < 0x80) {
            if (b < 0x20 or b == 0x7F) return error.ControlCharacter;
            i += 1;
            continue;
        }
        const seq_len = std.unicode.utf8ByteSequenceLength(b) catch {
            i += 1;
            continue;
        };
        if (i + seq_len > value.len) {
            i += 1;
            continue;
        }
        const cp = std.unicode.utf8Decode(value[i .. i + seq_len]) catch {
            i += 1;
            continue;
        };
        if (cp >= 0x80 and cp <= 0x9F) return error.ControlCharacter;
        i += seq_len;
    }
}

fn hasC1ControlOrRawC1(value: []const u8) bool {
    var i: usize = 0;
    while (i < value.len) {
        const b = value[i];
        if (b < 0x80) {
            i += 1;
            continue;
        }
        const seq_len = std.unicode.utf8ByteSequenceLength(b) catch {
            if (b >= 0x80 and b <= 0x9F) return true;
            i += 1;
            continue;
        };
        if (i + seq_len > value.len) {
            if (b >= 0x80 and b <= 0x9F) return true;
            i += 1;
            continue;
        }
        const cp = std.unicode.utf8Decode(value[i .. i + seq_len]) catch {
            if (b >= 0x80 and b <= 0x9F) return true;
            i += 1;
            continue;
        };
        if (cp >= 0x80 and cp <= 0x9F) return true;
        i += seq_len;
    }
    return false;
}

fn scanPathControls(value: []const u8) ValidationError!void {
    if (value.len == 0) return error.Empty;
    if (value[0] == '-') return error.InitialHyphen;
    var i: usize = 0;
    while (i < value.len) {
        const b = value[i];
        if (b < 0x20 or b == 0x7F) return error.ControlCharacter;
        if (b >= 0x80) {
            if (hasC1ControlOrRawC1(value[i..])) return error.ControlCharacter;
            break;
        }
        i += 1;
    }
}

fn parsePortDigits(port: []const u8) ValidationError!void {
    if (port.len == 0) return error.InvalidHostname;
    for (port) |c| {
        if (!std.ascii.isDigit(c)) return error.InvalidHostname;
    }
    const n = std.fmt.parseInt(u16, port, 10) catch return error.InvalidHostname;
    if (n == 0) return error.InvalidHostname;
}

fn isValidIpv4(s: []const u8) bool {
    if (s.len == 0) return false;
    var parts: usize = 0;
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |part| {
        if (part.len == 0 or part.len > 3) return false;
        if (part.len > 1 and part[0] == '0') return false;
        for (part) |c| {
            if (!std.ascii.isDigit(c)) return false;
        }
        _ = std.fmt.parseInt(u8, part, 10) catch return false;
        parts += 1;
    }
    return parts == 4;
}

fn isValidIpv6(s: []const u8) bool {
    if (s.len == 0) return false;
    if (std.mem.indexOfScalar(u8, s, '%') != null) return false;
    _ = std.Io.net.IpAddress.parseIp6(s, 0) catch return false;
    return true;
}

fn isAllAsciiDigits(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return false;
    }
    return true;
}

fn containsUtf8C1(s: []const u8) bool {
    var i: usize = 0;
    while (i + 1 < s.len) : (i += 1) {
        if (s[i] == 0xC2 and s[i + 1] >= 0x80 and s[i + 1] <= 0x9F) return true;
    }
    return false;
}

fn isValidDomainLabel(label: []const u8) bool {
    if (label.len == 0) return false;
    if (label[0] == '-' or label[label.len - 1] == '-') return false;

    var i: usize = 0;
    while (i < label.len) {
        const c = label[i];
        if (std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '*' or c == '?') {
            i += 1;
            continue;
        }
        if (c == '[') {
            const close_rel = std.mem.indexOfScalar(u8, label[i + 1 ..], ']') orelse return false;
            const content = label[i + 1 .. i + 1 + close_rel];
            if (content.len == 0) return false;
            if (content[0] == '!' and content.len == 1) return false;
            if (std.mem.indexOfAny(u8, content, "[\\]") != null) return false;
            for (content) |ch| {
                if (ch < 0x21 or ch > 0x7E) return false;
            }
            i = i + 1 + close_rel + 1;
            continue;
        }
        return false;
    }
    return true;
}

fn isValidDomainPattern(host: []const u8) bool {
    if (host.len == 0) return false;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |label| {
        if (!isValidDomainLabel(label)) return false;
        count += 1;
    }
    return count > 0;
}

/// @implements(SEC-INP-001#30d3f993)
/// @implements(SEC-INP-001.I1#9f462d61)
/// @implements(SEC-INP-001.I3#6d201aba)
/// @implements(SEC-INP-001.S1#7234f6f0)
/// @implements(SEC-INP-001.S2#219b51fb)
pub fn validateHostname(value: []const u8) ValidationError!void {
    try checkCommon(value);

    if (std.mem.indexOfAny(u8, value, ",\\") != null) return error.InvalidHostname;
    for (value) |b| {
        if (b < 0x21 or b > 0x7E) return error.InvalidHostname;
    }
    if (std.mem.eql(u8, value, "*")) return error.InvalidHostname;

    // CIDR prefix: IPv4 (/0..32) or IPv6 (/0..128), no port suffix.
    if (std.mem.indexOfScalar(u8, value, '/')) |slash| {
        if (std.mem.indexOfScalar(u8, value[slash + 1 ..], '/') != null) return error.InvalidHostname;
        const addr = value[0..slash];
        const prefix = value[slash + 1 ..];
        if (prefix.len == 0) return error.InvalidHostname;
        for (prefix) |c| {
            if (!std.ascii.isDigit(c)) return error.InvalidHostname;
        }
        const bits = std.fmt.parseInt(u16, prefix, 10) catch return error.InvalidHostname;
        if (addr.len == 0) return error.InvalidHostname;

        if (addr[0] == '[') return error.InvalidHostname;
        if (std.mem.indexOfScalar(u8, addr, ':') != null) {
            if (!isValidIpv6(addr)) return error.InvalidHostname;
            if (bits > 128) return error.InvalidHostname;
            return;
        }
        if (!isValidIpv4(addr)) return error.InvalidHostname;
        if (bits > 32) return error.InvalidHostname;
        return;
    }

    // Bracketed IPv6 literal with mandatory port: [addr]:port. Bracketed
    // sbx character classes such as [a-z]:443 fall through to domain parsing.
    if (value[0] == '[') {
        if (std.mem.indexOfScalar(u8, value, ']')) |close| {
            if (close + 1 < value.len and value[close + 1] == ':') {
                const inner = value[1..close];
                if (std.mem.indexOfScalar(u8, inner, ':') != null) {
                    if (!isValidIpv6(inner)) return error.InvalidHostname;
                    try parsePortDigits(value[close + 2 ..]);
                    return;
                }
            }
        }
    }

    // Optional :port suffix. More than one colon is a bare IPv6 address.
    var host = value;
    if (std.mem.lastIndexOfScalar(u8, value, ':')) |colon| {
        if (std.mem.indexOfScalar(u8, value[0..colon], ':') != null) return error.InvalidHostname;
        host = value[0..colon];
        try parsePortDigits(value[colon + 1 ..]);
    }
    if (host.len == 0) return error.InvalidHostname;
    if (std.mem.eql(u8, host, "*")) return error.InvalidHostname;
    if (isValidIpv4(host)) return;
    if (isAllAsciiDigits(host)) return error.InvalidHostname;
    var labels = std.mem.splitScalar(u8, host, '.');
    var numeric_labels: usize = 0;
    var label_count: usize = 0;
    while (labels.next()) |label| {
        label_count += 1;
        if (isAllAsciiDigits(label)) numeric_labels += 1;
    }
    if (label_count > 1 and numeric_labels == label_count) return error.InvalidHostname;
    if (!isValidDomainPattern(host)) return error.InvalidHostname;
}

/// @implements(SEC-INP-001.I1#9f462d61)
/// @implements(SEC-INP-001.I4#af463fd3)
pub fn validateServiceName(value: []const u8) ValidationError!void {
    try checkCommon(value);
    for (value) |c| {
        if (std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '-' or c == '_') continue;
        return error.InvalidServiceName;
    }
}

/// @implements(SEC-INP-001.I1#9f462d61)
pub fn validateSandboxName(value: []const u8) ValidationError!void {
    try checkCommon(value);
    for (value) |c| {
        if (c < 0x21 or c > 0x7E) return error.InvalidSandboxName;
        if (std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.') continue;
        return error.InvalidSandboxName;
    }
}

/// @implements(SEC-INP-001.I5#b3a602aa)
pub fn validateHostPath(value: []const u8) ValidationError!void {
    try scanPathControls(value);
}

/// @implements(SEC-INP-001.I5#b3a602aa)
pub fn validateCliFolderMountHostPath(value: []const u8) ValidationError!void {
    try scanPathControls(value);
    if (std.mem.indexOfScalar(u8, value, ':') != null) return error.InvalidHostPath;
}

/// @implements(SEC-INP-001.I2#ab91e2ed)
/// @implements(SEC-INP-001.I5#b3a602aa)
pub fn validateExecutable(value: []const u8) ValidationError!void {
    try scanPathControls(value);
    if (invokeProgramIsShell(value)) return error.ShellWrapperForbidden;
}

/// @implements(SEC-INP-001.I6#77e9aaee)
/// @implements(SEC-INP-001.S3#908c0c78)
pub fn validateContainerTargetPath(value: []const u8) ValidationError!void {
    if (value.len == 0) return error.Empty;
    if (value[0] == '-') return error.InitialHyphen;
    if (value[0] != '/') return error.InvalidTargetPath;
    try scanPathControls(value);
    if (std.mem.indexOfScalar(u8, value, ':') != null) return error.InvalidTargetPath;

    var it = std.mem.splitScalar(u8, value, '/');
    while (it.next()) |segment| {
        if (std.mem.eql(u8, segment, "..")) return error.InvalidTargetPath;
    }
}

/// @implements(SEC-INP-001.I7#22997d4f)
pub fn validateDaemonIdentifier(value: []const u8) ValidationError!void {
    if (value.len == 0) return error.Empty;
    if (value[0] == '-') return error.InitialHyphen;
    if (containsUtf8C1(value)) return error.ControlCharacter;
    for (value) |c| {
        if (c == ' ' or c == '\t' or c == '\n' or c == '\r' or c == 0x0B or c == 0x0C) {
            return error.Whitespace;
        }
        if (c < 0x21 or c == 0x7F) return error.ControlCharacter;
        if (c > 0x7E) return error.InvalidDaemonIdentifier;
    }
}

/// @implements(SEC-INP-001.I7#22997d4f)
pub fn validateApprovalId(value: []const u8) ValidationError!void {
    return validateDaemonIdentifier(value);
}

/// @implements(SEC-INP-001.I7#22997d4f)
pub fn validateOptionId(value: []const u8) ValidationError!void {
    return validateDaemonIdentifier(value);
}

/// @implements(SEC-INP-001.I7#22997d4f)
pub fn validatePolicyRuleId(value: []const u8) ValidationError!void {
    return validateDaemonIdentifier(value);
}

fn isSkillRepoShorthand(value: []const u8) bool {
    if (std.mem.indexOfScalar(u8, value, ':') != null) return false;
    var slash: ?usize = null;
    for (value, 0..) |ch, i| {
        if (ch == '/') {
            if (slash != null) return false;
            slash = i;
            continue;
        }
        if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.') continue;
        return false;
    }
    const sep = slash orelse return false;
    const owner = value[0..sep];
    const repo = value[sep + 1 ..];
    if (owner.len == 0 or repo.len == 0) return false;
    if (std.mem.eql(u8, owner, ".") or std.mem.eql(u8, owner, "..")) return false;
    if (std.mem.eql(u8, repo, ".") or std.mem.eql(u8, repo, "..")) return false;
    if (std.mem.indexOf(u8, owner, "..") != null or std.mem.indexOf(u8, repo, "..") != null) return false;
    if (owner[0] == '-' or repo[0] == '-') return false;
    return true;
}

const HostPort = struct {
    host: []const u8,
};

fn parseRepoPort(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return false;
    }
    const port = std.fmt.parseInt(u16, text, 10) catch return false;
    return port >= 1;
}

fn splitRepoHostPort(authority: []const u8) ?HostPort {
    if (authority.len == 0) return null;
    if (std.mem.indexOfScalar(u8, authority, ':')) |colon| {
        if (std.mem.indexOfScalar(u8, authority[colon + 1 ..], ':') != null) return null;
        const host = authority[0..colon];
        const port = authority[colon + 1 ..];
        if (!parseRepoPort(port)) return null;
        return .{ .host = host };
    }
    return .{ .host = authority };
}

fn isValidRepoHost(host: []const u8) bool {
    if (host.len == 0) return false;
    var labels = std.mem.splitScalar(u8, host, '.');
    while (labels.next()) |label| {
        if (label.len == 0) return false;
        if (label[0] == '-' or label[label.len - 1] == '-') return false;
        for (label) |ch| {
            if (std.ascii.isAlphanumeric(ch) or ch == '-') continue;
            return false;
        }
    }
    return true;
}

fn isValidSshUser(user: []const u8) bool {
    if (user.len == 0 or user.len > 64) return false;
    if (user[0] == '-') return false;
    if (std.mem.indexOf(u8, user, "..") != null) return false;
    for (user) |ch| {
        if (std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '_' or ch == '-') continue;
        return false;
    }
    return true;
}

fn hasTraversalSegment(path: []const u8) bool {
    var segments = std.mem.splitAny(u8, path, "/\\");
    while (segments.next()) |segment| {
        if (std.mem.eql(u8, segment, "..") or std.mem.eql(u8, segment, ".")) return true;
    }
    return false;
}

fn isHttpsGitUrl(value: []const u8) bool {
    const prefix = "https://";
    if (!std.mem.startsWith(u8, value, prefix)) return false;
    const rest = value[prefix.len..];
    if (rest.len == 0) return false;
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return false;
    const authority = rest[0..slash];
    const path = rest[slash + 1 ..];
    if (authority.len == 0 or path.len == 0) return false;
    const hp = splitRepoHostPort(authority) orelse return false;
    if (!isValidRepoHost(hp.host)) return false;
    if (hasTraversalSegment(path)) return false;
    return true;
}

fn isSshGitUrl(value: []const u8) bool {
    if (std.mem.startsWith(u8, value, "ssh://")) {
        const rest = value["ssh://".len..];
        if (rest.len == 0) return false;
        const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return false;
        const raw_authority = rest[0..slash];
        const path = rest[slash + 1 ..];
        if (raw_authority.len == 0 or path.len == 0) return false;
        if (path[0] == '-') return false;
        if (hasTraversalSegment(path)) return false;

        var authority = raw_authority;
        if (std.mem.indexOfScalar(u8, authority, '@')) |at| {
            if (std.mem.indexOfScalar(u8, authority[at + 1 ..], '@') != null) return false;
            const user = authority[0..at];
            if (!isValidSshUser(user)) return false;
            authority = authority[at + 1 ..];
        }
        if (authority.len == 0) return false;
        const hp = splitRepoHostPort(authority) orelse return false;
        return isValidRepoHost(hp.host);
    }

    const at = std.mem.indexOfScalar(u8, value, '@') orelse return false;
    if (std.mem.indexOfScalar(u8, value[at + 1 ..], '@') != null) return false;
    const user = value[0..at];
    if (!isValidSshUser(user)) return false;
    const after = value[at + 1 ..];
    const colon = std.mem.indexOfScalar(u8, after, ':') orelse return false;
    const host = after[0..colon];
    const path = after[colon + 1 ..];
    if (!isValidRepoHost(host)) return false;
    if (path.len == 0) return false;
    if (path[0] == '-') return false;
    if (hasTraversalSegment(path)) return false;
    return true;
}

/// Validate a shared agent skill name (`SKL-MGT-001.I5`: 1..64 printable ASCII
/// bytes, no leading hyphen, whitespace, path separators, ".." or controls).
pub fn validateSkillName(value: []const u8) ValidationError!void {
    if (value.len == 0) return error.Empty;
    if (value.len > 64) return error.InvalidSkillName;
    if (value[0] == '-') return error.InitialHyphen;
    if (containsUtf8C1(value)) return error.ControlCharacter;
    for (value) |b| {
        if (b == ' ' or b == '\t' or b == '\n' or b == '\r' or b == 0x0B or b == 0x0C) {
            return error.Whitespace;
        }
        if (b < 0x20 or b == 0x7F) return error.ControlCharacter;
        if (b > 0x7E) return error.InvalidSkillName;
        if (b == '/' or b == '\\') return error.InvalidSkillName;
    }
    if (std.mem.eql(u8, value, ".")) return error.InvalidSkillName;
    if (std.mem.indexOf(u8, value, "..") != null) return error.InvalidSkillName;
}

/// Validate a skill repository reference (`SKL-MGT-001.I5`): HTTPS Git URL,
/// SSH Git URL, or GitHub `owner/repo` shorthand with no leading hyphen,
/// whitespace, or controls.
pub fn validateSkillRepo(value: []const u8) ValidationError!void {
    if (value.len == 0) return error.Empty;
    if (value[0] == '-') return error.InitialHyphen;
    if (containsUtf8C1(value)) return error.ControlCharacter;
    for (value) |b| {
        if (b == ' ' or b == '\t' or b == '\n' or b == '\r' or b == 0x0B or b == 0x0C) {
            return error.Whitespace;
        }
        if (b < 0x20 or b == 0x7F) return error.ControlCharacter;
        if (b > 0x7E) return error.InvalidSkillRepo;
    }
    if (isHttpsGitUrl(value) or isSshGitUrl(value) or isSkillRepoShorthand(value)) return;
    return error.InvalidSkillRepo;
}

/// @implements(SEC-INP-001.I2#ab91e2ed)
pub fn invokeProgramIsShell(program: []const u8) bool {
    var base = std.fs.path.basename(program);
    if (std.ascii.endsWithIgnoreCase(base, ".exe")) base = base[0 .. base.len - 4];
    const shells = [_][]const u8{
        "sh",   "bash", "dash", "zsh",  "ksh", "mksh",
        "ash",  "csh",  "tcsh", "fish", "cmd", "powershell",
        "pwsh",
    };
    for (shells) |shell| {
        if (std.ascii.eqlIgnoreCase(base, shell)) return true;
    }
    return false;
}

/// @implements(SEC-INP-001.I2#ab91e2ed)
/// @implements(SEC-INP-001.S1#7234f6f0)
pub fn validateDirectArgv(program: []const u8, args: []const []const u8) ValidationError!void {
    try validateExecutable(program);
    for (args) |arg| {
        if (hasC1ControlOrRawC1(arg)) return error.ControlCharacter;
        for (arg) |b| {
            if (b < 0x20 or b == 0x7F) return error.ControlCharacter;
        }
    }
}

fn hasAsciiControl(value: []const u8) bool {
    for (value) |b| {
        if (b <= 0x1F or b == 0x7F) return true;
    }
    return false;
}

test "SEC-INP-001.I1 rejects empty, initial hyphen, control and whitespace values" {
    // @test(SEC-INP-001.I1#9f462d61)
    try std.testing.expectError(error.Empty, validateHostname(""));
    try std.testing.expectError(error.Empty, validateServiceName(""));
    try std.testing.expectError(error.Empty, validateSandboxName(""));
    try std.testing.expectError(error.InitialHyphen, validateHostname("-bad"));
    try std.testing.expectError(error.InitialHyphen, validateServiceName("-bad"));
    try std.testing.expectError(error.InitialHyphen, validateSandboxName("-bad"));
    try std.testing.expectError(error.ControlCharacter, validateHostname("bad\x1bhost"));
    try std.testing.expectError(error.ControlCharacter, validateServiceName("bad\x00svc"));
    try std.testing.expectError(error.ControlCharacter, validateSandboxName("bad\x7fsbx"));
    try std.testing.expectError(error.ControlCharacter, validateHostname("bad\xC2\x80host"));
    try std.testing.expectError(error.ControlCharacter, validateHostname("bad\xC2\x9Bhost"));
    try std.testing.expectError(error.ControlCharacter, validateHostname("bad\xC2\x9Fhost"));
    try std.testing.expectError(error.ControlCharacter, validateServiceName("bad\xC2\x80svc"));
    try std.testing.expectError(error.ControlCharacter, validateServiceName("bad\xC2\x9Fsvc"));
    try std.testing.expectError(error.ControlCharacter, validateSandboxName("bad\xC2\x80sbx"));
    try std.testing.expectError(error.ControlCharacter, validateSandboxName("bad\xC2\x9Fsbx"));
    try std.testing.expectError(error.Whitespace, validateHostname("bad host"));
    try std.testing.expectError(error.Whitespace, validateServiceName("bad\tsvc"));
    try std.testing.expectError(error.Whitespace, validateSandboxName("bad\nsbx"));

    try validateHostname("api.example.com");
    try validateServiceName("svc-name_01");
    try validateSandboxName("my-sandbox_01");

    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const sample = try testutil.randomAdversarialString(allocator, rng, 4);
            defer allocator.free(sample);
            const forbidden = sample.len == 0 or sample[0] == '-' or
                std.mem.indexOfAny(u8, sample, " \t\r\n") != null or hasAsciiControl(sample);
            if (!forbidden) return;
            const host_ok = if (validateHostname(sample)) |_| true else |_| false;
            const svc_ok = if (validateServiceName(sample)) |_| true else |_| false;
            const sbx_ok = if (validateSandboxName(sample)) |_| true else |_| false;
            try std.testing.expect(!host_ok and !svc_ok and !sbx_ok);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SEC-INP-001.I2 uses direct argv and rejects shell wrappers" {
    // @test(SEC-INP-001.I2#ab91e2ed)
    const shell_path = "/bin" ++ "/sh";
    try std.testing.expect(invokeProgramIsShell(shell_path));
    try std.testing.expect(invokeProgramIsShell("bash"));
    try std.testing.expect(!invokeProgramIsShell("sbx"));
    try std.testing.expectError(error.ShellWrapperForbidden, validateExecutable(shell_path));
    try validateExecutable("sbx");
    const argv = [_][]const u8{ "sbx", "network", "allow", "api.example.com" };
    try validateDirectArgv("sbx", &argv);
    try std.testing.expectError(error.ShellWrapperForbidden, validateDirectArgv("bash", &argv));
    const c1_argv = [_][]const u8{ "sbx", "arg-with-\xC2\x80-c1" };
    try std.testing.expectError(error.ControlCharacter, validateDirectArgv("sbx", &c1_argv));
    const c1_argv_end = [_][]const u8{ "sbx", "arg-with-\xC2\x9F-c1" };
    try std.testing.expectError(error.ControlCharacter, validateDirectArgv("sbx", &c1_argv_end));
}

test "SEC-INP-001.I3 hostname validation accepts patterns, IPs, ports and CIDRs" {
    // @test(SEC-INP-001.I3#6d201aba)
    const valid = [_][]const u8{
        "api.example.com",
        "sub-1.example.com",
        "*.example.com",
        "**.example.com",
        "**",
        "?",
        "[a-z].example.com",
        "[!x].example.com",
        "[a-z]:443",
        "[!0-9]:8080",
        "[0-9]",
        "[0-9]:443",
        "192.168.1.1",
        "192.168.1.1:8080",
        "api.example.com:443",
        "[2001:db8::1]:443",
        "10.0.0.0/8",
        "192.168.1.1/32",
        "2001:db8::/32",
    };
    for (valid) |value| {
        validateHostname(value) catch |err| {
            std.debug.print("expected valid hostname: {s} ({s})\n", .{ value, @errorName(err) });
            return err;
        };
    }

    const invalid = [_][]const u8{
        "",
        "--all",
        "-f",
        "a,b",
        "a\\b",
        "*",
        "2001:db8::1",
        "api..example.com",
        ".example.com",
        "example.com.",
        "api example.com",
        "api\x07.example.com",
        "[!]",
        "[]",
        "10.0.0.0/33",
        "192.168.1.1/8:80",
        "2001:db8::/129",
        "api.example.com:0",
        "api.example.com:65536",
        "api.example.com:abc",
        "999.999.999.999",
        "192.168.1.999:80",
        "010.0.0.1",
        "010.0.0.0/8",
        "fe80::1%eth0/64",
        "[fe80::1%eth0]:443",
        "[2001:db8::]/32",
    };
    for (invalid) |value| {
        const ok = if (validateHostname(value)) |_| true else |_| false;
        if (ok) std.debug.print("expected invalid hostname: {s}\n", .{value});
        try std.testing.expect(!ok);
    }
}

test "SEC-INP-001.I4 service names are lowercase alnum hyphen underscore" {
    // @test(SEC-INP-001.I4#af463fd3)
    try validateServiceName("svc");
    try validateServiceName("my-service_01");
    try validateServiceName("a1");
    const invalid = [_][]const u8{
        "",
        "-svc",
        "Svc",
        "svc.name",
        "svc name",
        "svc/name",
        "svc:1",
        "svc\x00",
    };
    for (invalid) |value| {
        const ok = if (validateServiceName(value)) |_| true else |_| false;
        try std.testing.expect(!ok);
    }
}

test "SEC-INP-001.I5 host path, folder mount and executable validation" {
    // @test(SEC-INP-001.I5#b3a602aa)
    try validateHostPath("/home/user/project");
    try validateHostPath("relative/path");
    try validateCliFolderMountHostPath("/home/user/project");
    try validateExecutable("/usr/bin/sbx");
    try validateExecutable("sbx");

    try std.testing.expectError(error.Empty, validateHostPath(""));
    try std.testing.expectError(error.Empty, validateExecutable(""));
    try std.testing.expectError(error.InitialHyphen, validateHostPath("-rf"));
    try std.testing.expectError(error.InitialHyphen, validateExecutable("-sh"));
    try std.testing.expectError(error.ControlCharacter, validateHostPath("a\x00b"));
    try std.testing.expectError(error.ControlCharacter, validateHostPath("a\x1bb"));
    try std.testing.expectError(error.ControlCharacter, validateHostPath("a\xC2\x80b"));
    try std.testing.expectError(error.ControlCharacter, validateCliFolderMountHostPath("/a\xC2\x9Fb"));
    try std.testing.expectError(error.ControlCharacter, validateExecutable("/usr/bin/\xC2\x80sbx"));
    try std.testing.expectError(error.InvalidHostPath, validateCliFolderMountHostPath("/a:b"));
    try std.testing.expectError(error.InvalidHostPath, validateCliFolderMountHostPath("/host:/target"));
    try std.testing.expectError(error.ShellWrapperForbidden, validateExecutable("sh"));
}

test "SEC-INP-001.I6 container target path rejects traversal and colons" {
    // @test(SEC-INP-001.I6#77e9aaee)
    try validateContainerTargetPath("/workspace");
    try validateContainerTargetPath("/");
    try validateContainerTargetPath("/var/lib/app");

    const invalid = [_][]const u8{
        "",
        "relative/path",
        "/workspace/../etc",
        "/..",
        "/a/..",
        "/a:b",
        "/a\x00b",
        "/a\x1bb",
        "/a\xC2\x80b",
        "/a\xC2\x9Fb",
        "-/target",
    };
    for (invalid) |value| {
        const ok = if (validateContainerTargetPath(value)) |_| true else |_| false;
        if (ok) std.debug.print("expected invalid target path: {s}\n", .{value});
        try std.testing.expect(!ok);
    }
}

test "SEC-INP-001.I7 opaque daemon identifiers are printable ASCII tokens" {
    // @test(SEC-INP-001.I7#22997d4f)
    try validateApprovalId("appr-123_ABC");
    try validateOptionId("opt_allow_1");
    try validatePolicyRuleId("rule:network-42");
    try validateDaemonIdentifier("abc~!@#$%^&*()");

    const invalid = [_][]const u8{
        "",
        "-leading",
        "has space",
        "has\ttab",
        "has\x1bcontrol",
        "nonascii\xc3\xa9",
        "has\x7fdel",
    };
    for (invalid) |value| {
        const ok = if (validateDaemonIdentifier(value)) |_| true else |_| false;
        try std.testing.expect(!ok);
    }
    try std.testing.expectError(error.InitialHyphen, validateApprovalId("--approve"));
    try std.testing.expectError(error.ControlCharacter, validateDaemonIdentifier("id\xC2\x80"));
    try std.testing.expectError(error.ControlCharacter, validateDaemonIdentifier("id\xC2\x9F"));
}

test "SEC-INP-001.S1 validates api.example.com and passes it directly in argv" {
    // @test(SEC-INP-001.S1#7234f6f0)
    const hostname = "api.example.com";
    try validateHostname(hostname);
    const argv = [_][]const u8{ "sbx", "network", "allow", hostname };
    try validateDirectArgv("sbx", &argv);
    try std.testing.expectEqualStrings("api.example.com", argv[3]);
}

test "SEC-INP-001.S2 rejects flag-like hostnames without invoking sbx" {
    // @test(SEC-INP-001.S2#219b51fb)
    try std.testing.expectError(error.InitialHyphen, validateHostname("--all"));
    try std.testing.expectError(error.InitialHyphen, validateHostname("-f"));
}

test "SEC-INP-001.S3 rejects container target traversal segments" {
    // @test(SEC-INP-001.S3#908c0c78)
    try std.testing.expectError(error.InvalidTargetPath, validateContainerTargetPath("/workspace/../etc"));
}

test "SKL-MGT-001.I5 skill names are bounded printable ASCII without separators or controls" {
    // @test(SKL-MGT-001.I5#cbb9c18c)
    for ([_][]const u8{ "pdf", "frontend-design", "my_skill.v2", "abcXYZ019", "a" }) |valid| {
        try validateSkillName(valid);
    }
    var max_len_name: [64]u8 = undefined;
    @memset(&max_len_name, 'a');
    try validateSkillName(&max_len_name);

    var too_long: [65]u8 = undefined;
    @memset(&too_long, 'b');
    try std.testing.expectError(error.InvalidSkillName, validateSkillName(&too_long));
    try std.testing.expectError(error.Empty, validateSkillName(""));
    try std.testing.expectError(error.InitialHyphen, validateSkillName("-pdf"));
    try std.testing.expectError(error.Whitespace, validateSkillName("pdf skill"));
    try std.testing.expectError(error.Whitespace, validateSkillName("pdf\tskill"));
    try std.testing.expectError(error.InvalidSkillName, validateSkillName("pdf/skill"));
    try std.testing.expectError(error.InvalidSkillName, validateSkillName("pdf\\skill"));
    try std.testing.expectError(error.InvalidSkillName, validateSkillName("pdf..skill"));
    try std.testing.expectError(error.InvalidSkillName, validateSkillName(".."));
    try std.testing.expectError(error.InvalidSkillName, validateSkillName("."));
    try std.testing.expectError(error.ControlCharacter, validateSkillName("pdf\x00skill"));
    try std.testing.expectError(error.ControlCharacter, validateSkillName("pdf\x1bskill"));
    try std.testing.expectError(error.ControlCharacter, validateSkillName("pdf\x7fskill"));
    try std.testing.expectError(error.ControlCharacter, validateSkillName("pdf\xC2\x9Bskill"));
    try std.testing.expectError(error.InvalidSkillName, validateSkillName("caf\xc3\xa9"));
}

test "SKL-MGT-001.I5 skill repositories accept HTTPS, SSH, and owner/repo shorthand" {
    // @test(SKL-MGT-001.I5#cbb9c18c)
    const valid = [_][]const u8{
        "anthropics/skills",
        "owner/repo.git",
        "https://github.com/anthropics/skills",
        "https://gitlab.example.com/team/repo.git",
        "https://git.example.com:8443/org/repo.git",
        "git@github.com:anthropics/skills.git",
        "ssh://git@github.com/anthropics/skills.git",
        "ssh://git@github.com:2222/anthropics/skills.git",
    };
    for (valid) |repo| try validateSkillRepo(repo);

    const invalid = [_][]const u8{
        "",
        "-owner/repo",
        "--force",
        "anthropics/skills --force",
        "anthropics/skills\tx",
        "http://github.com/anthropics/skills",
        "git://github.com/anthropics/skills",
        "file:///tmp/skills",
        "https:///missing-host",
        "https://github.com",
        "anthropics",
        "anthropics/a/b",
        "anthropics/",
        "/repo",
        "owner/..",
        "https://github.com/anthropics/skills\x00",
        "anthropics/skills\x1b",
        "anthropics/skills\xC2\x80",
        "ssh://",
        "git@:repo",
        "ssh://-oProxyCommand=id/repo",
        "ssh://git@-oProxyCommand=id/repo",
        "ssh://@host/repo",
        "ssh://git@host:0/repo",
        "ssh://git@host:65536/repo",
        "ssh://git@host/-flag",
        "ssh://git@host/../repo",
        "ssh://git@host/owner/../repo",
        "http://user@github.com:80/owner/repo",
        "file:///x@host:repo",
        "git://user@host:9418/repo",
        "ext::sh@host:repo",
        "https://github.com/owner/../secret",
        "https://git.example.com:0/org/repo.git",
        "https://git.example.com:65536/org/repo.git",
        "https://bad_host.example.com/org/repo.git",
        "https://github.com/owner/./repo",
        "git@host:-repo",
        "git@host:owner/../repo",
        "git@-host:owner/repo",
    };
    for (invalid) |repo| {
        const ok = if (validateSkillRepo(repo)) |_| true else |_| false;
        if (ok) std.debug.print("expected invalid skill repo: {s}\n", .{repo});
        try std.testing.expect(!ok);
    }
}

test "SEC-INP-001.E1 rejects invalid values with a validation error" {
    // @test(SEC-INP-001.E1#628b3324)
    try std.testing.expectError(error.InvalidHostname, validateHostname("bad,host"));
    try std.testing.expectError(error.InvalidServiceName, validateServiceName("BAD"));
    try std.testing.expectError(error.InvalidSandboxName, validateSandboxName("bad@sbx"));
    try std.testing.expectError(error.InitialHyphen, validateHostPath("-host"));
    try std.testing.expectError(error.InitialHyphen, validateExecutable("-bin"));
    try std.testing.expectError(error.InvalidTargetPath, validateContainerTargetPath("relative"));
    try std.testing.expectError(error.Whitespace, validateDaemonIdentifier("bad id"));
}

test "REVIEW-BUG security raw 8-bit C1 bytes bypass path and argv validators" {
    try std.testing.expectError(error.ControlCharacter, validateHostPath("a\x9bb"));
    try std.testing.expectError(error.ControlCharacter, validateExecutable("a\x9bb"));
    try std.testing.expectError(error.ControlCharacter, validateContainerTargetPath("/a\x9bb"));
    try std.testing.expectError(error.ControlCharacter, validateDirectArgv("sbx", &.{"a\x9db"}));
}

test "REVIEW-BUG security hostname validator rejects valid numeric final label" {
    try validateHostname("example.123");
    try validateHostname("*.123");
}

test "REVIEW-BUG security invokeProgramIsShell misses .exe POSIX shell variants" {
    try std.testing.expect(invokeProgramIsShell("bash.exe"));
    try std.testing.expectError(error.ShellWrapperForbidden, validateExecutable("/usr/bin/bash.exe"));
}

test "REVIEW-BUG security skill repo host accepts invalid DNS labels" {
    try std.testing.expectError(error.InvalidSkillRepo, validateSkillRepo("https://git-.example.com/org/repo.git"));
    try std.testing.expectError(error.InvalidSkillRepo, validateSkillRepo("https://git.-example.com/org/repo.git"));
    try std.testing.expectError(error.InvalidSkillRepo, validateSkillRepo("git@git-.example.com:org/repo"));
}
