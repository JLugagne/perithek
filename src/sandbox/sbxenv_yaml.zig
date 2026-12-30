const std = @import("std");

const Allocator = std.mem.Allocator;

pub const ParseError = error{
    MalformedYaml,
    MissingField,
    InvalidFieldType,
    OutOfMemory,
};

/// Local `sbxenv.yaml` declaration subset persisted by perithek: identity plus
/// command-backed secret declarations.
pub const SecretDeclaration = struct {
    service: []u8,
    command: []u8,
    refresh: ?[]u8 = null,

    pub fn deinit(self: *SecretDeclaration, allocator: Allocator) void {
        allocator.free(self.service);
        allocator.free(self.command);
        if (self.refresh) |refresh| allocator.free(refresh);
    }
};

pub const Document = struct {
    name: []u8,
    agent: []u8,
    secrets: []SecretDeclaration,

    pub fn deinit(self: *Document, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.agent);
        for (self.secrets) |*secret| secret.deinit(allocator);
        if (self.secrets.len > 0) allocator.free(self.secrets);
    }
};

fn dupe(allocator: Allocator, text: []const u8) ParseError![]u8 {
    return allocator.dupe(u8, text) catch error.OutOfMemory;
}

fn trimCr(line: []const u8) []const u8 {
    if (line.len > 0 and line[line.len - 1] == '\r') return line[0 .. line.len - 1];
    return line;
}

fn leadingSpaces(line: []const u8) usize {
    var count: usize = 0;
    while (count < line.len and line[count] == ' ') : (count += 1) {}
    return count;
}

fn scalarNeedsQuotes(value: []const u8) bool {
    if (value.len == 0) return true;
    if (value[0] == ' ' or value[value.len - 1] == ' ') return true;
    if (value[0] == '\'' or value[0] == '"' or value[0] == '#' or value[0] == '-') return true;
    if (std.mem.indexOf(u8, value, ": ") != null) return true;
    if (std.mem.indexOf(u8, value, " #") != null) return true;
    for (value) |byte| {
        if (byte == '\n' or byte == '\r' or byte < 0x20 or byte == 0x7F) return true;
    }
    return false;
}

fn unquoteScalar(allocator: Allocator, value: []const u8) ParseError![]u8 {
    if (value.len >= 2 and value[0] == '\'' and value[value.len - 1] == '\'') {
        const inner = value[1 .. value.len - 1];
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var i: usize = 0;
        while (i < inner.len) : (i += 1) {
            if (inner[i] == '\'' and i + 1 < inner.len and inner[i + 1] == '\'') {
                try out.append(allocator, '\'');
                i += 1;
            } else {
                try out.append(allocator, inner[i]);
            }
        }
        return out.toOwnedSlice(allocator) catch error.OutOfMemory;
    }
    return try dupe(allocator, value);
}

fn appendScalar(out: *std.ArrayList(u8), allocator: Allocator, value: []const u8) ParseError!void {
    if (!scalarNeedsQuotes(value)) {
        try out.appendSlice(allocator, value);
        return;
    }
    try out.append(allocator, '\'');
    for (value) |byte| {
        if (byte == '\'') {
            try out.appendSlice(allocator, "''");
        } else {
            try out.append(allocator, byte);
        }
    }
    try out.append(allocator, '\'');
}

/// @implements(SBX-BCK-001.I8#09c0ac24)
pub fn serialize(allocator: Allocator, document: *const Document) ParseError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, "name: ");
    try appendScalar(&out, allocator, document.name);
    try out.append(allocator, '\n');
    try out.appendSlice(allocator, "agent: ");
    try appendScalar(&out, allocator, document.agent);
    try out.append(allocator, '\n');
    if (document.secrets.len == 0) {
        try out.appendSlice(allocator, "secrets: {}\n");
        return out.toOwnedSlice(allocator) catch error.OutOfMemory;
    }
    try out.appendSlice(allocator, "secrets:\n");
    for (document.secrets) |secret| {
        try out.appendSlice(allocator, "  ");
        try appendScalar(&out, allocator, secret.service);
        try out.appendSlice(allocator, ":\n    command: ");
        try appendScalar(&out, allocator, secret.command);
        try out.append(allocator, '\n');
        if (secret.refresh) |refresh| {
            try out.appendSlice(allocator, "    refresh: ");
            try appendScalar(&out, allocator, refresh);
            try out.append(allocator, '\n');
        }
    }
    return out.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn splitKeyValue(trimmed: []const u8) ParseError!struct { key: []const u8, value: []const u8 } {
    const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse return error.MalformedYaml;
    const key = std.mem.trim(u8, trimmed[0..colon], " \t");
    if (key.len == 0) return error.MalformedYaml;
    const value = std.mem.trim(u8, trimmed[colon + 1 ..], " \t");
    return .{ .key = key, .value = value };
}

/// @implements(SBX-BCK-001.I8#09c0ac24)
pub fn parse(allocator: Allocator, input: []const u8) ParseError!Document {
    var name: ?[]u8 = null;
    errdefer if (name) |value| allocator.free(value);
    var agent: ?[]u8 = null;
    errdefer if (agent) |value| allocator.free(value);

    var secrets: std.ArrayList(SecretDeclaration) = .empty;
    errdefer {
        for (secrets.items) |*secret| secret.deinit(allocator);
        secrets.deinit(allocator);
    }

    var current_service: ?[]u8 = null;
    errdefer if (current_service) |value| allocator.free(value);
    var current_command: ?[]u8 = null;
    errdefer if (current_command) |value| allocator.free(value);
    var current_refresh: ?[]u8 = null;
    errdefer if (current_refresh) |value| allocator.free(value);
    var in_secrets = false;

    var lines = std.mem.splitScalar(u8, input, '\n');
    while (lines.next()) |raw_line| {
        const line = trimCr(raw_line);
        const trimmed_all = std.mem.trim(u8, line, " \t");
        if (trimmed_all.len == 0 or trimmed_all[0] == '#') continue;

        const indent = leadingSpaces(line);
        const trimmed = std.mem.trim(u8, line[indent..], " \t");

        switch (indent) {
            0 => {
                if (current_service != null) {
                    const command = current_command orelse return error.MissingField;
                    try secrets.append(allocator, .{
                        .service = current_service.?,
                        .command = command,
                        .refresh = current_refresh,
                    });
                    current_service = null;
                    current_command = null;
                    current_refresh = null;
                }
                const pair = try splitKeyValue(trimmed);
                if (std.mem.eql(u8, pair.key, "name")) {
                    if (pair.value.len == 0) return error.MissingField;
                    const parsed_name = try unquoteScalar(allocator, pair.value);
                    if (name) |old| allocator.free(old);
                    name = parsed_name;
                    in_secrets = false;
                } else if (std.mem.eql(u8, pair.key, "agent")) {
                    if (pair.value.len == 0) return error.MissingField;
                    const parsed_agent = try unquoteScalar(allocator, pair.value);
                    if (agent) |old| allocator.free(old);
                    agent = parsed_agent;
                    in_secrets = false;
                } else if (std.mem.eql(u8, pair.key, "secrets")) {
                    if (pair.value.len == 0) {
                        in_secrets = true;
                    } else if (std.mem.eql(u8, pair.value, "{}")) {
                        in_secrets = false;
                    } else {
                        return error.InvalidFieldType;
                    }
                } else {
                    return error.InvalidFieldType;
                }
            },
            2 => {
                if (!in_secrets) return error.MalformedYaml;
                if (current_service != null) {
                    const command = current_command orelse return error.MissingField;
                    try secrets.append(allocator, .{
                        .service = current_service.?,
                        .command = command,
                        .refresh = current_refresh,
                    });
                    current_service = null;
                    current_command = null;
                    current_refresh = null;
                }
                if (!std.mem.endsWith(u8, trimmed, ":")) return error.MalformedYaml;
                const key = std.mem.trim(u8, trimmed[0 .. trimmed.len - 1], " \t");
                if (key.len == 0) return error.MalformedYaml;
                current_service = try unquoteScalar(allocator, key);
            },
            4 => {
                if (!in_secrets) return error.MalformedYaml;
                if (current_service == null) return error.MalformedYaml;
                const pair = try splitKeyValue(trimmed);
                if (std.mem.eql(u8, pair.key, "command")) {
                    if (pair.value.len == 0) return error.MissingField;
                    const parsed_command = try unquoteScalar(allocator, pair.value);
                    if (current_command) |old| allocator.free(old);
                    current_command = parsed_command;
                } else if (std.mem.eql(u8, pair.key, "refresh")) {
                    if (pair.value.len == 0) return error.MissingField;
                    const parsed_refresh = try unquoteScalar(allocator, pair.value);
                    if (current_refresh) |old| allocator.free(old);
                    current_refresh = parsed_refresh;
                } else {
                    return error.InvalidFieldType;
                }
            },
            else => return error.MalformedYaml,
        }
    }

    if (current_service != null) {
        const command = current_command orelse return error.MissingField;
        try secrets.append(allocator, .{
            .service = current_service.?,
            .command = command,
            .refresh = current_refresh,
        });
        current_service = null;
        current_command = null;
        current_refresh = null;
    }

    const final_name = name orelse return error.MissingField;
    name = null;
    errdefer allocator.free(final_name);
    const final_agent = agent orelse return error.MissingField;
    agent = null;
    errdefer allocator.free(final_agent);
    const final_secrets = secrets.toOwnedSlice(allocator) catch return error.OutOfMemory;

    return .{
        .name = final_name,
        .agent = final_agent,
        .secrets = final_secrets,
    };
}

test "SBX-BCK-001.I8 sbxenv.yaml fixture parses and round-trips deterministically" {
    // @test(SBX-BCK-001.I8#09c0ac24)
    const fixture = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "testdata/sbx/yaml/sbxenv.yaml", std.testing.allocator, .limited(1024 * 1024));
    defer std.testing.allocator.free(fixture);

    var doc = try parse(std.testing.allocator, fixture);
    defer doc.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("claude-demo", doc.name);
    try std.testing.expectEqualStrings("claude", doc.agent);
    try std.testing.expectEqual(@as(usize, 2), doc.secrets.len);
    try std.testing.expectEqualStrings("anthropic", doc.secrets[0].service);
    try std.testing.expectEqualStrings("/usr/bin/op read op://Private/Anthropic/api-key", doc.secrets[0].command);
    try std.testing.expectEqualStrings("30m", doc.secrets[0].refresh.?);
    try std.testing.expectEqualStrings("github", doc.secrets[1].service);
    try std.testing.expectEqualStrings("/usr/bin/gh auth token", doc.secrets[1].command);
    try std.testing.expect(doc.secrets[1].refresh == null);

    const serialized = try serialize(std.testing.allocator, &doc);
    defer std.testing.allocator.free(serialized);
    try std.testing.expectEqualStrings(fixture, serialized);

    var reparsed = try parse(std.testing.allocator, serialized);
    defer reparsed.deinit(std.testing.allocator);
    const serialized_again = try serialize(std.testing.allocator, &reparsed);
    defer std.testing.allocator.free(serialized_again);
    try std.testing.expectEqualStrings(serialized, serialized_again);
}

test "SBX-BCK-001.I8 sbxenv.yaml serializer quotes values containing YAML punctuation" {
    // @test(SBX-BCK-001.I8#09c0ac24)
    var doc = Document{
        .name = try std.testing.allocator.dupe(u8, "demo"),
        .agent = try std.testing.allocator.dupe(u8, "claude"),
        .secrets = try std.testing.allocator.alloc(SecretDeclaration, 1),
    };
    defer doc.deinit(std.testing.allocator);
    doc.secrets[0] = .{
        .service = try std.testing.allocator.dupe(u8, "github"),
        .command = try std.testing.allocator.dupe(u8, "/usr/bin/helper --label 'a: b'"),
        .refresh = try std.testing.allocator.dupe(u8, "on-demand"),
    };

    const serialized = try serialize(std.testing.allocator, &doc);
    defer std.testing.allocator.free(serialized);
    try std.testing.expect(std.mem.indexOf(u8, serialized, "'''") != null or std.mem.indexOf(u8, serialized, "''") != null);

    var reparsed = try parse(std.testing.allocator, serialized);
    defer reparsed.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings(doc.secrets[0].command, reparsed.secrets[0].command);
    try std.testing.expectEqualStrings("on-demand", reparsed.secrets[0].refresh.?);
}

test "SBX-BCK-001.I8 sbxenv.yaml rejects malformed or incomplete input" {
    // @test(SBX-BCK-001.I8#09c0ac24)
    try std.testing.expectError(error.MissingField, parse(std.testing.allocator, "agent: claude\n"));
    try std.testing.expectError(error.MissingField, parse(std.testing.allocator, "name: demo\n"));
    try std.testing.expectError(error.MissingField, parse(std.testing.allocator, "name: demo\nagent: claude\nsecrets:\n  github:\n    refresh: 30m\n"));
    try std.testing.expectError(error.MalformedYaml, parse(std.testing.allocator, "name demo\nagent: claude\n"));
    try std.testing.expectError(error.InvalidFieldType, parse(std.testing.allocator, "name: demo\nagent: claude\nunknown: x\n"));
}
