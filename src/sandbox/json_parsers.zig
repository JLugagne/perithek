const std = @import("std");
const backend = @import("backend.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const ObjectMap = std.json.ObjectMap;

pub const ParseError = error{
    MalformedJson,
    MissingField,
    InvalidFieldType,
    OutOfMemory,
};

fn parseJson(allocator: Allocator, input: []const u8) ParseError!std.json.Parsed(Value) {
    return std.json.parseFromSlice(Value, allocator, input, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedJson,
    };
}

fn requiredString(obj: ObjectMap, key: []const u8) ParseError![]const u8 {
    const value = obj.get(key) orelse return error.MissingField;
    return switch (value) {
        .string => |text| text,
        else => error.InvalidFieldType,
    };
}

fn optionalString(obj: ObjectMap, key: []const u8) ParseError!?[]const u8 {
    const value = obj.get(key) orelse return null;
    return switch (value) {
        .null => null,
        .string => |text| text,
        else => error.InvalidFieldType,
    };
}

fn optionalStringAlias(obj: ObjectMap, keys: []const []const u8) ParseError!?[]const u8 {
    for (keys) |key| {
        if (try optionalString(obj, key)) |value| return value;
    }
    return null;
}

fn requiredStringAlias(obj: ObjectMap, keys: []const []const u8) ParseError![]const u8 {
    return (try optionalStringAlias(obj, keys)) orelse error.MissingField;
}

fn optionalInteger(obj: ObjectMap, key: []const u8) ParseError!?i64 {
    const value = obj.get(key) orelse return null;
    return switch (value) {
        .null => null,
        .integer => |number| number,
        else => error.InvalidFieldType,
    };
}

fn optionalPort(obj: ObjectMap, key: []const u8) ParseError!?u16 {
    const number = (try optionalInteger(obj, key)) orelse return null;
    if (number < 0 or number > std.math.maxInt(u16)) return error.InvalidFieldType;
    return @intCast(number);
}

fn asObject(value: Value) ParseError!ObjectMap {
    return switch (value) {
        .object => |obj| obj,
        else => error.InvalidFieldType,
    };
}

fn rootArray(root: Value, preferred_key: []const u8, alias: ?[]const u8) ParseError![]const Value {
    return switch (root) {
        .array => |array| array.items,
        .object => |obj| {
            const value = obj.get(preferred_key) orelse blk: {
                if (alias) |other| {
                    if (obj.get(other)) |found| break :blk found;
                }
                return error.MissingField;
            };
            return switch (value) {
                .array => |array| array.items,
                else => error.InvalidFieldType,
            };
        },
        else => error.InvalidFieldType,
    };
}

fn dupe(allocator: Allocator, text: []const u8) ParseError![]u8 {
    return allocator.dupe(u8, text) catch error.OutOfMemory;
}

fn dupeOptional(allocator: Allocator, text: ?[]const u8) ParseError!?[]u8 {
    if (text) |value| return try dupe(allocator, value);
    return null;
}

/// @implements(SBX-BCK-001.I8#09c0ac24)
pub fn parseLs(allocator: Allocator, input: []const u8) ParseError![]backend.SandboxInfo {
    var parsed = try parseJson(allocator, input);
    defer parsed.deinit();

    const entries = try rootArray(parsed.value, "sandboxes", null);
    var result: std.ArrayList(backend.SandboxInfo) = .empty;
    errdefer {
        for (result.items) |*item| item.deinit(allocator);
        result.deinit(allocator);
    }

    for (entries) |entry| {
        const obj = try asObject(entry);
        const name = try dupe(allocator, try requiredString(obj, "name"));
        errdefer allocator.free(name);
        const agent = try dupe(allocator, try requiredString(obj, "agent"));
        errdefer allocator.free(agent);
        const status = try dupe(allocator, try requiredString(obj, "status"));
        errdefer allocator.free(status);
        const workspace = try dupeOptional(allocator, try optionalString(obj, "workspace"));
        errdefer if (workspace) |value| allocator.free(value);

        var ports: std.ArrayList([]u8) = .empty;
        errdefer {
            for (ports.items) |port| allocator.free(port);
            ports.deinit(allocator);
        }
        if (obj.get("ports")) |ports_value| {
            switch (ports_value) {
                .null => {},
                .array => |array| {
                    for (array.items) |port_value| {
                        const port_text = switch (port_value) {
                            .string => |text| text,
                            else => return error.InvalidFieldType,
                        };
                        try ports.append(allocator, try dupe(allocator, port_text));
                    }
                },
                else => return error.InvalidFieldType,
            }
        }

        const owned_ports = ports.toOwnedSlice(allocator) catch return error.OutOfMemory;
        errdefer allocator.free(owned_ports);
        try result.append(allocator, .{
            .name = name,
            .agent = agent,
            .status = status,
            .workspace = workspace,
            .ports = owned_ports,
        });
    }

    return result.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn parseNetworkLogEntry(allocator: Allocator, entry: Value, decision: ?backend.Decision) ParseError!backend.NetworkLogEntry {
    const obj = try asObject(entry);
    const resolved_decision: backend.Decision = if (decision) |value| value else blk: {
        const raw = try requiredString(obj, "decision");
        if (std.mem.eql(u8, raw, "allow") or std.mem.eql(u8, raw, "allowed")) break :blk .allow;
        if (std.mem.eql(u8, raw, "deny") or std.mem.eql(u8, raw, "blocked") or std.mem.eql(u8, raw, "denied")) break :blk .deny;
        return error.InvalidFieldType;
    };

    const host = try dupe(allocator, try requiredString(obj, "host"));
    errdefer allocator.free(host);
    const rule = try dupeOptional(allocator, try optionalString(obj, "rule"));
    errdefer if (rule) |value| allocator.free(value);
    const proxy = try dupeOptional(allocator, try optionalString(obj, "proxy"));
    errdefer if (proxy) |value| allocator.free(value);
    const protocol = try dupeOptional(allocator, try optionalString(obj, "protocol"));
    errdefer if (protocol) |value| allocator.free(value);
    const timestamp = try dupeOptional(allocator, try optionalString(obj, "timestamp"));
    errdefer if (timestamp) |value| allocator.free(value);
    const count_value = (try optionalInteger(obj, "count")) orelse
        (try optionalInteger(obj, "request_count")) orelse 0;
    if (count_value < 0) return error.InvalidFieldType;

    return .{
        .host = host,
        .decision = resolved_decision,
        .rule = rule,
        .proxy = proxy,
        .protocol = protocol,
        .port = try optionalPort(obj, "port"),
        .request_count = @intCast(count_value),
        .timestamp = timestamp,
    };
}

/// @implements(SBX-BCK-001.I8#09c0ac24)
pub fn parsePolicyLog(allocator: Allocator, input: []const u8) ParseError![]backend.NetworkLogEntry {
    var parsed = try parseJson(allocator, input);
    defer parsed.deinit();

    var result: std.ArrayList(backend.NetworkLogEntry) = .empty;
    errdefer {
        for (result.items) |*item| item.deinit(allocator);
        result.deinit(allocator);
    }

    switch (parsed.value) {
        .array => |array| {
            for (array.items) |entry| {
                try result.append(allocator, try parseNetworkLogEntry(allocator, entry, null));
            }
        },
        .object => |obj| {
            const allowed_value = obj.get("allowed");
            const blocked_value = obj.get("blocked");
            if (allowed_value == null and blocked_value == null) return error.MissingField;
            if (allowed_value) |value| {
                const entries = switch (value) {
                    .array => |array| array.items,
                    else => return error.InvalidFieldType,
                };
                for (entries) |entry| {
                    try result.append(allocator, try parseNetworkLogEntry(allocator, entry, .allow));
                }
            }
            if (blocked_value) |value| {
                const entries = switch (value) {
                    .array => |array| array.items,
                    else => return error.InvalidFieldType,
                };
                for (entries) |entry| {
                    try result.append(allocator, try parseNetworkLogEntry(allocator, entry, .deny));
                }
            }
        },
        else => return error.InvalidFieldType,
    }

    return result.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn validateDecision(text: []const u8) ParseError!void {
    if (std.mem.eql(u8, text, "allow") or std.mem.eql(u8, text, "deny")) return;
    return error.InvalidFieldType;
}

/// @implements(SBX-BCK-001.I8#09c0ac24)
pub fn parsePolicyLs(allocator: Allocator, input: []const u8) ParseError![]backend.PolicyRule {
    var parsed = try parseJson(allocator, input);
    defer parsed.deinit();

    const entries = try rootArray(parsed.value, "policies", "rules");
    var result: std.ArrayList(backend.PolicyRule) = .empty;
    errdefer {
        for (result.items) |*item| item.deinit(allocator);
        result.deinit(allocator);
    }

    for (entries) |entry| {
        const obj = try asObject(entry);
        const decision = try dupe(allocator, try requiredString(obj, "decision"));
        errdefer allocator.free(decision);
        try validateDecision(decision);
        const resource = try dupe(allocator, try requiredString(obj, "resource"));
        errdefer allocator.free(resource);
        const rule_type = try dupe(allocator, try requiredString(obj, "type"));
        errdefer allocator.free(rule_type);
        const policy = try dupeOptional(allocator, try optionalString(obj, "policy"));
        errdefer if (policy) |value| allocator.free(value);
        const policy_id = try dupeOptional(allocator, try optionalStringAlias(obj, &.{ "policyId", "policy_id" }));
        errdefer if (policy_id) |value| allocator.free(value);
        const rule_id = try dupeOptional(allocator, try optionalStringAlias(obj, &.{ "ruleId", "rule_id" }));
        errdefer if (rule_id) |value| allocator.free(value);
        const source = try dupeOptional(allocator, try optionalString(obj, "source"));
        errdefer if (source) |value| allocator.free(value);
        const scope = try dupeOptional(allocator, try optionalString(obj, "scope"));
        errdefer if (scope) |value| allocator.free(value);
        const sandbox = try dupeOptional(allocator, try optionalString(obj, "sandbox"));
        errdefer if (sandbox) |value| allocator.free(value);
        const protocol = try dupeOptional(allocator, try optionalString(obj, "protocol"));
        errdefer if (protocol) |value| allocator.free(value);

        try result.append(allocator, .{
            .policy = policy,
            .policy_id = policy_id,
            .rule_id = rule_id,
            .decision = decision,
            .resource = resource,
            .rule_type = rule_type,
            .source = source,
            .scope = scope,
            .sandbox = sandbox,
            .protocol = protocol,
        });
    }

    return result.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

/// @implements(SBX-BCK-001.I8#09c0ac24)
pub fn parseApprovalLs(allocator: Allocator, input: []const u8) ParseError![]backend.ApprovalRequest {
    var parsed = try parseJson(allocator, input);
    defer parsed.deinit();

    const entries = try rootArray(parsed.value, "approvals", null);
    var result: std.ArrayList(backend.ApprovalRequest) = .empty;
    errdefer {
        for (result.items) |*item| item.deinit(allocator);
        result.deinit(allocator);
    }

    for (entries) |entry| {
        const obj = try asObject(entry);
        const id = try dupe(allocator, try requiredString(obj, "id"));
        errdefer allocator.free(id);
        const sandbox = try dupe(allocator, try requiredString(obj, "sandbox"));
        errdefer allocator.free(sandbox);
        const request_type = try dupeOptional(allocator, try optionalString(obj, "type"));
        errdefer if (request_type) |value| allocator.free(value);
        const title = try dupeOptional(allocator, try optionalString(obj, "title"));
        errdefer if (title) |value| allocator.free(value);
        const created_at = try dupeOptional(allocator, try optionalStringAlias(obj, &.{ "createdAt", "created_at" }));
        errdefer if (created_at) |value| allocator.free(value);

        const options_value = obj.get("options") orelse return error.MissingField;
        const option_entries = switch (options_value) {
            .array => |array| array.items,
            else => return error.InvalidFieldType,
        };
        var options: std.ArrayList(backend.ApprovalOption) = .empty;
        errdefer {
            for (options.items) |*option| option.deinit(allocator);
            options.deinit(allocator);
        }
        for (option_entries) |option_entry| {
            const option_obj = try asObject(option_entry);
            const option_id = try dupe(allocator, try requiredString(option_obj, "id"));
            errdefer allocator.free(option_id);
            const label = try dupe(allocator, try requiredString(option_obj, "label"));
            errdefer allocator.free(label);
            const kind = try dupeOptional(allocator, try optionalStringAlias(option_obj, &.{ "kind", "action" })) orelse
                try dupe(allocator, "unknown");
            errdefer allocator.free(kind);
            try options.append(allocator, .{ .id = option_id, .label = label, .kind = kind });
        }
        const owned_options = options.toOwnedSlice(allocator) catch return error.OutOfMemory;
        errdefer allocator.free(owned_options);

        try result.append(allocator, .{
            .id = id,
            .sandbox = sandbox,
            .request_type = request_type,
            .title = title,
            .created_at = created_at,
            .options = owned_options,
        });
    }

    return result.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

/// @implements(SBX-BCK-001.I8#09c0ac24)
pub fn parseSecretLs(allocator: Allocator, input: []const u8) ParseError![]backend.SecretEntry {
    var parsed = try parseJson(allocator, input);
    defer parsed.deinit();

    const entries = try rootArray(parsed.value, "secrets", null);
    var result: std.ArrayList(backend.SecretEntry) = .empty;
    errdefer {
        for (result.items) |*item| item.deinit(allocator);
        result.deinit(allocator);
    }

    for (entries) |entry| {
        const obj = try asObject(entry);
        const kind = try dupe(allocator, try requiredString(obj, "kind"));
        errdefer allocator.free(kind);
        const name = (try optionalString(obj, "service")) orelse
            (try optionalString(obj, "name")) orelse return error.MissingField;
        const service = try dupe(allocator, name);
        errdefer allocator.free(service);
        const mode = try dupeOptional(allocator, try optionalString(obj, "mode")) orelse
            try dupe(allocator, "static");
        errdefer allocator.free(mode);
        const scope = try dupeOptional(allocator, try optionalString(obj, "scope"));
        errdefer if (scope) |value| allocator.free(value);
        const sandbox = try dupeOptional(allocator, try optionalString(obj, "sandbox"));
        errdefer if (sandbox) |value| allocator.free(value);
        const refresh = try dupeOptional(allocator, try optionalString(obj, "refresh"));
        errdefer if (refresh) |value| allocator.free(value);
        const command = try dupeOptional(allocator, try optionalString(obj, "command"));
        errdefer if (command) |value| allocator.free(value);

        try result.append(allocator, .{
            .service = service,
            .kind = kind,
            .mode = mode,
            .scope = scope,
            .sandbox = sandbox,
            .refresh = refresh,
            .command = command,
        });
    }

    return result.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

/// @implements(SBX-BCK-001.I8#09c0ac24)
pub fn parseEventLine(allocator: Allocator, line: []const u8) ParseError!backend.Event {
    const trimmed = std.mem.trim(u8, line, " \t\r");
    if (trimmed.len == 0) return error.MalformedJson;

    var parsed = try parseJson(allocator, trimmed);
    defer parsed.deinit();

    const obj = try asObject(parsed.value);
    const event_type = try dupe(allocator, try requiredString(obj, "type"));
    errdefer allocator.free(event_type);
    const sandbox = try dupe(allocator, try requiredString(obj, "sandbox"));
    errdefer allocator.free(sandbox);
    const id = try dupeOptional(allocator, try optionalString(obj, "id"));
    errdefer if (id) |value| allocator.free(value);
    const action = try dupeOptional(allocator, try optionalString(obj, "action"));
    errdefer if (action) |value| allocator.free(value);
    const host = try dupeOptional(allocator, try optionalString(obj, "host"));
    errdefer if (host) |value| allocator.free(value);
    const message = try dupeOptional(allocator, try optionalString(obj, "message"));
    errdefer if (message) |value| allocator.free(value);
    const timestamp = try dupeOptional(allocator, try optionalString(obj, "timestamp"));
    errdefer if (timestamp) |value| allocator.free(value);
    const protocol = try dupeOptional(allocator, try optionalString(obj, "protocol"));
    errdefer if (protocol) |value| allocator.free(value);

    return .{
        .event_type = event_type,
        .sandbox = sandbox,
        .id = id,
        .action = action,
        .host = host,
        .message = message,
        .timestamp = timestamp,
        .port = try optionalPort(obj, "port"),
        .protocol = protocol,
    };
}

/// Parses newline-delimited JSON events from a recorded `sbx events --json`
/// fixture.
/// @implements(SBX-BCK-001.I8#09c0ac24)
pub fn parseEvents(allocator: Allocator, input: []const u8) ParseError![]backend.Event {
    var result: std.ArrayList(backend.Event) = .empty;
    errdefer {
        for (result.items) |*item| item.deinit(allocator);
        result.deinit(allocator);
    }

    var lines = std.mem.splitScalar(u8, input, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0) continue;
        const event = parseEventLine(allocator, trimmed) catch |err| return err;
        try result.append(allocator, event);
    }

    return result.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn readFixture(allocator: Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

test "SBX-BCK-001.I8 parses sbx ls fixture" {
    // @test(SBX-BCK-001.I8#09c0ac24)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/ls.json");
    defer std.testing.allocator.free(input);

    const items = try parseLs(std.testing.allocator, input);
    defer backend.freeItems(backend.SandboxInfo, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 2), items.len);
    try std.testing.expectEqualStrings("claude-demo", items[0].name);
    try std.testing.expectEqualStrings("claude", items[0].agent);
    try std.testing.expectEqualStrings("running", items[0].status);
    try std.testing.expectEqualStrings("/work/demo", items[0].workspace.?);
    try std.testing.expectEqual(@as(usize, 1), items[0].ports.len);
    try std.testing.expectEqualStrings("8080:80", items[0].ports[0]);
    try std.testing.expectEqualStrings("opencode-api-dev", items[1].name);
    try std.testing.expectEqualStrings("stopped", items[1].status);
}

test "SBX-BCK-001.I8 parses sbx policy log fixture" {
    // @test(SBX-BCK-001.I8#09c0ac24)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/policy_log.json");
    defer std.testing.allocator.free(input);

    const items = try parsePolicyLog(std.testing.allocator, input);
    defer backend.freeItems(backend.NetworkLogEntry, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 3), items.len);
    try std.testing.expectEqualStrings("api.example.com", items[0].host);
    try std.testing.expectEqual(backend.Decision.allow, items[0].decision);
    try std.testing.expectEqual(@as(?u16, 443), items[0].port);
    try std.testing.expectEqual(@as(u64, 12), items[0].request_count);
    try std.testing.expectEqualStrings("mitm", items[0].proxy.?);
    try std.testing.expectEqualStrings("registry.npmjs.org", items[1].host);
    try std.testing.expectEqual(backend.Decision.deny, items[1].decision);
    try std.testing.expectEqual(@as(u64, 3), items[1].request_count);
    try std.testing.expectEqualStrings("ads.example.com", items[2].host);
    try std.testing.expectEqual(backend.Decision.deny, items[2].decision);
    try std.testing.expectEqualStrings("udp", items[2].protocol.?);
}

test "SBX-BCK-001.I8 parses sbx policy ls fixture" {
    // @test(SBX-BCK-001.I8#09c0ac24)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/policy_ls.json");
    defer std.testing.allocator.free(input);

    const items = try parsePolicyLs(std.testing.allocator, input);
    defer backend.freeItems(backend.PolicyRule, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 2), items.len);
    try std.testing.expectEqualStrings("deny", items[0].decision);
    try std.testing.expectEqualStrings("api.example.com", items[0].resource);
    try std.testing.expectEqualStrings("network", items[0].rule_type);
    try std.testing.expectEqualStrings("rule-42", items[0].rule_id.?);
    try std.testing.expectEqualStrings("claude-demo", items[0].sandbox.?);
    try std.testing.expectEqualStrings("allow", items[1].decision);
    try std.testing.expectEqualStrings("**.example.com", items[1].resource);
    try std.testing.expectEqualStrings("global", items[1].scope.?);
}

test "SBX-BCK-001.I8 parses sbx policy approval ls fixture" {
    // @test(SBX-BCK-001.I8#09c0ac24)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/approval_ls.json");
    defer std.testing.allocator.free(input);

    const items = try parseApprovalLs(std.testing.allocator, input);
    defer backend.freeItems(backend.ApprovalRequest, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 1), items.len);
    try std.testing.expectEqualStrings("apr-123", items[0].id);
    try std.testing.expectEqualStrings("claude-demo", items[0].sandbox);
    try std.testing.expectEqualStrings("network", items[0].request_type.?);
    try std.testing.expectEqual(@as(usize, 3), items[0].options.len);
    try std.testing.expectEqualStrings("opt-allow-once", items[0].options[0].id);
    try std.testing.expectEqualStrings("Allow once", items[0].options[0].label);
    try std.testing.expectEqualStrings("grant", items[0].options[0].kind);
    try std.testing.expectEqualStrings("opt-dismiss", items[0].options[2].id);
    try std.testing.expectEqualStrings("dismiss", items[0].options[2].kind);
}

test "SBX-BCK-001.I8 parses sbx secret ls fixture" {
    // @test(SBX-BCK-001.I8#09c0ac24)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/secret_ls.json");
    defer std.testing.allocator.free(input);

    const items = try parseSecretLs(std.testing.allocator, input);
    defer backend.freeItems(backend.SecretEntry, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 3), items.len);
    try std.testing.expectEqualStrings("github", items[0].service);
    try std.testing.expectEqualStrings("static", items[0].mode);
    try std.testing.expectEqualStrings("anthropic", items[1].service);
    try std.testing.expectEqualStrings("command", items[1].mode);
    try std.testing.expectEqualStrings("/usr/bin/gh auth token", items[1].command.?);
    try std.testing.expectEqualStrings("30m", items[1].refresh.?);
    try std.testing.expectEqualStrings("custom-api-token", items[2].service);
    try std.testing.expectEqualStrings("custom", items[2].kind);
}

test "SBX-BCK-001.I8 parses sbx events fixture line by line" {
    // @test(SBX-BCK-001.I8#09c0ac24)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/events.json");
    defer std.testing.allocator.free(input);

    const items = try parseEvents(std.testing.allocator, input);
    defer backend.freeItems(backend.Event, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 4), items.len);
    try std.testing.expectEqualStrings("evt-1", items[0].id.?);
    try std.testing.expectEqualStrings("sandbox.lifecycle", items[0].event_type);
    try std.testing.expectEqualStrings("created", items[0].action.?);
    try std.testing.expectEqualStrings("network.blocked", items[1].event_type);
    try std.testing.expectEqualStrings("claude-demo", items[1].sandbox);
    try std.testing.expectEqualStrings("registry.npmjs.org", items[1].host.?);
    try std.testing.expectEqual(@as(?u16, 443), items[1].port);
    try std.testing.expectEqualStrings("approval.opened", items[3].event_type);
}

test "SBX-BCK-001.E2 malformed JSON returns parse error without leaking" {
    // @test(SBX-BCK-001.E2#f1627030)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/malformed.json");
    defer std.testing.allocator.free(input);

    try std.testing.expectError(error.MalformedJson, parseLs(std.testing.allocator, input));
    try std.testing.expectError(error.MalformedJson, parsePolicyLog(std.testing.allocator, input));
    try std.testing.expectError(error.MalformedJson, parsePolicyLs(std.testing.allocator, input));
    try std.testing.expectError(error.MalformedJson, parseApprovalLs(std.testing.allocator, input));
    try std.testing.expectError(error.MalformedJson, parseSecretLs(std.testing.allocator, input));
    try std.testing.expectError(error.MalformedJson, parseEvents(std.testing.allocator, input));
    try std.testing.expectError(error.MalformedJson, parseEventLine(std.testing.allocator, "{\"type\":"));
}

test "SBX-BCK-001.E2 missing required fields return MissingField" {
    // @test(SBX-BCK-001.E2#f1627030)
    const ls_json = try readFixture(std.testing.allocator, "testdata/sbx/json/missing_field_ls.json");
    defer std.testing.allocator.free(ls_json);
    try std.testing.expectError(error.MissingField, parseLs(std.testing.allocator, ls_json));

    const approval_json = try readFixture(std.testing.allocator, "testdata/sbx/json/missing_field_approval.json");
    defer std.testing.allocator.free(approval_json);
    try std.testing.expectError(error.MissingField, parseApprovalLs(std.testing.allocator, approval_json));

    const secret_json = try readFixture(std.testing.allocator, "testdata/sbx/json/missing_field_secret.json");
    defer std.testing.allocator.free(secret_json);
    try std.testing.expectError(error.MissingField, parseSecretLs(std.testing.allocator, secret_json));

    const event_json = try readFixture(std.testing.allocator, "testdata/sbx/json/missing_field_event.json");
    defer std.testing.allocator.free(event_json);
    try std.testing.expectError(error.MissingField, parseEvents(std.testing.allocator, event_json));

    try std.testing.expectError(error.MissingField, parsePolicyLog(std.testing.allocator, "{}"));
    try std.testing.expectError(error.MissingField, parsePolicyLs(std.testing.allocator, "{}"));
    try std.testing.expectError(error.MissingField, parseApprovalLs(std.testing.allocator, "{\"approvals\":[{\"id\":\"a\",\"sandbox\":\"s\"}]}"));
    try std.testing.expectError(error.MissingField, parsePolicyLs(std.testing.allocator, "[{\"decision\":\"allow\",\"type\":\"network\"}]"));
}

test "SBX-BCK-001.E2 invalid field types return InvalidFieldType" {
    // @test(SBX-BCK-001.E2#f1627030)
    try std.testing.expectError(error.InvalidFieldType, parseLs(std.testing.allocator, "{\"sandboxes\":42}"));
    try std.testing.expectError(error.InvalidFieldType, parseLs(std.testing.allocator, "[{\"name\":1,\"agent\":\"claude\",\"status\":\"running\"}]"));
    try std.testing.expectError(error.InvalidFieldType, parsePolicyLog(std.testing.allocator, "{\"allowed\":\"bad\"}"));
    try std.testing.expectError(error.InvalidFieldType, parsePolicyLog(std.testing.allocator, "{\"blocked\":[{\"host\":\"x\",\"port\":99999}]}"));
    try std.testing.expectError(error.InvalidFieldType, parsePolicyLs(std.testing.allocator, "[{\"decision\":\"maybe\",\"resource\":\"h\",\"type\":\"network\"}]"));
    try std.testing.expectError(error.InvalidFieldType, parseApprovalLs(std.testing.allocator, "{\"approvals\":[{\"id\":\"a\",\"sandbox\":\"s\",\"options\":{}}]}"));
    try std.testing.expectError(error.InvalidFieldType, parseSecretLs(std.testing.allocator, "{\"secrets\":[{\"kind\":7}]}"));
    try std.testing.expectError(error.InvalidFieldType, parseEventLine(std.testing.allocator, "{\"type\":\"x\",\"sandbox\":1}"));
}

test "SBX-BCK-001.E2 parsers never crash on deterministic adversarial input" {
    // @test(SBX-BCK-001.E2#f1627030)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: Allocator, rng: std.Random, _: u32) !void {
            const sample = try testutil.randomAdversarialString(allocator, rng, 6);
            defer allocator.free(sample);

            if (parseLs(allocator, sample)) |items| {
                backend.freeItems(backend.SandboxInfo, allocator, items);
            } else |err| {
                try std.testing.expect(err == error.MalformedJson or err == error.MissingField or err == error.InvalidFieldType or err == error.OutOfMemory);
            }
            if (parsePolicyLog(allocator, sample)) |items| {
                backend.freeItems(backend.NetworkLogEntry, allocator, items);
            } else |err| {
                try std.testing.expect(err == error.MalformedJson or err == error.MissingField or err == error.InvalidFieldType or err == error.OutOfMemory);
            }
            if (parsePolicyLs(allocator, sample)) |items| {
                backend.freeItems(backend.PolicyRule, allocator, items);
            } else |err| {
                try std.testing.expect(err == error.MalformedJson or err == error.MissingField or err == error.InvalidFieldType or err == error.OutOfMemory);
            }
            if (parseApprovalLs(allocator, sample)) |items| {
                backend.freeItems(backend.ApprovalRequest, allocator, items);
            } else |err| {
                try std.testing.expect(err == error.MalformedJson or err == error.MissingField or err == error.InvalidFieldType or err == error.OutOfMemory);
            }
            if (parseSecretLs(allocator, sample)) |items| {
                backend.freeItems(backend.SecretEntry, allocator, items);
            } else |err| {
                try std.testing.expect(err == error.MalformedJson or err == error.MissingField or err == error.InvalidFieldType or err == error.OutOfMemory);
            }
            if (parseEvents(allocator, sample)) |items| {
                backend.freeItems(backend.Event, allocator, items);
            } else |err| {
                try std.testing.expect(err == error.MalformedJson or err == error.MissingField or err == error.InvalidFieldType or err == error.OutOfMemory);
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}
